//! Avaliação de APIs (varredura profunda): lê a especificação OpenAPI/Swagger publicada,
//! acrescenta as rotas ao inventário e confere, só com GET e sem credenciais, se rotas que
//! aparentam exigir login respondem dados.
//!
//! Limites: nunca envia credenciais, nunca troca IDs nem preenche parâmetros de caminho
//! (`/users/{id}` é ignorada), nunca usa outro método além de GET. Das respostas JSON só
//! ficam nomes de chaves e contagens, nunca valores.

use crate::discovery::{self, check};
use reqwest::{Client, Method};
use scanner_core::{CheckStatus, Confidence, Endpoint, Finding, LogLevel, Scan, Severity};
use serde_json::Value;
use std::collections::BTreeSet;
use tokio_util::sync::CancellationToken;
use url::Url;

const SPEC_LIMIT: usize = 2 * 1024 * 1024;
const RESPONSE_LIMIT: usize = 64 * 1024;
const MAX_PROBES: usize = 8;
const SPEC_IDS: [&str; 4] = [
    "exposure.swagger",
    "exposure.openapi",
    "exposure.api-docs-v2",
    "exposure.api-docs-v3",
];
const OWASP_API: &str =
    "OWASP API Security Top 10 — https://owasp.org/API-Security/editions/2023/en/0x11-t10/";

/// Rotas cujo nome sugere dados de usuários ou administração.
const PROTECTED_WORDS: [&str; 14] = [
    "admin",
    "users",
    "user",
    "usuarios",
    "me",
    "account",
    "conta",
    "orders",
    "pedidos",
    "customers",
    "clientes",
    "invoices",
    "payments",
    "profile",
];

/// Chaves que não deveriam aparecer numa resposta pública.
const SENSITIVE_KEYS: [&str; 12] = [
    "password",
    "senha",
    "passwd",
    "token",
    "secret",
    "apikey",
    "api_key",
    "cpf",
    "ssn",
    "creditcard",
    "card_number",
    "hash",
];
/// Dados pessoais: só contam quando aparecem em lista (vários registros).
const PERSONAL_KEYS: [&str; 4] = ["email", "phone", "telefone", "address"];

/// O que interessa numa especificação, sem guardar o documento.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct SpecFacts {
    pub operations: Vec<(String, String)>,
    pub declares_security: bool,
}

/// Lê rotas, métodos e se há algum esquema de autenticação declarado.
pub(crate) fn parse_spec(spec: &Value) -> Option<SpecFacts> {
    let paths = spec.get("paths")?.as_object()?;
    let base_path = spec
        .get("basePath")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_end_matches('/');
    let mut operations = vec![];
    for (path, item) in paths.iter().take(500) {
        let Some(item) = item.as_object() else {
            continue;
        };
        for method in ["get", "post", "put", "patch", "delete"] {
            if item.contains_key(method) {
                operations.push((method.to_uppercase(), format!("{base_path}{path}")));
            }
        }
    }
    let non_empty = |v: Option<&Value>| {
        v.is_some_and(|v| match v {
            Value::Object(o) => !o.is_empty(),
            Value::Array(a) => !a.is_empty(),
            _ => false,
        })
    };
    let declares_security = non_empty(spec.get("security"))
        || non_empty(spec.get("securityDefinitions"))
        || non_empty(spec.pointer("/components/securitySchemes"))
        || paths
            .values()
            .filter_map(Value::as_object)
            .flat_map(|item| item.values())
            .any(|op| non_empty(op.get("security")));
    Some(SpecFacts {
        operations,
        declares_security,
    })
}

/// O caminho sugere proteção (`/api/users`, `/admin/relatorios`…).
pub(crate) fn looks_protected(path: &str) -> bool {
    path.to_ascii_lowercase()
        .split(['/', '-', '_', '.'])
        .any(|segment| PROTECTED_WORDS.contains(&segment))
}

/// Nomes de chaves (de todos os níveis, até um limite) de uma resposta JSON.
fn key_names(value: &Value, out: &mut BTreeSet<String>, depth: u8) {
    if depth > 4 || out.len() > 200 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                out.insert(k.to_ascii_lowercase());
                key_names(v, out, depth + 1);
            }
        }
        Value::Array(items) => {
            for v in items.iter().take(20) {
                key_names(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Resumo de uma resposta: há dados? quais chaves sensíveis? Nunca devolve valores.
#[derive(Debug, PartialEq)]
pub(crate) struct DataFacts {
    pub records: usize,
    pub sensitive: Vec<String>,
}

pub(crate) fn data_facts(value: &Value) -> Option<DataFacts> {
    let records = match value {
        Value::Array(a) => a.len(),
        Value::Object(o) => {
            // Envelopes comuns: {"data": [...]}, {"items": [...]}, {"results": [...]}.
            match ["data", "items", "results", "users"]
                .iter()
                .find_map(|k| o.get(*k).and_then(Value::as_array))
            {
                Some(list) => list.len(),
                None if o.contains_key("error") || o.contains_key("message") && o.len() <= 3 => 0,
                None => usize::from(!o.is_empty()),
            }
        }
        _ => 0,
    };
    if records == 0 {
        return None;
    }
    let mut keys = BTreeSet::new();
    key_names(value, &mut keys, 0);
    let mut sensitive: Vec<String> = keys
        .iter()
        .filter(|k| {
            SENSITIVE_KEYS.iter().any(|s| k.contains(s))
                || (records > 1 && PERSONAL_KEYS.iter().any(|s| k.contains(s)))
        })
        .cloned()
        .collect();
    sensitive.truncate(12);
    Some(DataFacts { records, sensitive })
}

pub(crate) async fn assess(
    scan: &mut Scan,
    base: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let mut candidates: Vec<Url> = vec![];
    if let Some(spec_url) = scan
        .findings
        .iter()
        .find(|f| SPEC_IDS.contains(&f.detector_id.as_str()))
        .and_then(|f| Url::parse(&f.location).ok())
    {
        if let Some(facts) = read_spec(scan, &spec_url, client, cancel).await? {
            let mut endpoints: BTreeSet<Endpoint> = scan.inventory.endpoints.drain(..).collect();
            for (method, path) in &facts.operations {
                if let Ok(url) = base.join(&format!("/{}", path.trim_start_matches('/'))) {
                    let shown = url.as_str().replace("%7B", "{").replace("%7D", "}");
                    endpoints.insert(Endpoint {
                        method: method.clone(),
                        url: shown,
                    });
                    if method == "GET" && !path.contains('{') && looks_protected(path) {
                        candidates.push(url);
                    }
                }
            }
            scan.inventory.endpoints = endpoints.into_iter().take(200).collect();
            if !facts.declares_security && !facts.operations.is_empty() {
                let mut f = Finding::at(
                    "api.openapi-no-auth",
                    spec_url.as_str(),
                    "Especificação da API não declara autenticação",
                    Severity::Low,
                    &format!(
                        "A especificação lista {} operação(ões) e nenhum esquema de segurança (securitySchemes/securityDefinitions/security).",
                        facts.operations.len()
                    ),
                    "Sem autenticação declarada, clientes gerados a partir da especificação não enviam credenciais, e rotas privadas podem ter ficado abertas.",
                    "Declare o esquema de autenticação na especificação e confira no servidor que cada rota privada exige login.",
                    OWASP_API,
                );
                f.confidence = Confidence::Firm;
                scan.findings.push(f);
            }
        }
    }
    for endpoint in &scan.inventory.endpoints {
        if endpoint.method == "GET" && !endpoint.url.contains('{') {
            if let Ok(url) = Url::parse(&endpoint.url) {
                if url.path().contains("/api") && looks_protected(url.path()) {
                    candidates.push(url);
                }
            }
        }
    }
    let mut seen = BTreeSet::new();
    candidates.retain(|u| seen.insert(u.path().to_string()));
    candidates.truncate(MAX_PROBES);
    for target in candidates {
        probe_unauthenticated(scan, &target, client, cancel).await?;
    }
    Ok(())
}

async fn read_spec(
    scan: &mut Scan,
    spec_url: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<Option<SpecFacts>, String> {
    const ID: &str = "api.openapi";
    let Some(response) =
        discovery::send(scan, client, cancel, ID, Method::GET, spec_url, None).await?
    else {
        return Ok(None);
    };
    if !response.status().is_success() {
        return Ok(None);
    }
    let Some(body) =
        discovery::read_for_check(scan, ID, spec_url, response, SPEC_LIMIT, cancel).await?
    else {
        return Ok(None);
    };
    let facts = serde_json::from_slice::<Value>(&body.bytes)
        .ok()
        .and_then(|v| parse_spec(&v));
    let reason = match (&facts, body.complete) {
        (Some(f), true) => format!("Especificação lida: {} operação(ões).", f.operations.len()),
        (Some(_), false) => "Especificação acima de 2 MiB; lida só em parte.".into(),
        (None, _) => "Especificação não está em JSON legível; rotas não importadas.".into(),
    };
    scan.checks.push(check(
        ID,
        spec_url,
        if facts.is_some() && body.complete {
            CheckStatus::Passed
        } else {
            CheckStatus::Error
        },
        &reason,
        None,
    ));
    Ok(facts)
}

async fn probe_unauthenticated(
    scan: &mut Scan,
    target: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    const ID: &str = "api.unauthenticated-endpoint";
    let Some(response) =
        discovery::send(scan, client, cancel, ID, Method::GET, target, None).await?
    else {
        return Ok(());
    };
    let status = response.status().as_u16();
    let json = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("json"));
    if status != 200 || !json {
        scan.checks.push(check(
            ID,
            target,
            CheckStatus::Passed,
            &format!("GET sem credenciais respondeu {status}; nenhum dado exposto."),
            None,
        ));
        return Ok(());
    }
    let Some(body) =
        discovery::read_for_check(scan, ID, target, response, RESPONSE_LIMIT, cancel).await?
    else {
        return Ok(());
    };
    let facts = serde_json::from_slice::<Value>(&body.bytes)
        .ok()
        .and_then(|v| data_facts(&v));
    let Some(facts) = facts else {
        scan.checks.push(check(
            ID,
            target,
            CheckStatus::Passed,
            "GET sem credenciais respondeu 200 sem registros.",
            None,
        ));
        return Ok(());
    };
    let mut f = Finding::at(
        ID,
        target.as_str(),
        "Rota de API com nome de área protegida responde sem login",
        Severity::Medium,
        &format!(
            "GET sem credenciais respondeu 200 com JSON ({} registro(s)). Valores não foram guardados.",
            facts.records
        ),
        "Se a rota devia exigir login, qualquer pessoa lê esses dados direto pela API.",
        "Confirme se os dados são públicos de propósito. Se não forem, exija autenticação no servidor para esta rota e devolva 401/403 sem dados.",
        OWASP_API,
    );
    f.confidence = Confidence::Tentative;
    scan.findings.push(f.clone());
    let mut found = vec![f];
    if !facts.sensitive.is_empty() {
        let mut g = Finding::at(
            "api.excessive-data",
            target.as_str(),
            "Resposta pública da API contém campos sensíveis",
            Severity::High,
            &format!(
                "Chaves presentes na resposta sem login: {}. Só os nomes foram registrados.",
                facts.sensitive.join(", ")
            ),
            "Senhas, tokens ou dados pessoais numa resposta pública podem ser copiados por qualquer visitante.",
            "Remova esses campos da resposta (selecione só o que a tela usa) e exija autenticação na rota.",
            OWASP_API,
        );
        g.confidence = Confidence::Firm;
        scan.findings.push(g.clone());
        found.push(g);
    }
    scan.log(
        "api.unauthenticated",
        "Rota de API respondeu dados sem credenciais; corpo descartado após contar registros e chaves.",
        LogLevel::Warn,
    );
    let mut c = check(
        ID,
        target,
        CheckStatus::Finding,
        "GET sem credenciais.",
        None,
    );
    c.findings = found;
    scan.checks.push(c);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spec_without_security_is_flagged_and_operations_listed() {
        let spec = json!({
            "openapi": "3.0.0",
            "paths": {
                "/api/users": {"get": {}, "post": {}},
                "/api/users/{id}": {"get": {}, "delete": {}}
            }
        });
        let f = parse_spec(&spec).unwrap();
        assert!(!f.declares_security);
        assert_eq!(f.operations.len(), 4);
        let secured = json!({
            "swagger": "2.0", "basePath": "/v1/",
            "securityDefinitions": {"bearer": {"type": "apiKey"}},
            "paths": {"/me": {"get": {}}}
        });
        let f = parse_spec(&secured).unwrap();
        assert!(f.declares_security);
        assert_eq!(f.operations, vec![("GET".into(), "/v1/me".into())]);
        let per_operation = json!({"paths": {"/x": {"get": {"security": [{"k": []}]}}}});
        assert!(parse_spec(&per_operation).unwrap().declares_security);
        assert!(parse_spec(&json!({"info": {}})).is_none());
    }

    #[test]
    fn protected_paths_are_recognised_by_segment() {
        assert!(looks_protected("/api/users"));
        assert!(looks_protected("/admin/relatorios"));
        assert!(looks_protected("/api/v1/me"));
        assert!(!looks_protected("/api/products"));
        // "me" só como segmento inteiro, não dentro de outra palavra.
        assert!(!looks_protected("/api/menu"));
    }

    #[test]
    fn data_facts_keep_key_names_only() {
        let users = json!([
            {"id": 1, "email": "a@b.c", "password_hash": "$2b$xyz"},
            {"id": 2, "email": "d@e.f", "password_hash": "$2b$abc"}
        ]);
        let f = data_facts(&users).unwrap();
        assert_eq!(f.records, 2);
        assert!(f.sensitive.contains(&"email".to_string()));
        assert!(f.sensitive.contains(&"password_hash".to_string()));
        assert!(!format!("{f:?}").contains("a@b.c"));
        // Um registro só: e-mail sozinho não é "dados excessivos".
        let one = data_facts(&json!({"id": 1, "email": "a@b.c"})).unwrap();
        assert!(one.sensitive.is_empty());
        // Respostas de erro e listas vazias não contam como dados.
        assert!(data_facts(&json!({"error": "unauthorized"})).is_none());
        assert!(data_facts(&json!({"data": []})).is_none());
        assert!(data_facts(&json!([])).is_none());
    }
}
