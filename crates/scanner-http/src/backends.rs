//! Back-ends de terceiros usados pelo site (Supabase e Firebase).
//!
//! A detecção acontece sempre que o HTML e os bundles são lidos. O teste ao vivo só roda para
//! hosts que o dono autorizou um a um (`ScanConfig::external_hosts`) e que também apareceram no
//! próprio site. Os pedidos são todos GET de leitura, contam no orçamento, passam pela mesma
//! política de rede do alvo e nunca guardam conteúdo: só nomes de tabelas, contagens e flags.
//! A chave pública (anon/publishable) encontrada no site fica só em memória durante a auditoria.

use crate::discovery::{check, read_for_check};
use reqwest::{Client, Response};
use scanner_core::policy::{external_kind, ExternalKind};
use scanner_core::*;
use std::collections::BTreeSet;
use tokio_util::sync::CancellationToken;
use url::Url;

/// Tabelas testadas por projeto Supabase.
pub const MAX_TABLES: usize = 10;
const SUPABASE_REQUESTS: usize = 1 + MAX_TABLES + 2;
const BODY_LIMIT: usize = 64 * 1024;
const SUPABASE_REF: &str =
    "Supabase — Row Level Security — https://supabase.com/docs/guides/database/postgres/row-level-security";
const FIREBASE_REF: &str =
    "Firebase Security Rules — https://firebase.google.com/docs/rules/basics";

/// Nomes de tabela que costumam guardar dados pessoais ou financeiros.
const SENSITIVE_TABLES: [&str; 16] = [
    "user",
    "profile",
    "account",
    "customer",
    "client",
    "order",
    "payment",
    "invoice",
    "subscription",
    "message",
    "email",
    "lead",
    "contact",
    "admin",
    "address",
    "token",
];

/// O que o site revela sobre os back-ends que usa. A chave fica só em memória.
#[derive(Default)]
pub(crate) struct Hints {
    supabase: BTreeSet<String>,
    /// (ref do projeto, se a chave disser; chave pública).
    keys: Vec<(Option<String>, String)>,
    databases: BTreeSet<String>,
    buckets: BTreeSet<String>,
    tables: Vec<String>,
}

impl Hints {
    pub fn is_empty(&self) -> bool {
        self.supabase.is_empty() && self.databases.is_empty() && self.buckets.is_empty()
    }

    /// Procura URLs de projeto, chaves públicas e nomes de tabela num HTML ou bundle.
    pub fn collect(&mut self, text: &str) {
        for host in hosts_ending(text, ".supabase.co") {
            if external_kind(&host) == Some(ExternalKind::Supabase) && self.supabase.len() < 4 {
                self.supabase.insert(host);
            }
        }
        for suffix in [".firebaseio.com", ".firebasedatabase.app"] {
            for host in hosts_ending(text, suffix) {
                if external_kind(&host) == Some(ExternalKind::FirebaseDatabase)
                    && self.databases.len() < 4
                {
                    self.databases.insert(host);
                }
            }
        }
        for suffix in [".appspot.com", ".firebasestorage.app"] {
            for bucket in buckets_ending(text, suffix) {
                if external_kind(&bucket) == Some(ExternalKind::FirebaseStorage)
                    && self.buckets.len() < 4
                {
                    self.buckets.insert(bucket);
                }
            }
        }
        for key in public_keys(text) {
            if self.keys.len() < 8 && !self.keys.contains(&key) {
                self.keys.push(key);
            }
        }
        for table in table_names(text) {
            if self.tables.len() < MAX_TABLES * 2 && !self.tables.contains(&table) {
                self.tables.push(table);
            }
        }
    }

    fn key_for(&self, host: &str) -> Option<&str> {
        let project = host.split('.').next().unwrap_or_default();
        self.keys
            .iter()
            .find(|(r, _)| r.as_deref() == Some(project))
            .or_else(|| {
                // Chave sem ref (sb_publishable_…): só serve se houver um único projeto.
                (self.supabase.len() == 1)
                    .then(|| self.keys.iter().find(|(r, _)| r.is_none()))
                    .flatten()
            })
            .map(|(_, key)| key.as_str())
    }
}

/// Pedidos a reservar para os back-ends autorizados.
pub fn reserved_requests(config: &ScanConfig) -> usize {
    config
        .external_hosts
        .iter()
        .map(|h| match external_kind(h) {
            Some(ExternalKind::Supabase) => SUPABASE_REQUESTS,
            Some(_) => 1,
            None => 0,
        })
        .sum()
}

fn host_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'
}

/// Hosts terminados em `suffix` (o caractere seguinte não pode continuar o nome).
fn hosts_ending(text: &str, suffix: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = vec![];
    let mut from = 0;
    while let Some(pos) = text[from..].find(suffix) {
        let at = from + pos;
        let end = at + suffix.len();
        from = end;
        if bytes
            .get(end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            continue;
        }
        let start = bytes[..at]
            .iter()
            .rposition(|b| !host_byte(*b))
            .map_or(0, |i| i + 1);
        let host = text[start..end].trim_start_matches(['.', '-']).to_string();
        if !out.contains(&host) && out.len() < 16 {
            out.push(host);
        }
    }
    out
}

/// Nomes de bucket entre aspas ou em `gs://` (não URLs `https://app.appspot.com`).
fn buckets_ending(text: &str, suffix: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    hosts_ending(text, suffix)
        .into_iter()
        .filter(|bucket| {
            text.match_indices(bucket.as_str()).any(|(i, _)| {
                let before = &bytes[..i];
                matches!(before.last(), Some(b'"' | b'\'' | b'`')) || before.ends_with(b"gs://")
            })
        })
        .collect()
}

/// Chaves públicas do Supabase: JWT com `role` anon (e o `ref` do projeto) ou `sb_publishable_`.
fn public_keys(text: &str) -> Vec<(Option<String>, String)> {
    let mut out = vec![];
    for word in text
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .filter(|w| w.len() >= 30 && w.len() <= 2048)
    {
        if let Some(rest) = word.strip_prefix("sb_publishable_") {
            if rest.len() >= 16 {
                out.push((None, word.to_string()));
            }
        } else if word.starts_with("eyJ") && word.matches('.').count() == 2 {
            let Some(payload) = word
                .split('.')
                .nth(1)
                .and_then(scanner_core::secrets::base64_decode)
                .and_then(|p| serde_json::from_slice::<serde_json::Value>(&p).ok())
            else {
                continue;
            };
            if payload.get("role").and_then(|r| r.as_str()) == Some("anon") {
                let project = payload
                    .get("ref")
                    .and_then(|r| r.as_str())
                    .map(str::to_string);
                out.push((project, word.to_string()));
            }
        }
        if out.len() >= 8 {
            break;
        }
    }
    out
}

/// Tabelas citadas em `.from("tabela")` do supabase-js (fora de `Array.from`, `Buffer.from`
/// e `storage.from`, que é bucket).
fn table_names(text: &str) -> Vec<String> {
    const NOT_TABLES: [&str; 6] = ["storage", "array", "buffer", "object", "iterator", "set"];
    let bytes = text.as_bytes();
    let mut out: Vec<String> = vec![];
    for (at, _) in text.match_indices(".from(") {
        let receiver_start = bytes[..at]
            .iter()
            .rposition(|b| !(b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$'))
            .map_or(0, |i| i + 1);
        let receiver = text[receiver_start..at].to_ascii_lowercase();
        if NOT_TABLES.contains(&receiver.as_str()) || receiver.ends_with("array") {
            continue;
        }
        let rest = &text[at + 6..];
        let Some(quote) = rest
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '`'))
        else {
            continue;
        };
        let Some(len) = rest[1..].find(quote) else {
            continue;
        };
        let name = &rest[1..1 + len];
        let valid = !name.is_empty()
            && name.len() <= 63
            && name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if valid && !out.iter().any(|t| t == name) {
            out.push(name.to_string());
        }
        if out.len() >= MAX_TABLES * 2 {
            break;
        }
    }
    out
}

#[cfg(test)]
pub(crate) static TEST_ORIGINS: std::sync::Mutex<std::collections::BTreeMap<String, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Origem real dos pedidos a um back-end (em teste, um servidor local no lugar do serviço).
fn origin_for(host: &str, kind: ExternalKind) -> Option<Url> {
    #[cfg(test)]
    if let Some(origin) = TEST_ORIGINS.lock().unwrap().get(host) {
        return Url::parse(origin).ok();
    }
    match kind {
        ExternalKind::FirebaseStorage => Url::parse("https://firebasestorage.googleapis.com/").ok(),
        _ => Url::parse(&format!("https://{host}/")).ok(),
    }
}

/// Resultado de um pedido de leitura a um back-end externo.
struct Reply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
    complete: bool,
}

struct External<'a> {
    host: &'a str,
    client: Client,
    origin: Url,
}

impl External<'_> {
    /// GET dentro do orçamento, só para o host autorizado. O corpo é lido em memória.
    async fn get(
        &self,
        scan: &mut Scan,
        cancel: &CancellationToken,
        id: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
    ) -> Result<Option<Reply>, String> {
        let Ok(target) = self.origin.join(path_and_query) else {
            return Ok(None);
        };
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        if !scan.config.external_allowed(self.host) {
            return Ok(None);
        }
        if scan.request_count >= scan.config.max_requests {
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::NotRun,
                "Orçamento de requisições esgotado.",
                None,
            ));
            return Ok(None);
        }
        crate::throttle::wait_turn(scan, cancel).await?;
        scan.request_count += 1;
        let mut request = self.client.get(target.clone());
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("cancelled".into()),
            r = request.send() => r,
        };
        let response: Response = match result {
            Ok(response) => {
                crate::throttle::record(scan, response.status().as_u16(), response.headers());
                response
            }
            Err(_) => {
                scan.checks.push(check(
                    id,
                    &target,
                    CheckStatus::Error,
                    "Falha de rede ou timeout; resultado inconclusivo.",
                    None,
                ));
                return Ok(None);
            }
        };
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let Some(body) = read_for_check(scan, id, &target, response, BODY_LIMIT, cancel).await?
        else {
            return Ok(None);
        };
        Ok(Some(Reply {
            status,
            headers,
            body: body.bytes,
            complete: body.complete,
        }))
    }

    fn url(&self, path: &str) -> Url {
        self.origin
            .join(path)
            .unwrap_or_else(|_| self.origin.clone())
    }
}

#[allow(clippy::too_many_arguments)]
fn finding(
    id: &str,
    location: &str,
    title: &str,
    severity: Severity,
    evidence: &str,
    impact: &str,
    recommendation: &str,
    reference: &str,
) -> Finding {
    let mut f = Finding::at(
        id,
        location,
        title,
        severity,
        evidence,
        impact,
        recommendation,
        reference,
    );
    f.confidence = scanner_core::Confidence::Confirmed;
    f.classification = "exposure".into();
    f
}

fn record(scan: &mut Scan, id: &str, target: &Url, f: Finding, reason: &str) {
    scan.findings.push(f.clone());
    scan.checks
        .push(check(id, target, CheckStatus::Finding, reason, Some(f)));
}

/// Detecta e, com consentimento, testa os back-ends citados pelo site.
pub(crate) async fn check_all(
    scan: &mut Scan,
    hints: &Hints,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let detected: Vec<(String, ExternalKind)> = hints
        .supabase
        .iter()
        .map(|h| (h.clone(), ExternalKind::Supabase))
        .chain(
            hints
                .databases
                .iter()
                .map(|h| (h.clone(), ExternalKind::FirebaseDatabase)),
        )
        .chain(
            hints
                .buckets
                .iter()
                .map(|h| (h.clone(), ExternalKind::FirebaseStorage)),
        )
        .collect();
    for host in scan.config.external_hosts.clone() {
        if !detected.iter().any(|(h, _)| *h == host) {
            scan.log(
                "backend.not-detected",
                &format!("{host} foi autorizado, mas não aparece no site auditado; nenhum pedido foi feito a ele."),
                LogLevel::Warn,
            );
        }
    }
    for (host, kind) in detected {
        let (service, where_) = match kind {
            ExternalKind::Supabase => ("Supabase", "tabelas, buckets e cadastro"),
            ExternalKind::FirebaseDatabase => ("Firebase Realtime Database", "a leitura do banco"),
            ExternalKind::FirebaseStorage => ("Firebase Storage", "a listagem de arquivos"),
        };
        let id = match kind {
            ExternalKind::Supabase => "backend.supabase-detected",
            _ => "backend.firebase-detected",
        };
        let location = match kind {
            ExternalKind::FirebaseStorage => format!("gs://{host}"),
            _ => format!("https://{host}/"),
        };
        if scan.config.external_allowed(&host) {
            // Registro explícito: o aviso de "não autorizado" de auditorias anteriores resolve.
            if let Ok(resource) = Url::parse(&location) {
                scan.checks.push(check(
                    id,
                    &resource,
                    CheckStatus::Passed,
                    "Teste de leitura autorizado e executado nesta auditoria.",
                    None,
                ));
            }
        } else {
            let mut f = finding(
                id,
                &location,
                &format!("{service} detectado: teste de acesso não autorizado"),
                Severity::Info,
                &format!("O site usa {service} em {host}. Nenhum pedido foi feito a esse host."),
                &format!("Regras de acesso mal configuradas no {service} são a causa mais comum de vazamento de dados em apps feitos com ele. A chave pública está no navegador de todo visitante: a proteção depende só das regras do back-end."),
                &format!("Se o projeto for seu, autorize o teste de {where_} (somente leitura): no terminal, `qypher scan … --allow-host {host}`; no app, use “Autorizar e testar” neste achado."),
                match kind {
                    ExternalKind::Supabase => SUPABASE_REF,
                    _ => FIREBASE_REF,
                },
            );
            f.confidence = scanner_core::Confidence::Firm;
            f.classification = "informational".into();
            scan.findings.push(f);
            continue;
        }
        let Some(origin) = origin_for(&host, kind) else {
            continue;
        };
        let client = match crate::checked_client(&origin, &scan.config, cancel).await {
            Ok(client) => client,
            Err(error) if error == "cancelled" => return Err(error),
            Err(error) => {
                scan.checks.push(check(
                    "backend.network",
                    &origin,
                    CheckStatus::Error,
                    &format!("{host}: {error}"),
                    None,
                ));
                continue;
            }
        };
        let external = External {
            host: &host,
            client,
            origin,
        };
        scan.log(
            "backend.start",
            &format!(
                "Teste de leitura autorizado em {host} ({service}); só GET, sem guardar conteúdo."
            ),
            LogLevel::Info,
        );
        match kind {
            ExternalKind::Supabase => supabase(scan, hints, &external, cancel).await?,
            ExternalKind::FirebaseDatabase => firebase_database(scan, &external, cancel).await?,
            ExternalKind::FirebaseStorage => firebase_storage(scan, &external, cancel).await?,
        }
    }
    Ok(())
}

fn json(body: &[u8]) -> Option<serde_json::Value> {
    serde_json::from_slice(body).ok()
}

async fn supabase(
    scan: &mut Scan,
    hints: &Hints,
    api: &External<'_>,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let host = api.host;
    let Some(key) = hints.key_for(host) else {
        scan.checks.push(check(
            "backend.supabase-rls",
            &api.url("/rest/v1/"),
            CheckStatus::NotRun,
            "Chave pública (anon ou publishable) deste projeto não encontrada no site; sem ela os testes de leitura não representam um visitante.",
            None,
        ));
        return Ok(());
    };
    let bearer = format!("Bearer {key}");
    let mut headers = vec![("apikey", key)];
    if key.starts_with("eyJ") {
        headers.push(("authorization", bearer.as_str()));
    }

    // 1. Esquema da API (OpenAPI): lista tabelas e colunas expostas ao papel anônimo.
    let id = "backend.supabase-schema";
    let mut tables: Vec<String> = vec![];
    if let Some(reply) = api.get(scan, cancel, id, "/rest/v1/", &headers).await? {
        let target = api.url("/rest/v1/");
        let paths = (reply.status == 200)
            .then(|| json(&reply.body))
            .flatten()
            .and_then(|v| v.get("paths").and_then(|p| p.as_object()).cloned());
        if let Some(paths) = paths {
            tables = paths
                .keys()
                .filter_map(|p| p.strip_prefix('/'))
                .filter(|p| !p.is_empty() && !p.starts_with("rpc/") && !p.contains('/'))
                .map(str::to_string)
                .collect();
            let f = finding(
                id,
                target.as_str(),
                "Esquema do banco visível com a chave pública",
                Severity::Low,
                &format!("GET /rest/v1/ com a chave pública devolveu o esquema OpenAPI com {} tabela(s)/view(s) expostas à API.", tables.len()),
                "Qualquer visitante vê os nomes de tabelas, colunas e funções expostas, o que facilita procurar tabelas sem RLS.",
                "Restrinja o acesso ao esquema (nas chaves novas, o esquema só sai com a chave secreta) e exponha à API só o schema necessário.",
                SUPABASE_REF,
            );
            record(scan, id, &target, f, "Esquema devolvido.");
        } else {
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::Passed,
                &format!(
                    "HTTP {}; esquema não devolvido à chave pública.",
                    reply.status
                ),
                None,
            ));
        }
    }

    // 2. Leitura de tabelas como visitante anônimo: só a contagem, nunca as linhas.
    for table in &hints.tables {
        if !tables.contains(table) {
            tables.push(table.clone());
        }
    }
    tables.truncate(MAX_TABLES);
    let id = "backend.supabase-rls";
    let mut readable: Vec<(String, Option<u64>)> = vec![];
    // Tabelas sem resposta conclusiva (rede, orçamento, HTTP inesperado).
    let mut inconclusive = 0usize;
    let mut table_headers = headers.clone();
    table_headers.extend([
        ("range-unit", "items"),
        ("range", "0-0"),
        ("prefer", "count=exact"),
    ]);
    for table in &tables {
        let path = format!("/rest/v1/{table}?select=*&limit=1");
        let target = api.url(&path);
        let Some(reply) = api.get(scan, cancel, id, &path, &table_headers).await? else {
            inconclusive += 1;
            continue;
        };
        let rows = reply
            .headers
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit_once('/'))
            .and_then(|(_, total)| total.parse::<u64>().ok());
        let visible = matches!(reply.status, 200 | 206)
            && String::from_utf8_lossy(&reply.body[..reply.body.len().min(64)])
                .trim_start()
                .starts_with("[{");
        if visible {
            readable.push((table.clone(), rows));
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::Finding,
                "Linha visível com a chave pública; conteúdo descartado.",
                None,
            ));
        } else {
            let reason = match reply.status {
                200 | 206 => {
                    "Nenhuma linha visível para o visitante anônimo (RLS ativo ou tabela vazia)."
                        .to_string()
                }
                401 | 403 => "Leitura negada ao visitante anônimo.".to_string(),
                404 => "Tabela não exposta à API.".to_string(),
                s => format!("HTTP {s}; resultado inconclusivo."),
            };
            let status = if matches!(reply.status, 200 | 206 | 401 | 403 | 404) {
                CheckStatus::Passed
            } else {
                inconclusive += 1;
                CheckStatus::Error
            };
            scan.checks.push(check(id, &target, status, &reason, None));
        }
    }
    if !readable.is_empty() {
        let sensitive = readable
            .iter()
            .any(|(t, _)| SENSITIVE_TABLES.iter().any(|s| t.contains(s)));
        let list = readable
            .iter()
            .map(|(t, rows)| match rows {
                Some(n) => format!("{t} ({n} linha(s))"),
                None => format!("{t} (≥1 linha)"),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let target = api.url("/rest/v1/");
        let f = finding(
            id,
            target.as_str(),
            "Tabelas do Supabase legíveis sem login",
            if sensitive { Severity::High } else { Severity::Medium },
            &format!("Com a chave pública do site, sem login: {list}. Só a contagem foi lida; nenhuma linha foi guardada."),
            "Qualquer visitante lê essas tabelas inteiras pela API, sem passar pelo site. Se houver dados pessoais, é um vazamento (LGPD). Catálogos e posts públicos podem ser intencionais.",
            "Ative RLS em todas as tabelas do schema exposto (ALTER TABLE … ENABLE ROW LEVEL SECURITY) e crie políticas que limitem a leitura ao dono do registro (auth.uid() = user_id). Revise as tabelas listadas.",
            SUPABASE_REF,
        );
        scan.findings.push(f.clone());
        scan.checks.push(check(
            id,
            &target,
            CheckStatus::Finding,
            "Resumo das tabelas legíveis.",
            Some(f),
        ));
    } else if !tables.is_empty() && inconclusive > 0 {
        // Sem isto, um achado anterior seria dado como resolvido sem ter sido testado.
        scan.checks.push(check(
            id,
            &api.url("/rest/v1/"),
            CheckStatus::Error,
            &format!(
                "{inconclusive} de {} tabela(s) sem resposta conclusiva; nenhuma linha visível nas demais.",
                tables.len()
            ),
            None,
        ));
    } else if !tables.is_empty() {
        scan.checks.push(check(
            id,
            &api.url("/rest/v1/"),
            CheckStatus::Passed,
            &format!(
                "Nenhuma das {} tabela(s) testada(s) mostrou linhas ao visitante anônimo.",
                tables.len()
            ),
            None,
        ));
    } else {
        scan.checks.push(check(
            id,
            &api.url("/rest/v1/"),
            CheckStatus::NotRun,
            "Nenhum nome de tabela descoberto (esquema fechado e nenhum .from() nos bundles); RLS não pôde ser testado.",
            None,
        ));
    }

    // 3. Buckets do Storage visíveis com a chave pública.
    let id = "backend.supabase-storage";
    if let Some(reply) = api
        .get(scan, cancel, id, "/storage/v1/bucket", &headers)
        .await?
    {
        let target = api.url("/storage/v1/bucket");
        let buckets = (reply.status == 200)
            .then(|| json(&reply.body))
            .flatten()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        if buckets.is_empty() {
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::Passed,
                &format!(
                    "HTTP {}; nenhum bucket listado para a chave pública.",
                    reply.status
                ),
                None,
            ));
        } else {
            let public = buckets
                .iter()
                .filter(|b| b.get("public").and_then(|p| p.as_bool()) == Some(true))
                .count();
            let f = finding(
                id,
                target.as_str(),
                "Buckets do Storage listáveis com a chave pública",
                Severity::Low,
                &format!("GET /storage/v1/bucket listou {} bucket(s), {public} público(s).", buckets.len()),
                "Revela os buckets do projeto. Arquivos em buckets públicos podem ser baixados por qualquer um que tenha o caminho.",
                "Restrinja a leitura de storage.buckets por política e mantenha públicos só os buckets de conteúdo realmente público.",
                SUPABASE_REF,
            );
            record(scan, id, &target, f, "Buckets listados.");
        }
    }

    // 4. Cadastro aberto sem confirmação de e-mail.
    let id = "backend.supabase-signup";
    if let Some(reply) = api
        .get(scan, cancel, id, "/auth/v1/settings", &headers)
        .await?
    {
        let target = api.url("/auth/v1/settings");
        let settings = (reply.status == 200).then(|| json(&reply.body)).flatten();
        let flag = |name: &str| {
            settings
                .as_ref()
                .and_then(|s| s.get(name))
                .and_then(|v| v.as_bool())
        };
        match (flag("disable_signup"), flag("mailer_autoconfirm")) {
            (Some(false), Some(true)) => {
                let f = finding(
                    id,
                    target.as_str(),
                    "Cadastro aberto sem confirmação de e-mail",
                    Severity::Low,
                    "As configurações públicas de Auth indicam cadastro habilitado e confirmação automática de e-mail.",
                    "Qualquer pessoa cria uma conta com qualquer e-mail e recebe sessão na hora. Políticas RLS liberadas para o papel authenticated ficam, na prática, abertas a todos.",
                    "Exija confirmação de e-mail (Auth → Providers → Email) ou desative o cadastro público, e não trate authenticated como confiável nas políticas.",
                    SUPABASE_REF,
                );
                record(scan, id, &target, f, "Cadastro com confirmação automática.");
            }
            (Some(_), Some(_)) => scan.checks.push(check(
                id,
                &target,
                CheckStatus::Passed,
                "Cadastro fechado ou com confirmação de e-mail.",
                None,
            )),
            _ => scan.checks.push(check(
                id,
                &target,
                CheckStatus::Error,
                &format!(
                    "HTTP {}; configurações de Auth não interpretadas.",
                    reply.status
                ),
                None,
            )),
        }
    }
    Ok(())
}

async fn firebase_database(
    scan: &mut Scan,
    db: &External<'_>,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let id = "backend.firebase-database";
    let Some(reply) = db.get(scan, cancel, id, "/.json?shallow=true", &[]).await? else {
        return Ok(());
    };
    let target = db.url("/.json?shallow=true");
    let value = (reply.status == 200).then(|| json(&reply.body)).flatten();
    if reply.status == 200 && !reply.complete {
        // Raiz com mais nós do que cabe no limite de leitura: claramente legível.
        let f = finding(
            id,
            target.as_str(),
            "Firebase Realtime Database legível sem login",
            Severity::High,
            "GET /.json?shallow=true sem autenticação devolveu mais de 64 KiB só de nomes de nós na raiz. A leitura foi interrompida; nenhum dado foi guardado.",
            "Qualquer pessoa baixa o banco inteiro com um único pedido, sem passar pelo app.",
            "Troque as regras por leitura só para usuários autenticados e só dos próprios dados (\".read\": \"auth != null && auth.uid === $uid\"). Nunca deixe \".read\": true na raiz.",
            FIREBASE_REF,
        );
        record(scan, id, &target, f, "Raiz do banco legível.");
        return Ok(());
    }
    match value {
        Some(serde_json::Value::Null) | None if reply.status == 200 => {
            scan.checks.push(check(
                id,
                &target,
                if value.is_some() {
                    CheckStatus::Passed
                } else {
                    CheckStatus::Error
                },
                if value.is_some() {
                    "Leitura permitida, mas a raiz está vazia agora; revise as regras mesmo assim."
                } else {
                    "HTTP 200 sem JSON; resultado inconclusivo."
                },
                None,
            ));
        }
        Some(value) => {
            let keys = value.as_object().map_or(1, |o| o.len());
            let f = finding(
                id,
                target.as_str(),
                "Firebase Realtime Database legível sem login",
                Severity::High,
                &format!("GET /.json?shallow=true sem autenticação devolveu {keys} nó(s) na raiz. Só os nomes foram contados; nenhum dado foi guardado."),
                "Qualquer pessoa baixa o banco inteiro com um único pedido, sem passar pelo app.",
                "Troque as regras por leitura só para usuários autenticados e só dos próprios dados (\".read\": \"auth != null && auth.uid === $uid\"). Nunca deixe \".read\": true na raiz.",
                FIREBASE_REF,
            );
            record(scan, id, &target, f, "Raiz do banco legível.");
        }
        None => {
            let (status, reason) = match reply.status {
                401 | 403 => (
                    CheckStatus::Passed,
                    "Leitura negada sem autenticação.".to_string(),
                ),
                404 | 423 => (
                    CheckStatus::Passed,
                    format!("HTTP {}; banco inexistente ou desativado.", reply.status),
                ),
                s => (
                    CheckStatus::Error,
                    format!("HTTP {s}; resultado inconclusivo."),
                ),
            };
            scan.checks.push(check(id, &target, status, &reason, None));
        }
    }
    Ok(())
}

async fn firebase_storage(
    scan: &mut Scan,
    bucket: &External<'_>,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let id = "backend.firebase-storage";
    let path = format!("/v0/b/{}/o?maxResults=1", bucket.host);
    let Some(reply) = bucket.get(scan, cancel, id, &path, &[]).await? else {
        return Ok(());
    };
    let target = bucket.url(&path);
    if reply.status != 200 {
        let (status, reason) = match reply.status {
            401 | 403 | 404 => (
                CheckStatus::Passed,
                "Listagem negada sem autenticação.".to_string(),
            ),
            s => (
                CheckStatus::Error,
                format!("HTTP {s}; resultado inconclusivo."),
            ),
        };
        scan.checks.push(check(id, &target, status, &reason, None));
        return Ok(());
    }
    let Some(value) = json(&reply.body).filter(|v| v.is_object()) else {
        scan.checks.push(check(
            id,
            &target,
            CheckStatus::Error,
            "HTTP 200 sem a resposta de listagem esperada; resultado inconclusivo.",
            None,
        ));
        return Ok(());
    };
    let count = |name: &str| {
        value
            .get(name)
            .and_then(|v| v.as_array())
            .map_or(0, Vec::len)
    };
    let filled = count("items") + count("prefixes") > 0;
    let f = finding(
        id,
        target.as_str(),
        "Firebase Storage permite listar arquivos sem login",
        if filled { Severity::High } else { Severity::Low },
        &if filled {
            "A listagem da raiz do bucket sem autenticação devolveu arquivos ou pastas. Nomes e conteúdo não foram guardados.".to_string()
        } else {
            "As regras permitem listar o bucket sem autenticação (a raiz está vazia agora).".to_string()
        },
        "Qualquer pessoa enumera e baixa os arquivos enviados pelos usuários (documentos, fotos, exportações).",
        "Restrinja as regras do Storage: allow list e read só para request.auth != null e só no caminho do próprio usuário.",
        FIREBASE_REF,
    );
    record(scan, id, &target, f, "Listagem permitida.");
    Ok(())
}

/// JWT de teste (assinatura falsa) com o payload dado.
#[cfg(test)]
pub(crate) fn test_jwt(payload: &str) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in payload.as_bytes().chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    format!("eyJhbGciOiJIUzI1NiJ9.{out}.c2lnbmF0dXJlLXZhbHVlLWhlcmU")
}

#[cfg(test)]
mod tests {
    use super::test_jwt as jwt;
    use super::*;

    #[test]
    fn hints_find_projects_keys_tables_and_buckets() {
        let anon = jwt(r#"{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon"}"#);
        let service =
            jwt(r#"{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"service_role"}"#);
        let bundle = format!(
            r#"const s=createClient("https://abcdefghijklmnopqrst.supabase.co","{anon}");
            s.from("profiles").select();e.from('orders');Array.from("abc");Buffer.from('aGk=');
            s.storage.from("avatars");x="{service}";
            const cfg={{databaseURL:"https://app-default-rtdb.firebaseio.com",storageBucket:"app.appspot.com"}};
            link="https://other.appspot.com/x";docs="https://supabase.com/docs";"#
        );
        let mut hints = Hints::default();
        hints.collect(&bundle);
        assert_eq!(
            hints.supabase.iter().collect::<Vec<_>>(),
            vec!["abcdefghijklmnopqrst.supabase.co"]
        );
        assert_eq!(hints.tables, vec!["profiles", "orders"]);
        assert_eq!(hints.keys.len(), 1, "só a chave anon, nunca service_role");
        assert_eq!(
            hints.key_for("abcdefghijklmnopqrst.supabase.co"),
            Some(anon.as_str())
        );
        assert_eq!(
            hints.databases.iter().collect::<Vec<_>>(),
            vec!["app-default-rtdb.firebaseio.com"]
        );
        assert_eq!(
            hints.buckets.iter().collect::<Vec<_>>(),
            vec!["app.appspot.com"]
        );
    }

    #[test]
    fn reservation_counts_each_authorized_backend() {
        let mut config = ScanConfig {
            project_id: "p".into(),
            url: "https://app.example/".into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/".into(),
            max_requests: 200,
            max_redirects: 0,
            timeout_seconds: 5,
            discovery: true,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        };
        assert_eq!(reserved_requests(&config), 0);
        config.external_hosts = vec![
            "abcdefghijklmnopqrst.supabase.co".into(),
            "app.appspot.com".into(),
        ];
        assert_eq!(reserved_requests(&config), SUPABASE_REQUESTS + 1);
    }
}
