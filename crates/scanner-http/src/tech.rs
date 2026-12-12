//! Identificação de tecnologias (CMS, frameworks, bibliotecas JavaScript) e, só com
//! `allow_osv`, correlação das versões exatas com a base pública OSV.
//!
//! Regra de precisão: uma versão só vira achado de vulnerabilidade quando foi lida
//! literalmente (banner do bundle, nome do arquivo) e a base OSV associa um advisory a essa
//! versão exata. Tecnologia sem versão entra só no inventário.

use scanner_core::{
    address_allowed, Confidence, Finding, HttpObservation, LogLevel, Scan, Severity, Technology,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Banner de licença no topo do bundle: (nome, pacote npm, marcador, texto exigido junto).
const BANNERS: [(&str, &str, &str, &str); 9] = [
    ("jQuery", "jquery", "jQuery v", ""),
    ("Bootstrap", "bootstrap", "Bootstrap v", ""),
    ("Vue.js", "vue", "Vue.js v", ""),
    ("React", "react", "@license React v", ""),
    ("AngularJS", "angular", "AngularJS v", ""),
    ("Handlebars", "handlebars", "Handlebars v", ""),
    ("DOMPurify", "dompurify", "@license DOMPurify ", ""),
    ("Lodash", "lodash", "@license Lodash ", ""),
    ("Moment.js", "moment", "//! version : ", "moment.js"),
];

/// Versão `1.2` ou `1.2.3` logo depois do marcador (com `v` opcional).
fn version_at(text: &str) -> Option<String> {
    let rest = text.trim_start_matches('v');
    let candidate: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let candidate = candidate.trim_end_matches('.');
    let parts: Vec<&str> = candidate.split('.').collect();
    (parts.len() >= 2 && parts.len() <= 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 4))
        .then(|| candidate.to_string())
}

/// Bibliotecas identificadas pelo banner no início de um bundle (primeiros 64 KiB, onde
/// os empacotadores mantêm os comentários de licença).
pub(crate) fn from_bundle(source: &str) -> Vec<Technology> {
    let mut end = source.len().min(64 * 1024);
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    let head = &source[..end];
    let mut out: Vec<Technology> = vec![];
    for (name, package, marker, required) in BANNERS {
        if !required.is_empty() && !head.contains(required) {
            continue;
        }
        if let Some(at) = head.find(marker) {
            if let Some(version) = version_at(&head[at + marker.len()..]) {
                if !out.iter().any(|t| t.name == name) {
                    out.push(Technology {
                        name: name.into(),
                        version: Some(version),
                        source: "bundle".into(),
                        package: Some(package.into()),
                    });
                }
            }
        }
    }
    out
}

/// CMS e frameworks pelo HTML da página (sem versão: assinaturas de caminho).
pub(crate) fn from_html(body: &str) -> Vec<Technology> {
    let lower = body.to_ascii_lowercase();
    let signatures: [(&str, &[&str]); 6] = [
        ("WordPress", &["/wp-content/", "/wp-includes/"]),
        ("Next.js", &["/_next/static/", "__next_data__"]),
        ("Nuxt", &["/_nuxt/", "window.__nuxt__"]),
        (
            "Drupal",
            &["drupal.settings", "/sites/default/files/", "data-drupal-"],
        ),
        ("Joomla", &["/media/jui/", "/media/system/js/"]),
        ("Shopify", &["cdn.shopify.com"]),
    ];
    signatures
        .iter()
        .filter(|(_, needles)| needles.iter().any(|n| lower.contains(n)))
        .map(|(name, _)| Technology {
            name: (*name).into(),
            version: None,
            source: "HTML".into(),
            package: None,
        })
        .collect()
}

/// Frameworks de servidor pelos cabeçalhos e nomes de cookie.
pub(crate) fn from_response(o: &HttpObservation) -> Vec<Technology> {
    let mut out = vec![];
    let header = |name: &str| o.headers.get(name).map(|v| v.to_ascii_lowercase());
    let mut push = |name: &str, version: Option<String>, source: &str| {
        if !out.iter().any(|t: &Technology| t.name == name) {
            out.push(Technology {
                name: name.into(),
                version,
                source: source.into(),
                package: None,
            });
        }
    };
    if let Some(v) = o.headers.get("x-aspnet-version") {
        push("ASP.NET", version_at(v.trim()), "cabeçalho");
    }
    if let Some(powered) = header("x-powered-by") {
        if powered.contains("next.js") {
            push("Next.js", None, "cabeçalho");
        }
        if powered.contains("express") {
            push("Express", None, "cabeçalho");
        }
        if powered.contains("php") {
            push("PHP", None, "cabeçalho");
        }
    }
    for cookie in &o.cookies {
        let name = cookie.name.to_ascii_lowercase();
        if name == "laravel_session" {
            push("Laravel", None, "cookie");
        } else if name == "csrftoken"
            || name == "sessionid" && o.cookies.iter().any(|c| c.name == "csrftoken")
        {
            push("Django", None, "cookie");
        } else if name == "phpsessid" {
            push("PHP", None, "cookie");
        } else if name == "jsessionid" {
            push("Java (servlet)", None, "cookie");
        }
    }
    out
}

/// Junta ao inventário, sem repetir (a versão exata prevalece sobre a ausência dela).
pub(crate) fn remember(scan: &mut Scan, found: Vec<Technology>) {
    let known = &mut scan.inventory.technologies;
    for t in found {
        if let Some(existing) = known.iter_mut().find(|e| e.name == t.name) {
            if existing.version.is_none() && t.version.is_some() {
                *existing = t;
            }
        } else if known.len() < 40 {
            known.push(t);
        }
    }
}

/// Versão de banner abaixo da faixa segura conhecida: reaproveita a mesma tabela usada
/// pelos nomes de arquivo (`page::outdated_library`).
pub(crate) fn outdated(t: &Technology) -> Option<(&'static str, String, &'static str)> {
    let version = t.version.as_ref()?;
    let package = t.package.as_deref()?;
    crate::page::outdated_library(&format!("/{package}-{version}.js"))
}

/// IDs de advisory válidos de uma resposta `querybatch` do OSV, na ordem das consultas.
/// `None` se o formato não bater (nunca inferir "sem vulnerabilidade" de uma resposta ruim).
pub(crate) fn osv_ids(value: &Value, expected: usize) -> Option<Vec<Vec<String>>> {
    let results = value.get("results")?.as_array()?;
    if results.len() != expected {
        return None;
    }
    let mut out = vec![];
    for r in results {
        let vulns = match r.get("vulns") {
            None => vec![],
            Some(Value::Array(v)) => v.clone(),
            Some(_) => return None,
        };
        let ids = vulns
            .iter()
            .take(20)
            .filter_map(|v| v.get("id")?.as_str())
            .filter(|id| {
                id.len() <= 120
                    && id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            })
            .map(String::from)
            .collect();
        out.push(ids);
    }
    Some(out)
}

/// Consulta o OSV com as bibliotecas de versão exata. Só nome, ecossistema e versão saem.
pub(crate) async fn correlate(
    scan: &mut Scan,
    location: &str,
    cancel: &CancellationToken,
) -> Result<(), String> {
    if !scan.config.allow_osv {
        return Ok(());
    }
    let queries: Vec<Technology> = scan
        .inventory
        .technologies
        .iter()
        .filter(|t| t.version.is_some() && t.package.is_some())
        .take(30)
        .cloned()
        .collect();
    if queries.is_empty() {
        return Ok(());
    }
    match query(&queries, cancel).await {
        Ok(results) => {
            let mut total = 0;
            for (t, ids) in queries.iter().zip(results) {
                for id in ids {
                    total += 1;
                    let mut f = Finding::at(
                        "tech.known-vulnerability",
                        location,
                        &format!("{} {}: {id}", t.name, t.version.as_deref().unwrap_or("")),
                        Severity::Unrated,
                        &format!(
                            "A base OSV associa {id} à versão {} de {} (lida do {}). Sem nota atribuída: confira a gravidade no advisory.",
                            t.version.as_deref().unwrap_or(""),
                            t.package.as_deref().unwrap_or(""),
                            t.source
                        ),
                        "A versão em uso tem falha pública registrada. O risco real depende de o site usar a parte afetada da biblioteca.",
                        "Leia o advisory, atualize para a versão corrigida e publique o build de novo.",
                        &format!("https://osv.dev/vulnerability/{id}"),
                    )
                    .with_parameter(&format!("{}@{id}", t.name));
                    f.confidence = Confidence::Firm;
                    scan.findings.push(f);
                }
            }
            scan.log(
                "osv.done",
                &format!(
                    "OSV consultado com {} biblioteca(s) (só nome e versão); {total} advisory(s).",
                    queries.len()
                ),
                LogLevel::Info,
            );
        }
        Err(e) if e == "cancelled" => return Err(e),
        Err(e) => scan.log("osv.failed", &e, LogLevel::Warn),
    }
    Ok(())
}

async fn query(
    queries: &[Technology],
    cancel: &CancellationToken,
) -> Result<Vec<Vec<String>>, String> {
    let addresses: Vec<SocketAddr> = tokio::select! { biased;
        _ = cancel.cancelled() => return Err("cancelled".into()),
        r = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(("api.osv.dev", 443))) =>
            r.map_err(|_| "OSV: timeout de DNS.")?.map_err(|_| "OSV: falha de DNS.")?.collect(),
    };
    if addresses.is_empty()
        || addresses.len() > 64
        || addresses.iter().any(|a| !address_allowed(a.ip(), false))
    {
        return Err("OSV: endereço do serviço recusado pela política.".into());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs("api.osv.dev", &addresses)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(12))
        .user_agent(concat!("Qypher/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "OSV: cliente indisponível.")?;
    let body = json!({"queries": queries.iter().map(|t| json!({
        "package": {"name": t.package, "ecosystem": "npm"},
        "version": t.version,
    })).collect::<Vec<_>>()});
    let mut response = tokio::select! { biased;
        _ = cancel.cancelled() => return Err("cancelled".into()),
        r = client.post("https://api.osv.dev/v1/querybatch").json(&body).send() =>
            r.map_err(|_| "OSV: falha de conexão ou timeout; versões não correlacionadas.")?,
    };
    if !response.status().is_success() {
        return Err("OSV: o serviço respondeu erro; versões não correlacionadas.".into());
    }
    let mut data = vec![];
    loop {
        let next = tokio::select! { biased;
            _ = cancel.cancelled() => return Err("cancelled".into()),
            r = response.chunk() => r.map_err(|_| "OSV: resposta incompleta.")?,
        };
        let Some(bytes) = next else { break };
        if data.len() + bytes.len() > 4 * 1024 * 1024 {
            return Err("OSV: resposta acima de 4 MiB.".into());
        }
        data.extend_from_slice(&bytes);
    }
    let value: Value = serde_json::from_slice(&data).map_err(|_| "OSV: JSON inválido.")?;
    osv_ids(&value, queries.len())
        .ok_or_else(|| "OSV: formato inesperado; nenhuma conclusão tirada.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_banners_give_exact_versions() {
        let bundle = "/*! jQuery v3.4.1 | (c) OpenJS Foundation */\n/*!\n  * Bootstrap v4.3.1 (https://getbootstrap.com/)\n */\n/** @license React v16.14.0 */";
        let found = from_bundle(bundle);
        let v = |n: &str| {
            found
                .iter()
                .find(|t| t.name == n)
                .and_then(|t| t.version.clone())
        };
        assert_eq!(v("jQuery").as_deref(), Some("3.4.1"));
        assert_eq!(v("Bootstrap").as_deref(), Some("4.3.1"));
        assert_eq!(v("React").as_deref(), Some("16.14.0"));
        // "version : 2.29" sem "moment.js" por perto não é Moment.
        assert!(from_bundle("//! version : 2.29.1").is_empty());
        // Versão ausente ou malformada não vira tecnologia com versão.
        assert!(from_bundle("jQuery vX").is_empty());
    }

    #[test]
    fn old_banner_versions_reuse_the_outdated_table() {
        let jq = &from_bundle("/*! jQuery v3.4.1 */")[0];
        assert_eq!(outdated(jq).map(|o| o.0), Some("jQuery"));
        let new = &from_bundle("/*! jQuery v3.7.1 */")[0];
        assert!(outdated(new).is_none());
    }

    #[test]
    fn cms_and_frameworks_from_html() {
        let names: Vec<_> = from_html("<link href=\"/wp-content/themes/x/style.css\"><script src=\"/_next/static/a.js\"></script>")
            .into_iter()
            .map(|t| t.name)
            .collect();
        assert_eq!(names, vec!["WordPress", "Next.js"]);
        assert!(from_html("<p>wordpress é legal</p>").is_empty());
    }

    #[test]
    fn osv_response_is_validated_before_use() {
        let ok = json!({"results": [{"vulns": [{"id": "GHSA-gxr4-xjj5-5px2"}]}, {}]});
        assert_eq!(
            osv_ids(&ok, 2),
            Some(vec![vec!["GHSA-gxr4-xjj5-5px2".to_string()], vec![]])
        );
        assert_eq!(osv_ids(&ok, 3), None, "lote com tamanho diferente");
        assert_eq!(osv_ids(&json!({"results": [{"vulns": "x"}]}), 1), None);
        let odd = json!({"results": [{"vulns": [{"id": "<script>"}]}]});
        assert_eq!(osv_ids(&odd, 1), Some(vec![vec![]]));
    }

    #[tokio::test]
    async fn osv_is_never_contacted_without_permission() {
        let mut scan = Scan::new(scanner_core::ScanConfig {
            project_id: "t".into(),
            url: "https://site.example/".into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/".into(),
            max_requests: 10,
            max_redirects: 0,
            timeout_seconds: 5,
            discovery: true,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        });
        scan.inventory.technologies = from_bundle("/*! jQuery v3.4.1 */");
        // allow_osv falso: retorna sem rede nem log.
        correlate(
            &mut scan,
            "https://site.example/",
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert!(!scan.logs.iter().any(|l| l.event.starts_with("osv")));
        assert!(scan.findings.is_empty());
    }
}
