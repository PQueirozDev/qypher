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

/// Bibliotecas que costumam vir com a versão no nome do arquivo: (nome, pacote npm).
const FILE_LIBRARIES: [(&str, &str); 8] = [
    ("jQuery", "jquery"),
    ("Bootstrap", "bootstrap"),
    ("Lodash", "lodash"),
    ("Moment.js", "moment"),
    ("Vue.js", "vue"),
    ("AngularJS", "angular"),
    ("Handlebars", "handlebars"),
    ("DOMPurify", "dompurify"),
];

/// Nome de pacote npm válido (com escopo opcional).
fn npm_name(name: &str) -> bool {
    let bare = name.strip_prefix('@').unwrap_or(name);
    (1..=100).contains(&name.len())
        && bare.split('/').count() <= 2
        && bare
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._/".contains(&b))
}

fn display(package: &str) -> String {
    FILE_LIBRARIES
        .iter()
        .find(|(_, p)| *p == package)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| package.to_string())
}

/// Biblioteca e versão exata pelo endereço de um script: jsdelivr/unpkg (`pacote@1.2.3`),
/// cdnjs (`/ajax/libs/<lib>/<versão>/`) ou nome de arquivo (`jquery-3.4.1.min.js`).
pub(crate) fn from_script_url(url: &url::Url) -> Option<Technology> {
    let path = url.path().to_ascii_lowercase();
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let tech = |package: String, version: String| Technology {
        name: display(&package),
        version: Some(version),
        source: "endereço do script".into(),
        package: Some(package),
    };
    // jsdelivr (/npm/pacote@versão/…) e unpkg (/pacote@versão/…), com escopo opcional.
    for (i, segment) in segments.iter().enumerate() {
        let Some((name, version)) = segment.rsplit_once('@') else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let package = match segments.get(i.wrapping_sub(1)) {
            Some(scope) if i > 0 && scope.starts_with('@') => format!("{scope}/{name}"),
            _ => name.to_string(),
        };
        if let Some(version) = version_at(version).filter(|v| v.split('.').count() == 3) {
            if npm_name(&package) {
                return Some(tech(package, version));
            }
        }
        return None;
    }
    // cdnjs: /ajax/libs/<lib>/<versão>/arquivo
    if url.host_str() == Some("cdnjs.cloudflare.com") {
        if let ["ajax", "libs", lib, version, ..] = segments.as_slice() {
            let package = match *lib {
                "twitter-bootstrap" => "bootstrap".to_string(),
                other => other.trim_end_matches(".js").to_string(),
            };
            let version = version_at(version)?;
            return npm_name(&package).then(|| tech(package, version));
        }
        return None;
    }
    // Nome do arquivo: jquery-3.4.1.min.js, bootstrap.4.1.0.js…
    let file = segments.last()?;
    for (_, package) in FILE_LIBRARIES {
        if let Some(rest) = file.strip_prefix(package) {
            if package == "jquery" && (rest.starts_with("-ui") || rest.starts_with(".ui")) {
                continue;
            }
            let rest = rest.trim_start_matches(['-', '.', '_', 'v']);
            if let Some(version) = version_at(rest).filter(|v| v.split('.').count() == 3) {
                return Some(tech(package.to_string(), version));
            }
        }
    }
    None
}

/// Bibliotecas com versão pelos `<script src>` da página.
pub(crate) fn from_scripts(body: &str, page: &url::Url) -> Vec<Technology> {
    let lower = body.to_ascii_lowercase();
    let mut out: Vec<Technology> = vec![];
    for tag in crate::page::tags(body, &lower, "script") {
        let Some(src) = crate::page::attr(tag, "src") else {
            continue;
        };
        let Ok(url) = page.join(src.trim()) else {
            continue;
        };
        if let Some(t) = from_script_url(&url) {
            if !out.iter().any(|e| e.name == t.name) && out.len() < 20 {
                out.push(t);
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

/// Gravidade publicada no advisory (GHSA: `database_specific.severity`).
pub(crate) fn advisory_severity(value: &Value) -> Option<Severity> {
    let level = value.get("database_specific")?.get("severity")?.as_str()?;
    match level.to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        _ => None,
    }
}

fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Critical => 5,
        Severity::High => 4,
        Severity::Medium => 3,
        Severity::Low => 2,
        Severity::Info => 1,
        Severity::Unrated => 0,
    }
}

/// Um advisory lido do OSV: ID, gravidade publicada (se houver) e resumo curto.
pub(crate) type Advisory = (String, Option<Severity>, Option<String>);

/// Um achado por biblioteca e versão, com os advisories dela. A gravidade é a maior
/// publicada; sem nenhuma publicada, fica Média e o texto diz isso.
pub(crate) fn known_vulnerability(
    t: &Technology,
    advisories: &[Advisory],
    location: &str,
) -> Finding {
    let version = t.version.as_deref().unwrap_or("");
    let package = t.package.as_deref().unwrap_or(&t.name);
    let worst = advisories
        .iter()
        .filter_map(|(_, s, _)| s.clone())
        .max_by_key(severity_rank);
    let listed: Vec<String> = advisories
        .iter()
        .take(10)
        .map(|(id, s, _)| match s {
            Some(s) => format!("{id} ({})", s.label().to_lowercase()),
            None => format!("{id} (gravidade não publicada)"),
        })
        .collect();
    let summary = advisories
        .iter()
        .filter(|(_, s, _)| {
            s.is_some() && s.as_ref().map(severity_rank) == worst.as_ref().map(severity_rank)
        })
        .find_map(|(_, _, summary)| summary.clone())
        .map(|s| format!(" Mais grave: {s}."))
        .unwrap_or_default();
    let more = advisories.len().saturating_sub(10);
    let mut f = Finding::at(
        "tech.known-vulnerability",
        location,
        &format!(
            "{} {version} tem {} falha(s) conhecida(s)",
            t.name,
            advisories.len()
        ),
        worst.clone().unwrap_or(Severity::Medium),
        &format!(
            "OSV associa à versão {version} de {package} (lida do {}): {}{}.{summary}",
            t.source,
            listed.join(", "),
            if more > 0 { format!(" e mais {more}") } else { String::new() }
        ),
        if worst.is_some() {
            "A versão em uso tem falhas públicas registradas. O risco real depende de o site usar a parte afetada da biblioteca."
        } else {
            "A versão em uso tem falhas públicas registradas, sem gravidade publicada; a nota Média é uma estimativa. O risco real depende de o site usar a parte afetada."
        },
        "Atualize para a versão corrigida indicada nos advisories e publique o build de novo.",
        &format!("https://osv.dev/vulnerability/{}", advisories.first().map(|a| a.0.as_str()).unwrap_or("")),
    )
    .with_parameter(&format!("{package}@{version}"));
    for (id, _, _) in advisories.iter().skip(1).take(4) {
        f.references
            .push(format!("https://osv.dev/vulnerability/{id}"));
    }
    f.confidence = Confidence::Firm;
    f
}

/// Consulta o OSV com as bibliotecas de versão exata. Só nome, ecossistema e versão saem;
/// depois, os detalhes de até 10 advisories (pelo ID) para saber a gravidade.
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
    let outcome = async {
        let client = osv_client(cancel).await?;
        let results = query(&client, &queries, cancel).await?;
        let mut budget = 10usize;
        let mut found = vec![];
        for (t, ids) in queries.iter().zip(results) {
            if ids.is_empty() {
                continue;
            }
            let mut advisories: Vec<Advisory> = vec![];
            for id in ids {
                let (severity, summary) = if budget > 0 {
                    budget -= 1;
                    match details(&client, &id, cancel).await {
                        Ok(v) => (
                            advisory_severity(&v),
                            v.get("summary")
                                .and_then(|s| s.as_str())
                                .map(|s| scanner_core::clean(s, 160)),
                        ),
                        Err(e) if e == "cancelled" => return Err(e),
                        Err(_) => (None, None),
                    }
                } else {
                    (None, None)
                };
                advisories.push((id, severity, summary));
            }
            found.push((t.clone(), advisories));
        }
        Ok::<_, String>(found)
    }
    .await;
    match outcome {
        Ok(found) => {
            let total: usize = found.iter().map(|(_, a)| a.len()).sum();
            for (t, advisories) in &found {
                scan.findings
                    .push(known_vulnerability(t, advisories, location));
            }
            scan.log(
                "osv.done",
                &format!(
                    "OSV consultado com {} biblioteca(s) (só nome e versão); {total} advisory(s) em {} biblioteca(s).",
                    queries.len(),
                    found.len()
                ),
                LogLevel::Info,
            );
        }
        Err(e) if e == "cancelled" => return Err(e),
        Err(e) => scan.log("osv.failed", &e, LogLevel::Warn),
    }
    Ok(())
}

/// Cliente só para api.osv.dev: DNS resolvido e conferido antes, fixado, sem proxy e sem
/// seguir redirecionamentos.
async fn osv_client(cancel: &CancellationToken) -> Result<reqwest::Client, String> {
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
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs("api.osv.dev", &addresses)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(12))
        .user_agent(concat!("Qypher/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "OSV: cliente indisponível.".into())
}

/// Envia um pedido ao OSV e lê o JSON da resposta (até 4 MiB).
async fn osv_json(
    request: reqwest::RequestBuilder,
    cancel: &CancellationToken,
) -> Result<Value, String> {
    let mut response = tokio::select! { biased;
        _ = cancel.cancelled() => return Err("cancelled".into()),
        r = request.send() => r.map_err(|_| "OSV: falha de conexão ou timeout; versões não correlacionadas.".to_string())?,
    };
    if !response.status().is_success() {
        return Err("OSV: o serviço respondeu erro; versões não correlacionadas.".into());
    }
    let mut data = vec![];
    loop {
        let next = tokio::select! { biased;
            _ = cancel.cancelled() => return Err("cancelled".into()),
            r = response.chunk() => r.map_err(|_| "OSV: resposta incompleta.".to_string())?,
        };
        let Some(bytes) = next else { break };
        if data.len() + bytes.len() > 4 * 1024 * 1024 {
            return Err("OSV: resposta acima de 4 MiB.".into());
        }
        data.extend_from_slice(&bytes);
    }
    serde_json::from_slice(&data).map_err(|_| "OSV: JSON inválido.".into())
}

async fn query(
    client: &reqwest::Client,
    queries: &[Technology],
    cancel: &CancellationToken,
) -> Result<Vec<Vec<String>>, String> {
    let body = json!({"queries": queries.iter().map(|t| json!({
        "package": {"name": t.package, "ecosystem": "npm"},
        "version": t.version,
    })).collect::<Vec<_>>()});
    let request = client
        .post("https://api.osv.dev/v1/querybatch")
        .header("content-type", "application/json")
        .body(body.to_string());
    let value = osv_json(request, cancel).await?;
    osv_ids(&value, queries.len())
        .ok_or_else(|| "OSV: formato inesperado; nenhuma conclusão tirada.".into())
}

/// Detalhes de um advisory pelo ID (já validado em `osv_ids`: só letras, números e `-_.`).
async fn details(
    client: &reqwest::Client,
    id: &str,
    cancel: &CancellationToken,
) -> Result<Value, String> {
    osv_json(
        client.get(format!("https://api.osv.dev/v1/vulns/{id}")),
        cancel,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_urls_give_exact_versions() {
        let at = |u: &str| from_script_url(&url::Url::parse(u).unwrap());
        let t =
            at("https://cdn.jsdelivr.net/npm/bootstrap@4.1.0/dist/js/bootstrap.min.js").unwrap();
        assert_eq!(
            (t.name.as_str(), t.version.as_deref(), t.package.as_deref()),
            ("Bootstrap", Some("4.1.0"), Some("bootstrap"))
        );
        let t = at("https://unpkg.com/@popperjs/core@2.11.8/dist/umd/popper.min.js").unwrap();
        assert_eq!(t.package.as_deref(), Some("@popperjs/core"));
        let t = at("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js").unwrap();
        assert_eq!(
            (t.name.as_str(), t.version.as_deref()),
            ("jQuery", Some("3.4.1"))
        );
        let t =
            at("https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.15/lodash.min.js").unwrap();
        assert_eq!(t.package.as_deref(), Some("lodash"));
        let t = at("https://site.example/js/jquery-3.4.1.min.js").unwrap();
        assert_eq!(t.version.as_deref(), Some("3.4.1"));
        for none in [
            "https://site.example/js/jquery-ui-1.12.1.min.js",
            "https://unpkg.com/react@latest/umd/react.production.min.js",
            "https://site.example/app.js",
            "https://site.example/js/jquery.min.js",
        ] {
            assert!(at(none).is_none(), "{none}");
        }
        let html = r#"<script src="https://cdn.jsdelivr.net/npm/vue@2.6.10/dist/vue.js"></script><script src="/app.js"></script>"#;
        let found = from_scripts(html, &url::Url::parse("https://site.example/").unwrap());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Vue.js");
    }

    #[test]
    fn advisories_are_grouped_per_library_with_the_worst_published_severity() {
        assert_eq!(
            advisory_severity(&json!({"database_specific": {"severity": "MODERATE"}})),
            Some(Severity::Medium)
        );
        assert_eq!(
            advisory_severity(&json!({"database_specific": {"severity": "?"}})),
            None
        );
        assert_eq!(advisory_severity(&json!({})), None);
        let lodash = Technology {
            name: "Lodash".into(),
            version: Some("4.17.15".into()),
            source: "bundle".into(),
            package: Some("lodash".into()),
        };
        let f = known_vulnerability(
            &lodash,
            &[
                (
                    "GHSA-aaaa".into(),
                    Some(Severity::Medium),
                    Some("ReDoS".into()),
                ),
                (
                    "GHSA-bbbb".into(),
                    Some(Severity::High),
                    Some("Prototype pollution".into()),
                ),
                ("CVE-2020-1".into(), None, None),
            ],
            "https://site.example/",
        );
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.parameter.as_deref(), Some("lodash@4.17.15"));
        assert!(f.evidence.contains("GHSA-bbbb (alta)"), "{}", f.evidence);
        assert!(f.evidence.contains("CVE-2020-1 (gravidade não publicada)"));
        assert!(f.evidence.contains("Mais grave: Prototype pollution"));
        assert_eq!(f.references.len(), 3);
        let unknown = known_vulnerability(
            &lodash,
            &[("GHSA-cccc".into(), None, None)],
            "https://site.example/",
        );
        assert_eq!(unknown.severity, Severity::Medium);
        assert!(unknown.impact.contains("estimativa"));
    }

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
