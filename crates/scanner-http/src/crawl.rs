//! Rastreamento controlado (varredura profunda): segue links da própria origem, dentro do
//! prefixo autorizado, e monta o inventário de páginas, endpoints, formulários e parâmetros.
//!
//! Limites: profundidade 2, até `MAX_PAGES` páginas e uma fração do orçamento. Só GET, sem
//! query (a política recusa parâmetros), sem enviar formulários e sem seguir links que
//! possam mudar algo no site (sair, excluir, cancelar, pagar…). Cada página é buscada uma
//! vez só (cache por caminho) e o corpo é descartado depois da análise.

use crate::discovery::{self, check};
use crate::page;
use reqwest::{Client, Method};
use scanner_core::{
    CheckStatus, Confidence, Endpoint, Finding, FormInfo, HttpObservation, Inventory, LogLevel,
    Parameter, Scan, Severity,
};
use std::collections::{BTreeSet, VecDeque};
use tokio_util::sync::CancellationToken;
use url::Url;

pub(crate) const MAX_PAGES: usize = 20;
const MAX_DEPTH: u8 = 2;
const MAX_FORMS: usize = 30;
const MAX_PARAMETERS: usize = 60;
const MAX_ENDPOINTS: usize = 120;
const ID: &str = "crawl.pages";

/// Caminhos que podem mudar estado mesmo com GET. Nunca são chamados.
const STATE_WORDS: [&str; 12] = [
    "delete",
    "remove",
    "destroy",
    "excluir",
    "apagar",
    "remover",
    "cancel",
    "unsubscribe",
    "descadastr",
    "purchase",
    "comprar",
    "pagar",
];
/// Saída da sessão: inofensiva sem sessão, mas o rastreamento não tem por que visitar.
const LOGOUT_WORDS: [&str; 4] = ["logout", "logoff", "signout", "sair"];

/// Extensões que não são páginas HTML: não gastam orçamento do rastreamento.
const SKIP_EXTENSIONS: [&str; 24] = [
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".mjs", ".map",
    ".pdf", ".zip", ".gz", ".rar", ".7z", ".mp4", ".webm", ".mp3", ".woff", ".woff2", ".ttf",
    ".xml", ".json",
];

/// Nomes de parâmetro cujo valor nunca é guardado como exemplo.
const SECRET_NAMES: [&str; 10] = [
    "token", "secret", "senha", "password", "pass", "key", "auth", "session", "code", "sig",
];

/// Nomes de parâmetro que costumam carregar credencial: na URL, o valor fica no histórico,
/// nos logs e no Referer.
const CREDENTIAL_WORDS: [&str; 9] = [
    "token", "password", "passwd", "senha", "secret", "apikey", "api_key", "api-key", "jwt",
];
const CREDENTIAL_NAMES: [&str; 4] = ["session", "sessionid", "session_id", "sid"];

/// Extensões de arquivo estático: nunca são rotas de página ou de API.
const STATIC_EXTENSIONS: [&str; 22] = [
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".mjs", ".map",
    ".pdf", ".zip", ".gz", ".mp4", ".webm", ".mp3", ".woff", ".woff2", ".ttf", ".eot", ".otf",
];
/// Pastas de arquivos do build e de mídia: não são rotas.
const ASSET_PREFIXES: [&str; 14] = [
    "/static/",
    "/assets/",
    "/_next/",
    "/_nuxt/",
    "/images/",
    "/img/",
    "/fonts/",
    "/media/",
    "/build/",
    "/dist/",
    "/favicon",
    "/node_modules/",
    "/__webpack",
    "/sockjs-node",
];
/// Páginas internas do Next.js que aparecem no manifesto e não são rotas do site.
const NEXT_INTERNAL: [&str; 6] = [
    "/_app",
    "/_error",
    "/_document",
    "/_middleware",
    "/404",
    "/500",
];
/// Segmentos que indicam área administrativa ou interna.
const INTERNAL_WORDS: [&str; 11] = [
    "admin",
    "internal",
    "interno",
    "debug",
    "staging",
    "backoffice",
    "painel",
    "superadmin",
    "management",
    "console",
    "dashboard-admin",
];
const MAX_ROUTES_PER_BUNDLE: usize = 60;

/// O link pode mudar algo no site (excluir, cancelar, pagar…).
pub(crate) fn changes_state(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    STATE_WORDS.iter().any(|w| path.contains(w))
}

/// O rastreamento não visita: muda estado ou encerra sessão.
pub(crate) fn risky(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    changes_state(path) || LOGOUT_WORDS.iter().any(|w| lower.contains(w))
}

fn is_page_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    !SKIP_EXTENSIONS.iter().any(|e| path.ends_with(e))
}

/// URL sem query nem fragmento.
fn bare(url: &Url) -> Url {
    let mut u = url.clone();
    u.set_query(None);
    u.set_fragment(None);
    u
}

/// Literal de rota: caminho da própria origem, sem query, com cara de rota (não de arquivo).
fn route_path(literal: &str, origin: &Url) -> Option<String> {
    let literal = literal.trim();
    let path = if literal.starts_with("http://") || literal.starts_with("https://") {
        let url = Url::parse(literal).ok()?;
        if url.origin() != origin.origin() {
            return None;
        }
        url.path().to_string()
    } else if literal.starts_with('/') && !literal.starts_with("//") {
        literal.to_string()
    } else {
        return None;
    };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let lower = path.to_ascii_lowercase();
    let valid = (2..=120).contains(&path.len())
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~:[]{}@%".contains(&b))
        && path.bytes().any(|b| b.is_ascii_alphabetic())
        && !STATIC_EXTENSIONS.iter().any(|e| lower.ends_with(e))
        && !ASSET_PREFIXES.iter().any(|p| lower.starts_with(p))
        && !risky(&lower);
    valid.then(|| path.to_string())
}

/// Parâmetro de rota no caminho (`{id}`, `:id`, `[slug]`, `*`): não é um endereço real.
pub(crate) fn has_placeholder(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains(['{', ':', '[', '*']) || lower.contains("%7b")
}

/// Caminho com cara de API mesmo fora de uma chamada (`"/api/users"`, `"/v1/me"`, `"/graphql"`).
pub(crate) fn api_like(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "/api"
        || lower.starts_with("/api/")
        || lower.starts_with("/graphql")
        || lower.starts_with("/rest/")
        || lower.split('/').nth(1).is_some_and(|s| {
            s.len() >= 2 && s.starts_with('v') && s[1..].bytes().all(|b| b.is_ascii_digit())
        })
}

/// Rota que sugere área administrativa ou interna (um segmento começa com a palavra).
pub(crate) fn internal_route(path: &str) -> bool {
    path.to_ascii_lowercase()
        .split('/')
        .any(|segment| INTERNAL_WORDS.iter().any(|w| segment.starts_with(w)))
}

/// Rotas citadas num bundle JavaScript, sem rede: chamadas de API (`fetch`, `axios`,
/// `$http`, `url:`/`baseURL:`), caminhos `/api/…`, `/v1/…` e `/graphql`, rotas de router
/// (`path: "/…"`) e as páginas do `_buildManifest.js` do Next.js. Nada é chamado aqui.
pub(crate) fn routes_from_bundle(source: &str, bundle: &Url) -> Vec<Endpoint> {
    let manifest = bundle.path().ends_with("_buildManifest.js");
    let bytes = source.as_bytes();
    let mut out: BTreeSet<Endpoint> = BTreeSet::new();
    let mut i = 0;
    while i < bytes.len() && out.len() < MAX_ROUTES_PER_BUNDLE {
        let quote = bytes[i];
        if !matches!(quote, b'"' | b'\'' | b'`') || !matches!(bytes.get(i + 1), Some(b'/' | b'h')) {
            i += 1;
            continue;
        }
        // Literal até a aspa igual, sem escapes, sem quebra de linha e curto.
        let start = i + 1;
        let Some(len) = bytes[start..]
            .iter()
            .take(200)
            .position(|&b| b == quote || b == b'\n' || b == b'\\')
        else {
            i += 1;
            continue;
        };
        let end = start + len;
        if bytes[end] != quote {
            i = end;
            continue;
        }
        let literal = &source[start..end];
        let before = source[..i].trim_end();
        let mut from = before.len().saturating_sub(24);
        while !before.is_char_boundary(from) {
            from += 1;
        }
        let before = before[from..].to_ascii_lowercase();
        let after = source[end + 1..].trim_start();
        i = end + 1;
        if literal.contains("${") {
            continue;
        }
        let Some(path) = route_path(literal, bundle) else {
            continue;
        };
        let call = |name: &str| {
            before.ends_with(&format!(".{name}(")) || before.ends_with(&format!("axios.{name}("))
        };
        let method = ["get", "post", "put", "patch", "delete"]
            .into_iter()
            .find(|m| call(m))
            .map(|m| m.to_ascii_uppercase());
        let api_call = before.ends_with("fetch(")
            || before.ends_with("axios(")
            || before.ends_with("url:")
            || before.ends_with("baseurl:")
            || before.ends_with("url=")
            || method.is_some();
        let router = before.ends_with("path:") || before.ends_with("to:");
        let page = manifest && after.starts_with(':') && !NEXT_INTERNAL.contains(&path.as_str());
        if !(api_call || router || page || api_like(&path)) {
            continue;
        }
        let Ok(url) = bundle.join(&path) else {
            continue;
        };
        out.insert(Endpoint {
            method: method.unwrap_or_else(|| "GET".into()),
            url: url.to_string(),
        });
    }
    out.into_iter().collect()
}

/// Acrescenta endpoints ao inventário, sem repetir e dentro do limite.
pub(crate) fn add_endpoints(inventory: &mut Inventory, found: Vec<Endpoint>) {
    let mut endpoints: BTreeSet<Endpoint> = inventory.endpoints.drain(..).collect();
    endpoints.extend(found);
    inventory.endpoints = endpoints.into_iter().take(MAX_ENDPOINTS).collect();
}

/// Parâmetro com nome de credencial (o valor nunca é lido aqui).
fn credential_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    CREDENTIAL_WORDS.iter().any(|w| lower.contains(w)) || CREDENTIAL_NAMES.contains(&lower.as_str())
}

/// Credenciais que viajam na URL: links com parâmetro de credencial e formulários de senha
/// enviados por GET. Só nomes e caminhos; nenhum valor.
pub(crate) fn credentials_in_url(inventory: &Inventory) -> Option<Finding> {
    let path = |url: &str| {
        Url::parse(url)
            .map(|u| u.path().to_string())
            .unwrap_or_else(|_| url.to_string())
    };
    let links: Vec<(String, String)> = inventory
        .parameters
        .iter()
        .filter(|p| p.source == "query" && credential_name(&p.name))
        .map(|p| (p.name.clone(), p.endpoint.clone()))
        .collect();
    let forms: Vec<&FormInfo> = inventory
        .forms
        .iter()
        .filter(|f| f.password && f.method == "GET")
        .collect();
    let location = forms
        .first()
        .map(|f| f.page.clone())
        .or_else(|| links.first().map(|(_, e)| e.clone()))?;
    let mut parts = vec![];
    if !forms.is_empty() {
        let pages: Vec<String> = forms.iter().take(5).map(|f| path(&f.page)).collect();
        parts.push(format!(
            "formulário com campo de senha enviado por GET em {}",
            pages.join(", ")
        ));
    }
    if !links.is_empty() {
        let shown: Vec<String> = links
            .iter()
            .take(8)
            .map(|(name, endpoint)| {
                format!("{} ({})", scanner_core::clean(name, 40), path(endpoint))
            })
            .collect();
        parts.push(format!(
            "links com parâmetro de credencial: {}",
            shown.join(", ")
        ));
    }
    let mut f = Finding::at(
        "page.token-in-url",
        &location,
        "Credencial enviada na URL",
        if forms.is_empty() {
            Severity::Low
        } else {
            Severity::Medium
        },
        &format!("{}. Valores não lidos nem guardados.", parts.join("; ")),
        "O que vai na URL fica no histórico do navegador, nos logs do servidor, de proxies e de ferramentas de análise, e vaza no cabeçalho Referer para outros sites.",
        "Envie senhas e tokens no corpo de um POST ou em cabeçalho (Authorization). Para links mágicos ou de redefinição, use token de uso único com validade curta.",
        "CWE-598 Uso de GET com informação sensível — https://cwe.mitre.org/data/definitions/598.html",
    );
    f.confidence = if forms.is_empty() {
        Confidence::Tentative
    } else {
        Confidence::Firm
    };
    f.explanation = "Credenciais na URL são copiadas para lugares que ninguém protege como senha: histórico, logs, favoritos e o Referer enviado a terceiros.".into();
    Some(f)
}

/// O que se aprende de uma página HTML, sem rede.
#[derive(Default, Debug)]
pub(crate) struct PageFacts {
    pub links: Vec<Url>,
    pub forms: Vec<FormInfo>,
    pub parameters: Vec<Parameter>,
    pub endpoints: Vec<Endpoint>,
}

/// Lê links, formulários e parâmetros de uma página. Só da própria origem.
pub(crate) fn facts(body: &str, page_url: &Url) -> PageFacts {
    let lower = body.to_ascii_lowercase();
    let mut out = PageFacts::default();
    let page_bare = bare(page_url).to_string();
    for tag in page::tags(body, &lower, "a") {
        let Some(href) = page::attr(tag, "href") else {
            continue;
        };
        let href = href.trim();
        let lowered = href.to_ascii_lowercase();
        if href.is_empty()
            || href.starts_with('#')
            || ["javascript:", "mailto:", "tel:", "data:"]
                .iter()
                .any(|p| lowered.starts_with(p))
        {
            continue;
        }
        let Ok(mut url) = page_url.join(href) else {
            continue;
        };
        url.set_fragment(None);
        if url.origin() != page_url.origin() {
            continue;
        }
        let endpoint = bare(&url).to_string();
        for (name, value) in url.query_pairs() {
            out.parameters
                .push(parameter(&name, &value, "GET", &endpoint, "query"));
        }
        out.endpoints.push(Endpoint {
            method: "GET".into(),
            url: endpoint,
        });
        out.links.push(url);
    }
    for (start, _) in lower.match_indices("<form") {
        let after = lower.as_bytes().get(start + 5).copied();
        if !after.is_some_and(|b| b.is_ascii_whitespace() || b == b'>') {
            continue;
        }
        let end = lower[start..]
            .find("</form")
            .map(|e| start + e)
            .unwrap_or(lower.len());
        let (Some(html), Some(low)) = (body.get(start..end), lower.get(start..end)) else {
            continue;
        };
        let open = &html[..html.find('>').unwrap_or(html.len())];
        let method = page::attr(open, "method")
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| m == "POST")
            .unwrap_or_else(|| "GET".into());
        let action = page::attr(open, "action").unwrap_or_default();
        let Ok(action) = page_url.join(action.trim()) else {
            continue;
        };
        if action.origin() != page_url.origin() {
            continue;
        }
        let action = bare(&action).to_string();
        let mut fields = vec![];
        let mut password = false;
        for kind in ["input", "select", "textarea"] {
            for tag in page::tags(html, low, kind) {
                let Some(name) = page::attr(tag, "name") else {
                    continue;
                };
                let name = scanner_core::clean(name.trim(), 80);
                if name.is_empty() {
                    continue;
                }
                let input_type = page::attr(tag, "type")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(input_type.as_str(), "submit" | "button" | "image" | "reset") {
                    continue;
                }
                if input_type == "password" {
                    password = true;
                }
                let label = match input_type.as_str() {
                    "password" => format!("{name} (senha)"),
                    "hidden" => format!("{name} (oculto)"),
                    _ => name.clone(),
                };
                // Valores de formulário nunca entram no inventário.
                if input_type != "password" && input_type != "hidden" {
                    out.parameters
                        .push(parameter(&name, "", &method, &action, "form"));
                }
                fields.push(label);
            }
        }
        fields.truncate(40);
        out.endpoints.push(Endpoint {
            method: method.clone(),
            url: action.clone(),
        });
        out.forms.push(FormInfo {
            page: page_bare.clone(),
            method,
            action,
            fields,
            password,
        });
        if out.forms.len() >= MAX_FORMS {
            break;
        }
    }
    out
}

fn parameter(name: &str, value: &str, method: &str, endpoint: &str, source: &str) -> Parameter {
    let name = scanner_core::clean(name, 80);
    let lowered = name.to_ascii_lowercase();
    let secret = SECRET_NAMES.iter().any(|s| lowered.contains(s));
    Parameter {
        sample: if secret || source != "query" {
            String::new()
        } else {
            scanner_core::clean(value, 120)
        },
        name,
        method: method.into(),
        endpoint: endpoint.into(),
        source: source.into(),
    }
}

/// Acrescenta fatos de uma página ao inventário, sem repetir e dentro dos limites.
pub(crate) fn merge(inventory: &mut Inventory, page_url: &Url, facts: &PageFacts) {
    let page = bare(page_url).to_string();
    if !inventory.pages.contains(&page) {
        inventory.pages.push(page.clone());
    }
    let mut endpoints: BTreeSet<Endpoint> = inventory.endpoints.drain(..).collect();
    endpoints.insert(Endpoint {
        method: "GET".into(),
        url: page,
    });
    endpoints.extend(facts.endpoints.iter().cloned());
    inventory.endpoints = endpoints.into_iter().take(MAX_ENDPOINTS).collect();
    for form in &facts.forms {
        let known = inventory
            .forms
            .iter()
            .any(|f| f.method == form.method && f.action == form.action && f.fields == form.fields);
        if !known && inventory.forms.len() < MAX_FORMS {
            inventory.forms.push(form.clone());
        }
    }
    for p in &facts.parameters {
        let known = inventory
            .parameters
            .iter()
            .any(|q| q.name == p.name && q.method == p.method && q.endpoint == p.endpoint);
        if !known && inventory.parameters.len() < MAX_PARAMETERS {
            inventory.parameters.push(p.clone());
        }
    }
}

/// Achado de página já registrado (mesmo detector e mesma evidência) em outra página:
/// um script sem SRI repetido em todas as páginas vira um achado só.
fn repeated(existing: &[Finding], f: &Finding) -> bool {
    existing
        .iter()
        .any(|e| e.detector_id == f.detector_id && e.evidence == f.evidence)
}

/// Rastreia a partir da página inicial (já lida). Devolve os scripts da própria origem
/// achados nas outras páginas, para a análise de bundles.
pub(crate) async fn crawl(
    scan: &mut Scan,
    mut known_cookies: BTreeSet<String>,
    start: &Url,
    start_body: &str,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<Vec<Url>, String> {
    let first = facts(start_body, start);
    merge(&mut scan.inventory, start, &first);
    let remaining = scan.config.max_requests.saturating_sub(scan.request_count) as usize;
    // Uma fração do orçamento: o catálogo de exposição e os testes ativos vêm depois.
    let budget = MAX_PAGES.min(remaining / 8);
    let mut visited: BTreeSet<String> = BTreeSet::from([bare(start).path().to_string()]);
    let mut queue: VecDeque<(Url, u8)> = VecDeque::new();
    let config = scan.config.clone();
    let mut enqueue = |queue: &mut VecDeque<(Url, u8)>, links: &[Url], depth: u8| {
        for link in links {
            let target = bare(link);
            let path = target.path().to_string();
            if depth > MAX_DEPTH
                || risky(&path)
                || !is_page_path(&path)
                || config.check_url(&target).is_err()
                || !visited.insert(path)
            {
                continue;
            }
            queue.push_back((target, depth));
        }
    };
    enqueue(&mut queue, &first.links, 1);
    let mut fetched = 0usize;
    let mut scripts = vec![];
    let mut broken = vec![];
    while let Some((target, depth)) = queue.pop_front() {
        if fetched >= budget {
            break;
        }
        fetched += 1;
        let Some(response) =
            discovery::send(scan, client, cancel, ID, Method::GET, &target, None).await?
        else {
            continue;
        };
        if matches!(response.status().as_u16(), 404 | 410) {
            broken.push(target.path().to_string());
        }
        // Cookies que nascem em outras páginas (login, área logada) também são avaliados.
        let (headers, mut cookies) = crate::header_facts(response.headers());
        cookies.retain(|c| known_cookies.insert(c.name.clone()));
        if !cookies.is_empty() {
            let observation = HttpObservation {
                url: target.to_string(),
                status: response.status().as_u16(),
                elapsed_ms: 0,
                headers,
                cookies,
                tls: None,
                tls_probe: None,
            };
            for check in crate::detectors::analyze(&observation)
                .into_iter()
                .filter(|c| c.detector_id.starts_with("cookies."))
            {
                for finding in check.findings {
                    if !repeated(&scan.findings, &finding) {
                        scan.findings.push(finding);
                    }
                }
            }
        }
        let html = response.status().is_success()
            && response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("html"));
        if !html {
            continue;
        }
        let Some(body) =
            discovery::read_for_check(scan, ID, &target, response, discovery::PAGE_LIMIT, cancel)
                .await?
        else {
            continue;
        };
        let body = String::from_utf8_lossy(&body.bytes);
        let found = facts(&body, &target);
        merge(&mut scan.inventory, &target, &found);
        crate::tech::remember(scan, crate::tech::from_scripts(&body, &target));
        for finding in page::analyze(&body, &target) {
            if !repeated(&scan.findings, &finding) {
                scan.findings.push(finding);
            }
        }
        for finding in crate::quality::page(&body, &target) {
            // Um achado por tipo de melhoria: o mesmo modelo de página repete o problema.
            if !scan
                .findings
                .iter()
                .any(|f| f.detector_id == finding.detector_id)
            {
                scan.findings.push(finding);
            }
        }
        scripts.extend(page::same_origin_scripts(&body, &target));
        enqueue(&mut queue, &found.links, depth + 1);
    }
    scan.findings
        .extend(crate::quality::broken_links(start, &broken));
    if let Some(f) = credentials_in_url(&scan.inventory) {
        scan.findings.push(f);
    }
    let left = queue.len();
    let pages = scan.inventory.pages.len();
    scan.checks.push(check(
        ID,
        start,
        CheckStatus::Passed,
        &format!(
            "{} página(s) no inventário, {} formulário(s), {} parâmetro(s){}.",
            pages,
            scan.inventory.forms.len(),
            scan.inventory.parameters.len(),
            if left > 0 {
                format!("; {left} link(s) não visitados pelo limite do rastreamento")
            } else {
                String::new()
            }
        ),
        None,
    ));
    scan.log(
        "crawl.done",
        &format!(
            "Rastreamento: {fetched} página(s) buscada(s); corpos descartados após a análise."
        ),
        LogLevel::Info,
    );
    scripts.sort();
    scripts.dedup();
    Ok(scripts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_routes_come_from_calls_routers_and_the_next_manifest() {
        let bundle = Url::parse("https://site.example/assets/app.js").unwrap();
        let js = r#"fetch("/api/users/me");axios.post('/api/pedidos',d);x={url:"/v1/profile"};
            r=[{path:"/admin/usuarios"}];fetch(`${base}/api/segredo`);fetch("https://outro.example/api/x");
            fetch("https://site.example/api/v2/me");a="/static/logo.png";b="/sobre";c="/api/delete-user";
            re="/\d+/";axios.get("/api/users/:id")"#;
        let routes = routes_from_bundle(js, &bundle);
        let has = |m: &str, p: &str| {
            routes
                .iter()
                .any(|e| e.method == m && e.url == format!("https://site.example{p}"))
        };
        assert!(has("GET", "/api/users/me"), "{routes:?}");
        assert!(has("POST", "/api/pedidos"), "{routes:?}");
        assert!(has("GET", "/v1/profile"), "{routes:?}");
        assert!(has("GET", "/admin/usuarios"), "{routes:?}");
        assert!(has("GET", "/api/v2/me"), "{routes:?}");
        assert!(has("GET", "/api/users/:id"), "{routes:?}");
        for absent in [
            "segredo",
            "outro.example",
            "logo.png",
            "/sobre",
            "delete-user",
            "\\d",
        ] {
            assert!(
                !routes.iter().any(|e| e.url.contains(absent)),
                "{absent}: {routes:?}"
            );
        }
        let manifest =
            Url::parse("https://site.example/_next/static/abc/_buildManifest.js").unwrap();
        let js = r#"self.__BUILD_MANIFEST={__rewrites:{},"/":["a.js"],"/painel/relatorios":["b.js"],"/_app":["c.js"],sortedPages:["/","/_app"]}"#;
        // Texto multibyte logo antes do literal não pode quebrar a leitura.
        assert!(
            !routes_from_bundle("const título = 'ação'; fetch(\"/api/x\")", &bundle).is_empty()
        );
        let routes = routes_from_bundle(js, &manifest);
        assert!(
            routes.iter().any(|e| e.url.ends_with("/painel/relatorios")),
            "{routes:?}"
        );
        assert!(
            !routes.iter().any(|e| e.url.ends_with("/_app")),
            "{routes:?}"
        );
        assert!(internal_route("/painel/relatorios") && !internal_route("/produtos"));
        assert!(has_placeholder("/api/users/:id") && has_placeholder("/api/users/%7Bid%7D"));
        assert!(api_like("/v2/me") && api_like("/api") && !api_like("/vendas"));
    }

    #[test]
    fn credentials_in_urls_report_names_never_values() {
        let mut inv = Inventory::default();
        inv.parameters.push(Parameter {
            name: "token".into(),
            method: "GET".into(),
            endpoint: "https://site.example/app/conta".into(),
            source: "query".into(),
            sample: "abc123".into(),
        });
        let f = credentials_in_url(&inv).unwrap();
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.confidence, Confidence::Tentative);
        assert!(f.evidence.contains("token (/app/conta)") && !f.evidence.contains("abc123"));
        inv.forms.push(FormInfo {
            page: "https://site.example/login".into(),
            method: "GET".into(),
            action: "https://site.example/entrar".into(),
            fields: vec!["usuario".into(), "senha (senha)".into()],
            password: true,
        });
        let f = credentials_in_url(&inv).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.confidence, Confidence::Firm);
        assert_eq!(f.category, "Segredos");
        assert!(credentials_in_url(&Inventory::default()).is_none());
    }

    fn page() -> Url {
        Url::parse("https://site.example/app/").unwrap()
    }

    #[test]
    fn reads_links_forms_and_parameters_without_values_of_secrets() {
        let html = r#"
            <a href="/app/produtos?id=42&cat=livros">Produtos</a>
            <a href="/app/conta?token=abc123">Conta</a>
            <a href="https://outro.example/x?id=1">Fora</a>
            <a href="javascript:void(0)">js</a>
            <a href="mailto:a@b.c">mail</a>
            <form method="post" action="/app/login">
              <input name="email" type="email">
              <input name="senha" type="password">
              <input name="csrf" type="hidden" value="segredo-do-form">
              <button type="submit">Entrar</button>
            </form>
            <form action="/app/busca"><input name="q"></form>
        "#;
        let f = facts(html, &page());
        assert_eq!(f.links.len(), 2, "só links da própria origem");
        let id = f.parameters.iter().find(|p| p.name == "id").unwrap();
        assert_eq!((id.sample.as_str(), id.method.as_str()), ("42", "GET"));
        let token = f.parameters.iter().find(|p| p.name == "token").unwrap();
        assert!(token.sample.is_empty(), "valor de token nunca é guardado");
        assert_eq!(f.forms.len(), 2);
        let login = &f.forms[0];
        assert_eq!(login.method, "POST");
        assert!(login.password);
        assert!(login.fields.contains(&"senha (senha)".to_string()));
        assert!(login.fields.contains(&"csrf (oculto)".to_string()));
        // Campos de senha e ocultos não viram parâmetros de teste; valores nunca aparecem.
        assert!(!f
            .parameters
            .iter()
            .any(|p| p.name == "senha" || p.name == "csrf"));
        assert!(!format!("{f:?}").contains("segredo-do-form"));
        let q = f.parameters.iter().find(|p| p.name == "q").unwrap();
        assert_eq!((q.method.as_str(), q.source.as_str()), ("GET", "form"));
    }

    #[test]
    fn risky_and_static_paths_are_never_visited() {
        for path in [
            "/logout",
            "/conta/sair",
            "/pedido/123/cancelar",
            "/api/delete-user",
        ] {
            assert!(risky(path), "{path}");
        }
        assert!(!risky("/produtos"));
        assert!(!is_page_path("/logo.png"));
        assert!(!is_page_path("/app.js"));
        assert!(is_page_path("/sobre"));
    }

    #[test]
    fn merge_dedupes_and_never_serializes_samples() {
        let mut inv = Inventory::default();
        let f = facts(r#"<a href="/app/p?id=7">p</a>"#, &page());
        merge(&mut inv, &page(), &f);
        merge(&mut inv, &page(), &f);
        assert_eq!(inv.parameters.len(), 1);
        assert_eq!(inv.pages, vec!["https://site.example/app/".to_string()]);
        let json = serde_json::to_string(&inv).unwrap();
        assert!(json.contains("\"id\"") && !json.contains("\"7\""), "{json}");
    }
}
