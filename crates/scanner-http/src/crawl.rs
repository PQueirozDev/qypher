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
    CheckStatus, Endpoint, Finding, FormInfo, Inventory, LogLevel, Parameter, Scan,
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
        for finding in page::analyze(&body, &target) {
            if !repeated(&scan.findings, &finding) {
                scan.findings.push(finding);
            }
        }
        scripts.extend(page::same_origin_scripts(&body, &target));
        enqueue(&mut queue, &found.links, depth + 1);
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
