//! Melhorias que não são falhas de segurança: como o site aparece na busca e no celular,
//! acessibilidade básica, links quebrados e tempo de resposta.
//!
//! Usa só o que a auditoria já baixou, sem requisição nova. Os achados saem como
//! [`Severity::Unrated`] e ficam fora do índice de postura. Vale o HTML enviado pelo
//! servidor: o que o JavaScript monta depois não é visto, e as regras evitam concluir por ele.

use crate::page::{attr, tags};
use scanner_core::{CheckResult, CheckStatus, Finding, Scan, Severity};
use url::Url;

const SEO_REF: &str = "Google Search Central — Guia de SEO para iniciantes — https://developers.google.com/search/docs/fundamentals/seo-starter-guide";
const NOINDEX_REF: &str = "Google Search Central — Bloquear a indexação com noindex — https://developers.google.com/search/docs/crawling-indexing/block-indexing";
const WCAG_REF: &str = "W3C — WCAG 2.2 — https://www.w3.org/TR/WCAG22/";
const VIEWPORT_REF: &str =
    "MDN — Viewport — https://developer.mozilla.org/docs/Web/HTML/Reference/Elements/meta/name/viewport";
const OG_REF: &str = "The Open Graph protocol — https://ogp.me/";
const SPEED_REF: &str = "web.dev — Time to First Byte — https://web.dev/articles/ttfb";

/// Referência do web.dev: até 0,8 s é bom, acima de 1,8 s é ruim.
const SLOW_MS: u64 = 1800;

fn improvement(
    id: &str,
    url: &Url,
    title: &str,
    evidence: &str,
    impact: &str,
    fix: &str,
    reference: &str,
) -> Finding {
    let mut f = Finding::at(
        id,
        url.as_str(),
        title,
        Severity::Unrated,
        evidence,
        impact,
        fix,
        reference,
    );
    f.classification = "quality".into();
    f
}

/// `content` da primeira `<meta>` com esse `name` ou `property`, sem espaços nas pontas.
fn meta(body: &str, lower: &str, key: &str) -> Option<String> {
    tags(body, lower, "meta").into_iter().find_map(|tag| {
        let name = attr(tag, "name").or_else(|| attr(tag, "property"))?;
        name.trim()
            .eq_ignore_ascii_case(key)
            .then(|| attr(tag, "content").unwrap_or_default().trim().to_string())
    })
}

/// Só o `<title>` do `<head>`: um `<title>` dentro de SVG não nomeia a página.
fn has_title(lower: &str) -> bool {
    let head = lower.find("</head").map_or(lower, |end| &lower[..end]);
    let Some(start) = head.find("<title") else {
        return false;
    };
    let rest = &head[start..];
    let text = rest.find('>').map_or("", |i| &rest[i + 1..]);
    !text[..text.find("</title").unwrap_or(text.len())]
        .trim()
        .is_empty()
}

/// Verificações que valem para qualquer página do site.
pub fn page(body: &str, url: &Url) -> Vec<Finding> {
    let lower = body.to_ascii_lowercase();
    let mut out = vec![];
    if !has_title(&lower) {
        out.push(improvement(
            "quality.title",
            url,
            "Página sem título",
            "A tag <title> está ausente ou vazia no HTML recebido.",
            "O título é o texto clicável no Google e o nome da aba do navegador.",
            "Defina um <title> próprio em cada página, com o serviço e o nome da empresa.",
            SEO_REF,
        ));
    }
    if meta(body, &lower, "description").is_none_or(|d| d.is_empty()) {
        out.push(improvement(
            "quality.description",
            url,
            "Página sem descrição para a busca",
            "A meta description está ausente ou vazia no HTML recebido.",
            "Sem ela, o Google escolhe sozinho o trecho mostrado no resultado, que pode não convidar ao clique.",
            "Escreva uma meta description por página, com uma ou duas frases sobre o que o visitante encontra.",
            SEO_REF,
        ));
    }
    if meta(body, &lower, "viewport").is_none() {
        out.push(improvement(
            "quality.viewport",
            url,
            "Página não preparada para celular",
            "A meta viewport está ausente no HTML recebido.",
            "Sem ela, o celular mostra a página reduzida, como no computador, com letras pequenas.",
            "Inclua <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"> e confira o layout em telas estreitas.",
            VIEWPORT_REF,
        ));
    }
    if tags(body, &lower, "html")
        .first()
        .is_some_and(|tag| attr(tag, "lang").is_none_or(|l| l.trim().is_empty()))
    {
        out.push(improvement(
            "quality.lang",
            url,
            "Idioma da página não informado",
            "A tag <html> não tem o atributo lang.",
            "Leitores de tela e tradutores automáticos usam o idioma para ler o texto corretamente.",
            "Defina o idioma em <html>, por exemplo lang=\"pt-BR\".",
            WCAG_REF,
        ));
    }
    // Página montada por JavaScript chega quase vazia: sem texto no HTML, não há o que concluir.
    let has_text = ["h2", "h3", "p", "li"]
        .iter()
        .map(|t| tags(body, &lower, t).len())
        .sum::<usize>()
        >= 3;
    if has_text && tags(body, &lower, "h1").is_empty() {
        out.push(improvement(
            "quality.h1",
            url,
            "Página sem título principal no conteúdo",
            "Há texto no HTML recebido, mas nenhum <h1>.",
            "O título principal diz ao visitante, ao Google e ao leitor de tela do que a página trata.",
            "Use um <h1> por página com o assunto principal.",
            SEO_REF,
        ));
    }
    let images = tags(body, &lower, "img");
    // `alt=""` é o jeito certo de marcar imagem decorativa, e `alt` sem valor equivale a ele.
    let missing = images
        .iter()
        .filter(|tag| {
            attr(tag, "alt").is_none()
                && !tag
                    .to_ascii_lowercase()
                    .split_ascii_whitespace()
                    .any(|w| w.trim_end_matches('/') == "alt")
        })
        .count();
    if missing > 0 {
        out.push(improvement(
            "quality.image-alt",
            url,
            "Imagens sem descrição",
            &format!(
                "{missing} de {} imagem(ns) desta página sem o atributo alt.",
                images.len()
            ),
            "Quem usa leitor de tela não sabe o que a imagem mostra, e o Google Imagens tem menos informação para exibi-la.",
            "Descreva cada imagem no atributo alt; nas decorativas, use alt=\"\".",
            WCAG_REF,
        ));
    }
    out
}

/// Verificações que só fazem sentido na página inicial (páginas internas podem estar fora da
/// busca de propósito).
pub fn home(body: &str, url: &Url) -> Vec<Finding> {
    let lower = body.to_ascii_lowercase();
    let mut out = page(body, url);
    let blocked = ["robots", "googlebot"].iter().any(|name| {
        meta(body, &lower, name).is_some_and(|c| {
            c.to_ascii_lowercase()
                .split(',')
                .any(|d| matches!(d.trim(), "noindex" | "none"))
        })
    });
    if blocked {
        out.push(improvement(
            "quality.noindex",
            url,
            "Página inicial escondida do Google",
            "A meta robots da página inicial tem noindex.",
            "O buscador é instruído a não mostrar o site nos resultados.",
            "Se o site é público, retire o noindex e peça a indexação no Google Search Console.",
            NOINDEX_REF,
        ));
    }
    if meta(body, &lower, "og:title").is_none_or(|v| v.is_empty())
        || meta(body, &lower, "og:image").is_none_or(|v| v.is_empty())
    {
        out.push(improvement(
            "quality.social-preview",
            url,
            "Link sem prévia completa no WhatsApp e nas redes",
            "Faltam og:title ou og:image no HTML recebido.",
            "O link compartilhado pode aparecer sem imagem ou sem título, o que chama menos atenção.",
            "Defina og:title, og:description e og:image na página inicial.",
            OG_REF,
        ));
    }
    out
}

/// Registra as melhorias da página inicial, inclusive o tempo de resposta já medido.
pub(crate) fn record_home(scan: &mut Scan, body: &str, url: &Url, complete: bool) {
    // HTML cortado no limite de leitura: a tag que falta pode estar no trecho não lido.
    let mut findings = if complete { home(body, url) } else { vec![] };
    let elapsed = scan.observations.last().map(|o| o.elapsed_ms);
    if let Some(ms) = elapsed.filter(|ms| *ms >= SLOW_MS) {
        findings.push(improvement(
            "quality.slow-response",
            url,
            "Servidor demorou para responder",
            &format!(
                "A página inicial levou {},{} s para começar a responder nesta medição (uma única, a partir do computador de quem auditou).",
                ms / 1000,
                ms % 1000 / 100
            ),
            "Quanto mais o site demora para aparecer, mais visitantes desistem.",
            "Repita a medição em outros horários; se continuar, revise hospedagem, cache e consultas ao banco.",
            SPEED_REF,
        ));
    }
    scan.checks.push(CheckResult {
        detector_id: "quality.page".into(),
        detector_version: "1.0.0".into(),
        resource: url.to_string(),
        status: match (complete, findings.is_empty()) {
            (false, _) => CheckStatus::Error,
            (true, true) => CheckStatus::Passed,
            (true, false) => CheckStatus::Finding,
        },
        reason: if complete {
            "Melhorias de busca, celular, acessibilidade e tempo de resposta, sobre o HTML recebido do servidor (sem executar JavaScript)."
        } else {
            "HTML acima de 1 MiB; melhorias de página não avaliadas."
        }
        .into(),
        findings: findings.clone(),
        not_applicable: false,
    });
    scan.findings.extend(findings);
}

/// Links internos que responderam 404 ou 410 durante o rastreamento.
pub fn broken_links(start: &Url, paths: &[String]) -> Option<Finding> {
    if paths.is_empty() {
        return None;
    }
    let shown: Vec<&str> = paths.iter().take(5).map(String::as_str).collect();
    let more = paths.len() - shown.len();
    Some(improvement(
        "quality.broken-link",
        start,
        "Links do site que levam a página inexistente",
        &format!(
            "{} link(s) interno(s) responderam 404 ou 410: {}{}.",
            paths.len(),
            shown.join(", "),
            if more > 0 {
                format!(" e mais {more}")
            } else {
                String::new()
            }
        ),
        "O visitante clica e encontra uma página de erro, e o Google perde caminho dentro do site.",
        "Corrija o endereço do link ou redirecione a página antiga para a nova.",
        SEO_REF,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url() -> Url {
        Url::parse("https://loja.example/").unwrap()
    }
    fn ids(found: &[Finding]) -> Vec<&str> {
        found.iter().map(|f| f.detector_id.as_str()).collect()
    }

    const GOOD: &str = r#"<!doctype html><html lang="pt-BR"><head><title>Loja</title>
        <meta name="description" content="Aquecedores em São Paulo">
        <meta name="viewport" content="width=device-width"><meta name="robots" content="index,follow">
        <meta property="og:title" content="Loja"><meta property="og:image" content="/c.png"></head>
        <body><h1>Loja</h1><p>a</p><p>b</p><p>c</p><img src="a.png" alt="Aquecedor"><img src="b.png" alt=""><img src="c.png" alt></body></html>"#;

    #[test]
    fn a_complete_page_has_no_improvements() {
        assert!(
            home(GOOD, &url()).is_empty(),
            "{:?}",
            ids(&home(GOOD, &url()))
        );
    }

    #[test]
    fn missing_basics_are_reported_without_a_security_severity() {
        let html = r#"<html><head><title> </title><meta name="description" content=" "><meta name="robots" content="NOINDEX, nofollow"></head>
            <body><h2>a</h2><p>b</p><p>c</p><img src="alt.png"><img src="b.png" alt="ok"><svg><title>x</title></svg></body></html>"#;
        let found = home(html, &url());
        assert_eq!(
            ids(&found),
            [
                "quality.title",
                "quality.description",
                "quality.viewport",
                "quality.lang",
                "quality.h1",
                "quality.image-alt",
                "quality.noindex",
                "quality.social-preview"
            ]
        );
        assert!(found
            .iter()
            .all(|f| f.severity == Severity::Unrated && f.category == "Qualidade"));
        assert!(found[5].evidence.starts_with("1 de 2"));
        // Fora da página inicial, noindex e prévia social não contam.
        assert!(!ids(&page(html, &url())).contains(&"quality.noindex"));
    }

    #[test]
    fn javascript_rendered_shell_does_not_claim_a_missing_heading() {
        let html = GOOD.replace(
            "<h1>Loja</h1><p>a</p><p>b</p><p>c</p>",
            "<div id=root></div>",
        );
        assert!(home(&html, &url()).is_empty());
    }

    #[test]
    fn broken_links_are_grouped_and_limited() {
        assert!(broken_links(&url(), &[]).is_none());
        let paths: Vec<String> = (0..7).map(|i| format!("/p{i}")).collect();
        let f = broken_links(&url(), &paths).unwrap();
        assert!(f.evidence.contains("/p4 e mais 2") && !f.evidence.contains("/p5"));
    }
}
