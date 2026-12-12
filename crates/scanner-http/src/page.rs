//! Análise do HTML da página final, em memória. O corpo nunca é persistido:
//! só achados com evidências resumidas (hosts, nomes de biblioteca, tipo de segredo).

use scanner_core::{clean, Confidence, Finding, Severity};
use std::collections::BTreeSet;
use url::Url;

const SRI_REF: &str =
    "MDN Subresource Integrity — https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity";
pub(crate) const A06_REF: &str =
    "OWASP Top 10 A06 Componentes vulneráveis e desatualizados — https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/";
const SECRETS_REF: &str =
    "OWASP Secrets Management Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html";

/// Hosts que servem um arquivo diferente a cada visita (ou proíbem SRI): `integrity`
/// quebraria o site, então cobrar SRI deles seria um falso alarme.
const SRI_IMPOSSIBLE: [&str; 39] = [
    "consent.cookiebot.com",
    "cdn.cookielaw.org",
    "cdn-cookieyes.com",
    "app.usercentrics.eu",
    "web.cmp.usercentrics.eu",
    "fonts.googleapis.com",
    "use.typekit.net",
    "p.typekit.net",
    "js.stripe.com",
    "m.stripe.network",
    "www.googletagmanager.com",
    "googletagmanager.com",
    "www.google-analytics.com",
    "ssl.google-analytics.com",
    "maps.googleapis.com",
    "apis.google.com",
    "accounts.google.com",
    "www.google.com",
    "www.gstatic.com",
    "www.recaptcha.net",
    "connect.facebook.net",
    "static.hotjar.com",
    "script.hotjar.com",
    "www.clarity.ms",
    "challenges.cloudflare.com",
    "static.cloudflareinsights.com",
    "js.hcaptcha.com",
    "sdk.mercadopago.com",
    "va.vercel-scripts.com",
    "cdn.vercel-insights.com",
    "js.hs-scripts.com",
    "widget.intercom.io",
    "js.intercomcdn.com",
    "embed.tawk.to",
    "client.crisp.chat",
    "snap.licdn.com",
    "analytics.tiktok.com",
    "www.youtube.com",
    "player.vimeo.com",
];

/// CDNs públicos que foram comprados ou invadidos e passaram a distribuir código malicioso.
const COMPROMISED_CDNS: [(&str, &str); 7] = [
    ("polyfill.io", "comprado em 2024 e usado para injetar redirecionamentos maliciosos em mais de 100 mil sites"),
    ("polyfill.com", "do mesmo grupo do polyfill.io, que distribuiu código malicioso em 2024"),
    ("polyfillcache.com", "do mesmo grupo do polyfill.io, que distribuiu código malicioso em 2024"),
    ("bootcss.com", "do mesmo grupo do polyfill.io, apontado em 2024 por servir scripts maliciosos"),
    ("bootcdn.net", "do mesmo grupo do polyfill.io, apontado em 2024 por servir scripts maliciosos"),
    ("staticfile.org", "do mesmo grupo do polyfill.io, apontado em 2024 por servir scripts maliciosos"),
    ("staticfile.net", "do mesmo grupo do polyfill.io, apontado em 2024 por servir scripts maliciosos"),
];

/// Mineradores de criptomoeda que rodam no navegador do visitante.
const MINERS: [&str; 10] = [
    "coinhive",
    "coin-hive.com",
    "authedmine",
    "cryptoloot",
    "crypto-loot",
    "webminepool",
    "coinimp",
    "minero.cc",
    "cryptonight",
    "webmine.cz",
];

/// (assinatura no HTML, nome do rastreador)
/// O contêiner do Tag Manager (`gtm.js`) fica de fora: ele costuma carregar o próprio banner
/// de consentimento, e pelo HTML não dá para saber o que roda antes do aceite.
const TRACKERS: [(&str, &str); 10] = [
    ("googletagmanager.com/gtag/js", "Google Analytics (gtag.js)"),
    ("google-analytics.com", "Google Analytics"),
    ("connect.facebook.net", "Meta Pixel"),
    ("static.hotjar.com", "Hotjar"),
    ("clarity.ms", "Microsoft Clarity"),
    ("analytics.tiktok.com", "TikTok Pixel"),
    ("snap.licdn.com", "LinkedIn Insight"),
    ("static.ads-twitter.com", "X/Twitter Pixel"),
    ("s.pinimg.com/ct", "Pinterest Tag"),
    ("mc.yandex.ru", "Yandex Metrica"),
];

/// Gerenciadores de consentimento conhecidos (ou o Consent Mode do Google configurado).
const CONSENT: [&str; 20] = [
    "fbq('consent'",
    "fbq(\"consent\"",
    "cookiebot",
    "onetrust",
    "cookielaw.org",
    "cookieyes",
    "usercentrics",
    "iubenda",
    "complianz",
    "didomi",
    "cmp.quantcast",
    "termly.io",
    "cookie-script.com",
    "osano.com",
    "goadopt.io",
    "cookiefirst",
    "gtag('consent'",
    "gtag(\"consent\"",
    "['consent'",
    "[\"consent\"",
];

/// Plataformas em que cada subdomínio é de um dono diferente (estão na parte privada da Public
/// Suffix List): `meu-site.vercel.app` é o "domínio" do cliente, e `vercel.app` não é dele.
const SHARED_HOSTING: [&str; 36] = [
    "vercel.app",
    "netlify.app",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "onrender.com",
    "fly.dev",
    "up.railway.app",
    "railway.app",
    "azurewebsites.net",
    "azurestaticapps.net",
    "cloudfront.net",
    "amazonaws.com",
    "appspot.com",
    "wixsite.com",
    "blogspot.com",
    "wordpress.com",
    "myshopify.com",
    "squarespace.com",
    "webflow.io",
    "framer.app",
    "framer.website",
    "glitch.me",
    "replit.app",
    "repl.co",
    "surge.sh",
    "deno.dev",
    "ngrok-free.app",
    "trycloudflare.com",
    "lovable.app",
    "notion.site",
    "carrd.co",
];

fn host_is(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// O host fica numa plataforma de hospedagem compartilhada (o DNS do sufixo não é do cliente).
pub fn shared_hosting(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    SHARED_HOSTING.iter().any(|suffix| host_is(&host, suffix))
}

/// Domínio registrável aproximado (`loja.exemplo.com.br` → `exemplo.com.br`), sem a lista
/// pública de sufixos inteira: cobre `.com`, `.com.br`, `.co.uk`, as plataformas de hospedagem
/// compartilhada (`meu-site.vercel.app`) e afins.
pub fn registrable(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = SHARED_HOSTING
        .iter()
        .filter(|s| host.ends_with(&format!(".{s}")))
        .max_by_key(|s| s.len())
    {
        let owner = host[..host.len() - suffix.len() - 1]
            .rsplit('.')
            .next()
            .unwrap_or_default();
        return format!("{owner}.{suffix}");
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return labels.join(".");
    }
    let (tld, second) = (labels[n - 1], labels[n - 2]);
    let generic = matches!(second, "com" | "net" | "org" | "gov" | "edu" | "co" | "ac");
    // Categorias do Registro.br (`.app.br`, `.blog.br`, `.dev.br`…).
    let brazilian = tld == "br"
        && matches!(
            second,
            "art" | "blog" | "app" | "dev" | "eco" | "ind" | "inf" | "srv" | "tec" | "tv" | "adv"
        );
    let take = if tld.len() == 2 && (generic || brazilian) {
        3
    } else {
        2
    };
    labels[n.saturating_sub(take)..].join(".")
}

/// Código de cada `<script>…</script>` executável (em minúsculas), para assinaturas no código
/// inline. Blocos de dados (`application/ld+json`, templates) ficam de fora: costumam conter o
/// texto de artigos, e um artigo sobre mineradores não é um minerador.
fn script_blocks(lower: &str) -> Vec<&str> {
    let mut out = vec![];
    let mut rest = lower;
    while let Some(start) = rest.find("<script") {
        let after = &rest[start..];
        let Some(open_end) = after.find('>') else {
            break;
        };
        let open = &after[..open_end];
        let body = &after[open_end + 1..];
        let end = body.find("</script").unwrap_or(body.len());
        let data = attr(open, "type").is_some_and(|t| {
            let t = t.to_ascii_lowercase();
            t.contains("json")
                || t.contains("template")
                || t.contains("text/html")
                || t == "text/plain"
        });
        if !data {
            out.push(&body[..end]);
        }
        rest = &body[end..];
    }
    out
}

/// Hosts externos de onde a página carrega scripts (para conferir no DNS se ainda existem).
pub fn external_script_hosts(body: &str, page: &Url) -> Vec<String> {
    let lower = body.to_ascii_lowercase();
    let mut hosts = BTreeSet::new();
    for tag in tags(body, &lower, "script") {
        let Some(src) = attr(tag, "src") else {
            continue;
        };
        let Ok(url) = page.join(src.trim()) else {
            continue;
        };
        if matches!(url.scheme(), "http" | "https") && url.host_str() != page.host_str() {
            if let Some(url::Host::Domain(host)) = url.host() {
                hosts.insert(host.to_ascii_lowercase());
            }
        }
    }
    hosts.into_iter().take(12).collect()
}

/// Parâmetros que costumam levar a um redirecionamento (`?next=`, `?redirect=`…).
const REDIRECT_PARAMS: [&str; 18] = [
    "next",
    "next_url",
    "redirecturl",
    "return_url",
    "returnpath",
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "redirect_to",
    "return",
    "returnto",
    "return_to",
    "returnurl",
    "continue",
    "dest",
    "destination",
    "goto",
];

/// Links da própria origem com parâmetro de redirecionamento, para o teste ativo de
/// redirecionamento aberto. No máximo 3, sem repetir o mesmo caminho e parâmetro.
pub fn redirect_candidates(body: &str, page: &Url) -> Vec<(Url, String)> {
    let lower = body.to_ascii_lowercase();
    let mut seen = BTreeSet::new();
    let mut out = vec![];
    for tag in tags(body, &lower, "a")
        .into_iter()
        .chain(tags(body, &lower, "form"))
    {
        let raw = attr(tag, "href").or_else(|| attr(tag, "action"));
        let Some(raw) = raw else { continue };
        let Ok(url) = page.join(raw.trim()) else {
            continue;
        };
        if url.origin() != page.origin() {
            continue;
        }
        for (key, _) in url.query_pairs() {
            let key = key.to_ascii_lowercase();
            if REDIRECT_PARAMS.contains(&key.as_str())
                && seen.insert((url.path().to_string(), key.clone()))
            {
                out.push((url.clone(), key));
            }
        }
        if out.len() >= 3 {
            break;
        }
    }
    out.truncate(3);
    out
}

/// Valor de um atributo dentro do texto de uma tag (`<script src="…">`).
pub fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(pos) = lower[from..].find(name) {
        let start = from + pos;
        let before_ok = start > 0 && lower.as_bytes()[start - 1].is_ascii_whitespace();
        let rest = lower[start + name.len()..].trim_start();
        if before_ok && rest.starts_with('=') {
            let offset = lower.len() - rest.len() + 1;
            let value = tag.get(offset..)?.trim_start();
            return Some(match value.chars().next()? {
                q @ ('"' | '\'') => value[1..].split(q).next()?.to_string(),
                _ => value
                    .split(|c: char| c.is_ascii_whitespace() || c == '>')
                    .next()?
                    .to_string(),
            });
        }
        from = start + name.len();
    }
    None
}

/// Tags de abertura `<name …>` do documento (limitadas para conter o custo).
pub fn tags<'a>(html: &'a str, lower: &str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}");
    let mut out = vec![];
    let mut from = 0;
    while let Some(pos) = lower[from..].find(&open) {
        let start = from + pos;
        let after = lower.as_bytes().get(start + open.len()).copied();
        let end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(lower.len());
        if after.is_some_and(|b| b.is_ascii_whitespace() || b == b'>' || b == b'/') {
            if let Some(tag) = html.get(start..end) {
                out.push(tag);
            }
        }
        from = end.max(start + 1);
        if out.len() >= 500 {
            break;
        }
    }
    out
}

/// Extrai `1.12.4` de `…jquery-1.12.4.min.js` logo após o marcador.
fn version_after(src: &str, marker: &str) -> Option<(u32, u32, u32)> {
    let rest = &src[src.find(marker)? + marker.len()..];
    let rest = rest.trim_start_matches(['-', '/', '@', '.', 'v']);
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = digits.split('.').filter(|p| !p.is_empty());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

/// Bibliotecas com versões sabidamente vulneráveis. Retorna (nome, versão, motivo).
pub fn outdated_library(src: &str) -> Option<(&'static str, String, &'static str)> {
    let src = src.to_ascii_lowercase();
    let file = src.rsplit('/').next().unwrap_or(&src).to_string();
    let fmt = |v: (u32, u32, u32)| format!("{}.{}.{}", v.0, v.1, v.2);
    if file.starts_with("jquery") && !file.starts_with("jquery-ui") {
        let v = version_after(&src, "jquery")?;
        if v < (3, 5, 0) {
            return Some((
                "jQuery",
                fmt(v),
                "XSS em .html()/.append() (CVE-2020-11022/11023)",
            ));
        }
    }
    if file.starts_with("bootstrap") {
        let v = version_after(&src, "bootstrap")?;
        if v < (3, 4, 1) || (v.0 == 4 && v < (4, 3, 1)) {
            return Some((
                "Bootstrap",
                fmt(v),
                "XSS em tooltip/popover (CVE-2019-8331)",
            ));
        }
    }
    if file.starts_with("angular") && !src.contains("@angular") {
        let v = version_after(&src, "angular")?;
        if v.0 == 1 {
            return Some((
                "AngularJS",
                fmt(v),
                "linha 1.x sem suporte desde 2022, com falhas conhecidas",
            ));
        }
    }
    if file.starts_with("lodash") {
        let v = version_after(&src, "lodash")?;
        if v < (4, 17, 21) {
            return Some((
                "Lodash",
                fmt(v),
                "prototype pollution e injeção de comando (CVE-2021-23337)",
            ));
        }
    }
    None
}

/// Tipos de segredo encontrados no corpo. Nunca retorna o valor; só o tipo e um prefixo curto.
/// O catálogo é o mesmo da análise de código (`scanner_core::secrets`).
/// Um segredo achado: tipo, prefixo mascarado, severidade e confiança da regra.
pub type SecretHit = (&'static str, String, Severity, Confidence);

pub fn secrets(body: &str) -> Vec<SecretHit> {
    let mut found: Vec<SecretHit> = scanner_core::secrets::scan_text(body)
        .into_iter()
        .map(|m| {
            let confidence = if m.confidence == "pattern" {
                Confidence::Firm
            } else {
                Confidence::Tentative
            };
            (m.label, m.masked, m.severity, confidence)
        })
        .collect();
    // Exige material base64 depois do cabeçalho: bibliotecas de criptografia empacotadas
    // (jsencrypt, node-forge) trazem só o cabeçalho e geravam achado Alto falso.
    if scanner_core::private_key_material(body) {
        found.push((
            "chave privada PEM",
            "-----BEGIN … PRIVATE KEY-----".into(),
            Severity::High,
            Confidence::Firm,
        ));
    }
    if let Some(scheme) = connection_credential(body) {
        found.push((
            "credencial em string de conexão",
            format!("{scheme}://…:•••••@… (senha embutida)"),
            Severity::High,
            Confidence::Firm,
        ));
    }
    found
}

/// Maior severidade entre os segredos encontrados (Alta > Média > Baixa).
/// Confiança do conjunto: a mais fraca entre as regras que dispararam. Um formato de
/// provedor reconhecido é "observado"; nome + entropia é "suspeita". A validade da chave
/// nunca é testada, então nada aqui chega a "confirmado".
pub fn confidence(found: &[SecretHit]) -> Confidence {
    found
        .iter()
        .map(|(_, _, _, c)| *c)
        .max()
        .unwrap_or(Confidence::Tentative)
}

/// Chave pública (Google `AIza` fora do Firebase, Stripe `pk_live_`) achada num texto
/// público: não é vazamento, mas precisa de restrição no provedor.
pub fn public_key_finding(text: &str, location: &str) -> Option<Finding> {
    let firebase = text.to_ascii_lowercase().contains("firebase");
    let keys = scanner_core::secrets::public_keys(text, firebase);
    if keys.is_empty() {
        return None;
    }
    let mut f = Finding::at(
        "page.public-key",
        location,
        "Chave pública de API no código do site",
        Severity::Info,
        &keys
            .iter()
            .map(|(label, hint)| format!("{label} [{hint}]"))
            .collect::<Vec<_>>()
            .join("; "),
        "Essas chaves são feitas para ir ao navegador, mas sem restrição qualquer site pode usá-las e gastar a sua cota.",
        "No console do provedor, restrinja a chave aos domínios do site e só às APIs que ele usa. Não é preciso trocar a chave.",
        "Google Cloud — Restringir chaves de API — https://cloud.google.com/docs/authentication/api-keys#api_key_restrictions",
    );
    f.confidence = Confidence::Firm;
    Some(f)
}

pub fn worst(found: &[SecretHit]) -> Severity {
    let rank = |s: &Severity| match s {
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        _ => 0,
    };
    found
        .iter()
        .map(|(_, _, s, _)| s)
        .max_by_key(|s| rank(s))
        .cloned()
        .unwrap_or(Severity::Low)
}

/// Esquemas de bancos/serviços cuja string de conexão com senha embutida é
/// um vazamento de alto sinal (não inclui http/https para evitar exemplos de basic-auth).
const DB_SCHEMES: [&str; 16] = [
    "smtps",
    "smtp",
    "postgresql",
    "postgres",
    "mysql",
    "mariadb",
    "mongodb+srv",
    "mongodb",
    "rediss",
    "redis",
    "amqps",
    "amqp",
    "mssql",
    "sqlserver",
    "clickhouse",
    "cockroachdb",
];

/// Detecta `scheme://usuário:senha@host` com uma senha plausível (não placeholder,
/// não variável de template). Retorna o esquema detectado; NUNCA retorna a senha.
fn connection_credential(body: &str) -> Option<&'static str> {
    let bytes = body.as_bytes();
    let mut from = 0;
    while let Some(rel) = body[from..].find("://") {
        let sep = from + rel;
        from = sep + 3;
        // Captura o esquema imediatamente antes de "://".
        let mut s = sep;
        while s > 0 {
            let c = bytes[s - 1];
            if c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.') {
                s -= 1;
            } else {
                break;
            }
        }
        let scheme = body[s..sep].to_ascii_lowercase();
        let Some(matched) = DB_SCHEMES.iter().copied().find(|&db| db == scheme) else {
            continue;
        };
        // Lê a userinfo até '@', parando em delimitadores de autoridade/atributo.
        let rest = &body[from..];
        let mut end: Option<usize> = None;
        for (i, &b) in rest.as_bytes().iter().enumerate() {
            if b == b'@' {
                end = Some(i);
                break;
            }
            if matches!(
                b,
                b'/' | b'?'
                    | b'#'
                    | b' '
                    | b'"'
                    | b'\''
                    | b'\\'
                    | b'\n'
                    | b'\r'
                    | b'\t'
                    | b'<'
                    | b'>'
                    | b'`'
                    | b')'
            ) {
                break;
            }
        }
        let Some(end) = end else { continue };
        let userinfo = &rest[..end];
        let Some(colon) = userinfo.find(':') else {
            continue;
        };
        if is_plausible_password(&userinfo[colon + 1..]) {
            return Some(matched);
        }
    }
    None
}

/// Uma senha só conta como vazamento quando parece um literal real: descarta
/// placeholders comuns e variáveis de template (`${VAR}`, `{{var}}`, `%ENV%`, `<senha>`).
fn is_plausible_password(pass: &str) -> bool {
    let p = pass.trim();
    if p.len() < 3 || p.len() > 200 {
        return false;
    }
    if matches!(p.as_bytes()[0], b'$' | b'{' | b'<' | b'%' | b'#') {
        return false;
    }
    if p.contains("${") || p.contains("{{") || p.contains("%(") {
        return false;
    }
    if p.chars().all(|c| matches!(c, '*' | '.' | 'x' | 'X' | '•')) {
        return false;
    }
    let lower = p.to_ascii_lowercase();
    const PLACEHOLDERS: [&str; 14] = [
        "password",
        "pass",
        "passwd",
        "senha",
        "secret",
        "changeme",
        "example",
        "user",
        "username",
        "yourpassword",
        "your_password",
        "placeholder",
        "redacted",
        "token",
    ];
    !PLACEHOLDERS.iter().any(|&ph| lower == ph)
}

fn script_path(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    path.ends_with(".js") || path.ends_with(".mjs")
}

/// Scripts servidos pela própria origem: `<script src>`, `<link rel=modulepreload>` e
/// `<link rel=preload as=script>`. Ponto de partida da leitura de bundles e source maps.
pub fn same_origin_scripts(body: &str, page: &Url) -> Vec<Url> {
    let lower = body.to_ascii_lowercase();
    let mut out: Vec<Url> = vec![];
    let push = |raw: &str, out: &mut Vec<Url>| {
        let Ok(resolved) = page.join(raw.trim()) else {
            return;
        };
        if resolved.origin() == page.origin()
            && script_path(&resolved)
            && !out.iter().any(|u| u.path() == resolved.path())
            && out.len() < crate::probes::MAX_BUNDLES
        {
            out.push(resolved);
        }
    };
    for tag in tags(body, &lower, "script") {
        if let Some(src) = attr(tag, "src") {
            push(&src, &mut out);
        }
    }
    for tag in tags(body, &lower, "link") {
        let rel = attr(tag, "rel").unwrap_or_default().to_ascii_lowercase();
        let as_script = attr(tag, "as").is_some_and(|v| v.eq_ignore_ascii_case("script"));
        if rel.split_whitespace().any(|r| r == "modulepreload")
            || (rel.split_whitespace().any(|r| r == "preload") && as_script)
        {
            if let Some(href) = attr(tag, "href") {
                push(&href, &mut out);
            }
        }
    }
    out
}

/// Valor do último `sourceMappingURL=` do bundle (`//# …`, `//@ …` ou `/*# … */`).
pub fn source_mapping_url(body: &str) -> Option<&str> {
    let at = body.rfind("sourceMappingURL=")?;
    let before = body[..at].trim_end_matches(['#', '@', ' ']);
    if !(before.ends_with("//") || before.ends_with("/*")) {
        return None;
    }
    let value = &body[at + "sourceMappingURL=".len()..];
    let end = value
        .find(|c: char| c.is_whitespace() || c == '*' || c == '"' || c == '\'')
        .unwrap_or(value.len());
    let value = &value[..end];
    (!value.is_empty() && value.len() <= 4 * 1024 * 1024).then_some(value)
}

/// Chunks JavaScript citados como string dentro de um bundle (imports dinâmicos, listas de
/// pré-carregamento do Vite, manifestos do Next.js), resolvidos e restritos à mesma origem.
pub fn chunk_references(body: &str, script: &Url, page: &Url) -> Vec<Url> {
    let bytes = body.as_bytes();
    let mut out: Vec<Url> = vec![];
    let mut from = 0;
    while out.len() < 64 {
        let Some(pos) = body[from..].find("js") else {
            break;
        };
        let at = from + pos;
        let end = at + 2;
        from = end;
        // `.js` ou `.mjs` seguido da aspa de fechamento.
        let extension = at >= 1
            && (bytes[at - 1] == b'.'
                || (at >= 2 && bytes[at - 1] == b'm' && bytes[at - 2] == b'.'));
        let Some(&quote) = bytes.get(end) else {
            break;
        };
        if !extension || !matches!(quote, b'"' | b'\'' | b'`') {
            continue;
        }
        // Volta até a aspa de abertura (no máximo 300 bytes, sem espaços).
        let window = end.saturating_sub(300);
        let Some(open) = bytes[window..end].iter().rposition(|b| *b == quote) else {
            continue;
        };
        let literal = &body[window + open + 1..end];
        if literal.len() < 4
            || !literal
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-~@:+".contains(&b))
        {
            continue;
        }
        let resolved = if literal.starts_with("http://") || literal.starts_with("https://") {
            Url::parse(literal).ok()
        } else if literal.starts_with("//") {
            None
        } else if literal.starts_with('/') {
            page.join(literal).ok()
        } else if literal.starts_with("./") || literal.starts_with("../") {
            script.join(literal).ok()
        } else if literal.starts_with("static/") && literal.contains("/chunks/") {
            // Next.js: caminhos relativos a /_next/.
            page.join(&format!("/_next/{literal}")).ok()
        } else if literal.starts_with("assets/") || literal.starts_with("_nuxt/") {
            // Vite (`__vite__mapDeps`) e Nuxt: relativos à base do site.
            page.join(&format!("/{literal}")).ok()
        } else if !literal.contains('/') {
            script.join(literal).ok()
        } else {
            None
        };
        if let Some(url) = resolved.filter(|u| u.origin() == page.origin() && script_path(u)) {
            if !out.iter().any(|u| u.path() == url.path()) {
                out.push(url);
            }
        }
    }
    out
}

/// Comentários HTML (`<!-- … -->`) que citam credenciais ou hosts internos. Devolve os tipos
/// encontrados e quantos comentários; o texto dos comentários nunca é guardado.
pub fn sensitive_comments(body: &str) -> (usize, Vec<&'static str>) {
    const KINDS: [(&str, &[&str]); 4] = [
        ("senha", &["password", "senha", "passwd", "pwd="]),
        (
            "chave ou token",
            &[
                "api_key", "apikey", "api-key", "secret", "token=", "bearer ",
            ],
        ),
        (
            "credencial",
            &["credential", "credencial", "login:", "usuario:", "user:"],
        ),
        (
            "host interno",
            &["localhost:", ".internal", "192.168.", "staging."],
        ),
    ];
    let lower = body.to_ascii_lowercase();
    let mut count = 0;
    let mut kinds: Vec<&'static str> = vec![];
    let mut from = 0;
    let mut scanned = 0;
    while let Some(start) = lower[from..].find("<!--") {
        let open = from + start + 4;
        let Some(len) = lower[open..].find("-->") else {
            break;
        };
        let comment = &lower[open..open + len];
        from = open + len + 3;
        scanned += 1;
        if scanned > 500 {
            break;
        }
        // Comentários condicionais do IE e marcadores de frameworks não contam.
        if comment.trim_start().starts_with("[if") || comment.len() > 4096 {
            continue;
        }
        let mut hit = false;
        for (kind, words) in KINDS {
            if words.iter().any(|w| comment.contains(w)) {
                hit = true;
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
        }
        if hit {
            count += 1;
        }
    }
    (count, kinds)
}

/// Endereços IPv4 de redes privadas (RFC 1918) citados no corpo, fora de blocos SVG.
pub fn private_addresses(body: &str) -> Vec<String> {
    let lower = body.to_ascii_lowercase();
    let lower = lower.as_bytes();
    let bytes = body.as_bytes();
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < bytes.len() && out.len() < 5 {
        // Coordenadas de desenhos vetoriais parecem endereços (10.5.3.2); pule o bloco.
        if lower[i..].starts_with(b"<svg") {
            i += lower[i..]
                .windows(5)
                .position(|w| w == b"</svg")
                .unwrap_or(lower.len() - i)
                .max(1);
            continue;
        }
        let boundary = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.');
        if !(bytes[i].is_ascii_digit() && boundary) {
            i += 1;
            continue;
        }
        let end = i + bytes[i..]
            .iter()
            .take_while(|b| b.is_ascii_digit() || **b == b'.')
            .count();
        let candidate = body[i..end].trim_end_matches('.');
        let octets: Vec<u8> = candidate
            .split('.')
            .filter_map(|p| p.parse().ok())
            .collect();
        let after_ok = bytes.get(end).is_none_or(|b| !b.is_ascii_alphanumeric());
        // Números de versão (`lib-10.1.2.3`, `@10.0.0.1`, `version 10.2.0.1`) não são endereços.
        let before = &lower[i.saturating_sub(16)..i];
        let version_like = i > 0 && matches!(bytes[i - 1], b'-' | b'@' | b'_')
            || [&b"version"[..], b"ver=", b"build", b"release"]
                .iter()
                .any(|w| before.windows(w.len()).any(|x| x == *w));
        if candidate.split('.').count() == 4 && octets.len() == 4 && after_ok && !version_like {
            let private = octets[0] == 10
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 172 && (16..=31).contains(&octets[1]));
            if private && !out.iter().any(|v| v == candidate) {
                out.push(candidate.to_string());
            }
        }
        i = end.max(i + 1);
    }
    out
}

/// Quantidade de formulários POST sem campo oculto que pareça um token anti-CSRF.
pub fn forms_without_csrf(body: &str, lower: &str) -> usize {
    const HINTS: [&str; 6] = [
        "csrf",
        "xsrf",
        "token",
        "authenticity",
        "nonce",
        "verification",
    ];
    let mut missing = 0;
    let mut from = 0;
    while let Some(pos) = lower[from..].find("<form") {
        let start = from + pos;
        let open_end = lower[start..].find('>').map_or(lower.len(), |e| start + e);
        let end = lower[open_end..]
            .find("</form")
            .map_or(lower.len(), |e| open_end + e);
        let is_post =
            attr(&body[start..open_end], "method").is_some_and(|m| m.eq_ignore_ascii_case("post"));
        if is_post {
            let has_token = tags(&body[open_end..end], &lower[open_end..end], "input")
                .iter()
                .any(|t| {
                    attr(t, "type").is_some_and(|v| v.eq_ignore_ascii_case("hidden"))
                        && attr(t, "name").is_some_and(|n| {
                            let n = n.to_ascii_lowercase();
                            HINTS.iter().any(|h| n.contains(h))
                        })
                });
            if !has_token {
                missing += 1;
            }
        }
        from = end.max(start + 1);
        if from >= lower.len() {
            break;
        }
    }
    missing
}

pub fn analyze(body: &str, page: &Url) -> Vec<Finding> {
    let lower = body.to_ascii_lowercase();
    let location = page.as_str();
    let https = page.scheme() == "https";
    let mut findings = vec![];
    let finding = |id: &str,
                   title: &str,
                   severity: Severity,
                   evidence: &str,
                   impact: &str,
                   fix: &str,
                   reference: &str| {
        Finding::at(
            id,
            location,
            title,
            severity,
            &clean(evidence, 900),
            impact,
            fix,
            reference,
        )
    };

    // (url, tem integrity, é script)
    let mut resources: Vec<(String, bool, bool)> = vec![];
    for tag in tags(body, &lower, "script") {
        if let Some(src) = attr(tag, "src") {
            resources.push((
                src,
                attr(tag, "integrity").is_some_and(|v| !v.is_empty()),
                true,
            ));
        }
    }
    for tag in tags(body, &lower, "link") {
        let rel = attr(tag, "rel").unwrap_or_default().to_ascii_lowercase();
        if rel.contains("stylesheet") {
            if let Some(href) = attr(tag, "href") {
                resources.push((
                    href,
                    attr(tag, "integrity").is_some_and(|v| !v.is_empty()),
                    false,
                ));
            }
        }
    }

    let mut no_sri = BTreeSet::new();
    let mut outdated = BTreeSet::new();
    for (raw, integrity, script) in &resources {
        let Ok(resolved) = page.join(raw.trim()) else {
            continue;
        };
        if resolved.origin() != page.origin()
            && !integrity
            && matches!(resolved.scheme(), "http" | "https")
        {
            if let Some(host) = resolved.host_str() {
                let host = host.to_ascii_lowercase();
                if !SRI_IMPOSSIBLE.contains(&host.as_str()) {
                    no_sri.insert(clean(&host, 80));
                }
            }
        }
        // As falhas catalogadas estão no JavaScript (ex.: tooltip do Bootstrap); o CSS da
        // mesma versão não é vulnerável.
        if !script {
            continue;
        }
        if let Some((name, version, why)) = outdated_library(resolved.path()) {
            outdated.insert(format!("{name} {version} — {why}"));
        }
    }
    if !no_sri.is_empty() {
        let hosts: Vec<_> = no_sri.iter().take(8).cloned().collect();
        findings.push(finding(
            "page.sri",
            "Scripts ou estilos de terceiros sem verificação de integridade",
            Severity::Low,
            &format!("Recursos carregados de {} origem(ns) externa(s) sem atributo integrity: {}.", no_sri.len(), hosts.join(", ")),
            "Se o CDN ou o terceiro for comprometido, código malicioso roda na página com acesso total a sessão e dados do usuário.",
            "Adicione integrity=\"sha384-…\" e crossorigin=\"anonymous\" a cada recurso externo com versão fixa, ou hospede os arquivos na própria origem.",
            SRI_REF,
        ));
    }
    if !outdated.is_empty() {
        findings.push(finding(
            "page.outdated-library",
            "Biblioteca JavaScript com vulnerabilidade conhecida",
            Severity::Medium,
            &outdated.iter().take(8).cloned().collect::<Vec<_>>().join("; "),
            "Versões com falhas públicas podem ser exploradas quando a aplicação usa as funções afetadas. A versão foi lida do nome do arquivo; confirme antes de concluir.",
            "Atualize para a versão estável mais recente da biblioteca e remova cópias antigas.",
            A06_REF,
        ));
    }

    // CDN comprometido: o código que roda no site é de quem controla esse domínio hoje.
    let mut compromised = BTreeSet::new();
    for (raw, _, _) in resources.iter().filter(|(_, _, script)| *script) {
        if let Some(host) = page
            .join(raw.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        {
            if let Some((domain, why)) = COMPROMISED_CDNS.iter().find(|(d, _)| host_is(&host, d)) {
                compromised.insert(format!("{domain} ({why})"));
            }
        }
    }
    if !compromised.is_empty() {
        let mut f = finding(
            "page.compromised-cdn",
            "Script de CDN comprometido",
            Severity::High,
            &format!("A página carrega recursos de: {}.", compromised.iter().cloned().collect::<Vec<_>>().join("; ")),
            "Quem controla esse domínio pode trocar o arquivo a qualquer momento e rodar código no navegador de cada visitante: roubar sessões, redirecionar para golpes ou injetar anúncios.",
            "Remova a tag hoje. Para polyfills, use os da Cloudflare (cdnjs.cloudflare.com/polyfill) ou da Fastly, ou nenhum: navegadores atuais não precisam. Hospede bibliotecas no próprio site.",
            "Sansec — polyfill.io supply chain attack — https://sansec.io/research/polyfill-supply-chain-attack",
        );
        f.classification = "vulnerability".into();
        findings.push(f);
    }

    // Minerador de criptomoeda: em scripts externos ou no código inline.
    let blocks = script_blocks(&lower);
    let miners: BTreeSet<&str> = MINERS
        .iter()
        .copied()
        .filter(|m| {
            resources
                .iter()
                .any(|(raw, _, script)| *script && raw.to_ascii_lowercase().contains(m))
                || blocks.iter().any(|b| b.contains(m))
        })
        .collect();
    if !miners.is_empty() {
        let mut f = finding(
            "page.cryptominer",
            "Minerador de criptomoeda na página",
            Severity::High,
            &format!("Assinaturas de minerador encontradas nos scripts: {}.", miners.into_iter().collect::<Vec<_>>().join(", ")),
            "O navegador de cada visitante é usado para minerar sem permissão: o computador esquenta, a bateria acaba e o site costuma ser marcado como malicioso por antivírus e pelo Google.",
            "Remova o script e descubra como ele entrou: plugin, tema ou dependência comprometida, ou acesso indevido ao servidor. Troque as senhas de quem publica no site.",
            "OWASP Top 10 A08 Falhas de integridade — https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
        );
        f.classification = "vulnerability".into();
        findings.push(f);
    }

    // Rastreadores carregados antes de qualquer consentimento (LGPD).
    let trackers: BTreeSet<&str> = TRACKERS
        .iter()
        .filter(|(signature, _)| {
            resources
                .iter()
                .any(|(raw, _, script)| *script && raw.to_ascii_lowercase().contains(signature))
                || blocks.iter().any(|b| b.contains(signature))
        })
        .map(|(_, name)| *name)
        .collect();
    if !trackers.is_empty() && !CONSENT.iter().any(|c| lower.contains(c)) {
        let mut f = finding(
            "page.trackers-consent",
            "Rastreadores carregam antes do consentimento",
            Severity::Low,
            &format!(
                "O HTML inicial já carrega: {}. Nenhum gerenciador de consentimento conhecido foi encontrado.",
                trackers.into_iter().collect::<Vec<_>>().join(", ")
            ),
            "Pela LGPD, cookies de marketing e análise que identificam o visitante exigem consentimento. Carregar antes do aceite expõe o titular do site a reclamações e multas, e o visitante a rastreamento sem escolha.",
            "Carregue os rastreadores só depois do aceite (gerenciador de consentimento ou o Consent Mode do Google com padrão 'denied'). Se o seu banner é próprio e já faz isso por JavaScript, pode ignorar.",
            "ANPD — Guia orientativo sobre cookies — https://www.gov.br/anpd/pt-br/documentos-e-publicacoes/guia-orientativo-cookies-e-protecao-de-dados-pessoais.pdf",
        );
        f.confidence = scanner_core::Confidence::Tentative;
        f.classification = "potential".into();
        findings.push(f);
    }

    // Formulário de senha que envia para outro domínio.
    let page_site = page.host_str().map(registrable).unwrap_or_default();
    let mut elsewhere = BTreeSet::new();
    let mut rest = lower.as_str();
    while let Some(start) = rest.find("<form") {
        let block = &rest[start..];
        let end = block.find("</form").unwrap_or(block.len());
        let form = &block[..end];
        rest = &block[end..];
        // `<formatted-text>` e outros elementos que só começam com "form" não contam.
        if !block[5..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_whitespace() || c == '>' || c == '/')
        {
            rest = &block[5..];
            continue;
        }
        let open = &form[..form.find('>').unwrap_or(form.len())];
        let has_password = tags(form, form, "input")
            .iter()
            .any(|t| attr(t, "type").is_some_and(|v| v.eq_ignore_ascii_case("password")));
        let target = attr(open, "action").and_then(|a| page.join(a.trim()).ok());
        if let (true, Some(target)) = (has_password, target) {
            if let Some(host) = target.host_str() {
                if matches!(target.scheme(), "http" | "https") && registrable(host) != page_site {
                    elsewhere.insert(clean(host, 80));
                }
            }
        }
        if rest.is_empty() {
            break;
        }
    }
    if !elsewhere.is_empty() {
        let mut f = finding(
            "page.password-external",
            "Formulário de senha envia para outro domínio",
            Severity::Medium,
            &format!("Campo de senha com action apontando para: {}.", elsewhere.iter().cloned().collect::<Vec<_>>().join(", ")),
            "A senha digitada pelo visitante vai para um site diferente do seu. Pode ser um provedor de login legítimo, mas também é o sinal clássico de formulário alterado para roubar credenciais.",
            "Confirme que o destino é seu ou do seu provedor de autenticação. Se não reconhecer, trate como invasão: restaure o arquivo e troque as senhas de quem publica no site.",
            "OWASP Authentication Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
        );
        f.confidence = scanner_core::Confidence::Tentative;
        f.classification = "potential".into();
        findings.push(f);
    }

    if https {
        let mut mixed = BTreeSet::new();
        for (name, attribute) in [
            ("script", "src"),
            ("link", "href"),
            ("iframe", "src"),
            ("img", "src"),
            ("form", "action"),
        ] {
            for tag in tags(body, &lower, name) {
                // `<link>` só carrega algo para estilos, ícones, manifest e pré-carregamento;
                // canonical, alternate e profile (ex.: gmpg.org/xfn do WordPress) são só links.
                if name == "link" {
                    let rel = attr(tag, "rel").unwrap_or_default().to_ascii_lowercase();
                    let fetched = rel.split_whitespace().any(|r| {
                        matches!(
                            r,
                            "stylesheet"
                                | "icon"
                                | "apple-touch-icon"
                                | "manifest"
                                | "preload"
                                | "modulepreload"
                                | "prefetch"
                        )
                    });
                    if !fetched {
                        continue;
                    }
                }
                if attr(tag, attribute)
                    .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("http://"))
                {
                    mixed.insert(name);
                }
            }
        }
        if !mixed.is_empty() {
            let active =
                mixed.contains("script") || mixed.contains("iframe") || mixed.contains("form");
            findings.push(finding(
                "page.mixed-content",
                "Conteúdo misto: recursos HTTP em página HTTPS",
                if active { Severity::Medium } else { Severity::Low },
                &format!("Elementos que apontam para http://: {}.", mixed.iter().copied().collect::<Vec<_>>().join(", ")),
                "Recursos sem criptografia podem ser alterados na rede. Scripts, iframes e envios de formulário por HTTP comprometem a página inteira.",
                "Sirva todos os recursos por HTTPS e adicione a diretiva CSP upgrade-insecure-requests.",
                "MDN Mixed content — https://developer.mozilla.org/docs/Web/Security/Mixed_content",
            ));
        }
    } else if tags(body, &lower, "input")
        .iter()
        .any(|t| attr(t, "type").is_some_and(|v| v.eq_ignore_ascii_case("password")))
    {
        findings.push(finding(
            "page.password-over-http",
            "Campo de senha em página sem HTTPS",
            Severity::High,
            "A página contém <input type=\"password\"> e foi servida por HTTP.",
            "A senha trafega em texto claro e pode ser capturada por qualquer um na mesma rede.",
            "Sirva a aplicação exclusivamente por HTTPS e redirecione HTTP para HTTPS.",
            "OWASP Top 10 A02 Falhas criptográficas — https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        ));
    }

    let leaked = secrets(body);
    if !leaked.is_empty() {
        let severity = worst(&leaked);
        let mut finding = finding(
            "page.inline-secret",
            "Possível credencial exposta no código da página",
            severity,
            &leaked.iter().map(|(label, hint, _, _)| format!("{label} [{hint}]")).collect::<Vec<_>>().join("; "),
            "O padrão pode corresponder a credencial privada acessível ao visitante. A validade não foi testada: exemplos, fixtures e credenciais já revogadas podem ser falsos positivos.",
            "Valide o tipo sem divulgar nem testar a credencial contra o provedor. Se for um segredo real, revogue/rotacione e mantenha-o apenas no servidor ou cofre de segredos.",
            SECRETS_REF,
        );
        finding.confidence = confidence(&leaked);
        finding.classification = "potential".into();
        finding.detector_version = "1.0.1".into();
        findings.push(finding);
    }

    if let Some(f) = public_key_finding(body, page.as_str()) {
        findings.push(f);
    }

    let (comments, kinds) = sensitive_comments(body);
    if comments > 0 {
        let mut f = finding(
            "page.html-comment",
            "Comentário HTML cita credencial ou host interno",
            Severity::Low,
            &format!(
                "{comments} comentário(s) HTML no código da página mencionam: {}. O texto não foi guardado.",
                kinds.join(", ")
            ),
            "Comentários vão para todo visitante. Anotações de desenvolvimento costumam trazer senhas de teste, tokens, endpoints e servidores internos.",
            "Remova comentários de desenvolvimento do HTML publicado (a maioria dos bundlers e minificadores faz isso) e troque qualquer credencial que tenha aparecido neles.",
            "OWASP WSTG-INFO-05 Revisar o conteúdo da página — https://owasp.org/www-project-web-security-testing-guide/",
        );
        f.confidence = scanner_core::Confidence::Tentative;
        f.classification = "potential".into();
        findings.push(f);
    }

    let unprotected_forms = forms_without_csrf(body, &lower);
    if unprotected_forms > 0 {
        let mut f = finding(
            "page.csrf-token",
            "Formulário POST sem token anti-CSRF visível",
            Severity::Low,
            &format!("{unprotected_forms} formulário(s) com method=\"post\" sem campo oculto de token."),
            "Se a aplicação também não usar cookies SameSite nem verificar a origem do pedido, outro site pode enviar o formulário em nome de um usuário logado. O token pode estar em um cabeçalho adicionado por JavaScript; confirme.",
            "Use tokens anti-CSRF por sessão ou por pedido, cookies de sessão com SameSite=Lax ou Strict e validação do cabeçalho Origin nas rotas que alteram dados.",
            "OWASP CSRF Prevention Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
        );
        f.confidence = scanner_core::Confidence::Tentative;
        findings.push(f);
    }

    // Um alvo que já é um IP privado cita o próprio endereço legitimamente.
    let internal = if matches!(page.host(), Some(url::Host::Domain(_))) {
        private_addresses(body)
    } else {
        vec![]
    };
    if !internal.is_empty() {
        let mut f = finding(
            "page.private-ip",
            "Endereço de rede interna exposto na página",
            Severity::Low,
            &format!("Endereços privados citados no HTML: {}.", internal.join(", ")),
            "Revela a numeração da rede interna e ajuda a planejar movimentação lateral ou ataques de SSRF. Pode ser um número de versão parecido com um endereço; confirme.",
            "Remova endereços internos de páginas, comentários e mensagens de erro; use nomes públicos ou um proxy.",
            "OWASP WSTG-INFO-05 Vazamento de informação no conteúdo — https://owasp.org/www-project-web-security-testing-guide/",
        );
        f.confidence = scanner_core::Confidence::Tentative;
        findings.push(f);
    }

    for tag in tags(body, &lower, "meta") {
        if attr(tag, "name").is_some_and(|n| n.eq_ignore_ascii_case("generator")) {
            if let Some(content) =
                attr(tag, "content").filter(|c| c.chars().any(|ch| ch.is_ascii_digit()))
            {
                findings.push(finding(
                    "page.generator",
                    "Tecnologia e versão identificadas na página",
                    Severity::Info,
                    &format!("meta generator: {}", clean(&content, 80)),
                    "Revelar a versão exata facilita buscar falhas públicas específicas dela.",
                    "Remova a meta tag generator e mantenha a plataforma atualizada.",
                    A06_REF,
                ));
                break;
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page() -> Url {
        Url::parse("https://app.example/").unwrap()
    }

    #[test]
    fn attributes_are_extracted() {
        assert_eq!(
            attr("<script src=\"/a.js\" defer", "src").as_deref(),
            Some("/a.js")
        );
        assert_eq!(attr("<script SRC='/a.js'", "src").as_deref(), Some("/a.js"));
        assert_eq!(attr("<script src=/a.js", "src").as_deref(), Some("/a.js"));
        assert_eq!(attr("<script data-src=\"/x.js\"", "src"), None);
    }

    #[test]
    fn external_script_without_integrity_and_old_jquery() {
        let html = r#"<html><script src="https://cdn.example/jquery-1.12.4.min.js"></script>
            <script src="https://ok.example/a.js" integrity="sha384-abc"></script>
            <script src="/local.js"></script></html>"#;
        let f = analyze(html, &page());
        let sri = f.iter().find(|f| f.detector_id == "page.sri").unwrap();
        assert!(sri.evidence.contains("cdn.example") && !sri.evidence.contains("ok.example"));
        assert!(f
            .iter()
            .any(|f| f.detector_id == "page.outdated-library"
                && f.evidence.contains("jQuery 1.12.4")));
    }

    #[test]
    fn modern_libraries_are_not_flagged() {
        assert!(outdated_library("/js/jquery-3.7.1.min.js").is_none());
        assert!(outdated_library("/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js").is_none());
        assert!(outdated_library("/npm/bootstrap@4.1.0/dist/js/bootstrap.min.js").is_some());
    }

    #[test]
    fn secrets_are_reported_without_values() {
        let html = concat!("<script>const k='AK", "IAQWERTYUIOPASDFGH';</script>");
        let f = analyze(html, &page());
        let s = f
            .iter()
            .find(|f| f.detector_id == "page.inline-secret")
            .unwrap();
        assert_eq!(s.severity, Severity::High);
        assert!(!s.evidence.contains("QWERTYUIOPASDFGH"));
        // A chave de exemplo da documentação da AWS é placeholder, não vazamento.
        assert!(secrets("const k='AKIAIOSFODNN7EXAMPLE';").is_empty());
    }

    #[test]
    fn public_google_firebase_keys_are_not_private_secret_findings() {
        let key = ["AIza", &"a".repeat(35)].concat();
        let html = format!("<script>const firebaseConfig = {{apiKey:'{key}'}};</script>");
        assert!(secrets(&html).is_empty());
        assert!(!analyze(&html, &page())
            .iter()
            .any(|f| f.detector_id == "page.inline-secret"));
    }

    #[test]
    fn connection_string_with_password_is_detected_without_the_password() {
        let html =
            r#"<script>const db="postgres://admin:S3cr3tP%40ss@db.internal:5432/app";</script>"#;
        let found = secrets(html);
        let hit = found
            .iter()
            .find(|(label, _, _, _)| *label == "credencial em string de conexão")
            .expect("deveria detectar a credencial");
        assert_eq!(hit.2, Severity::High);
        assert!(
            !hit.1.contains("S3cr3tP"),
            "a senha não pode aparecer na evidência"
        );
        let f = analyze(html, &page());
        let inline = f
            .iter()
            .find(|f| f.detector_id == "page.inline-secret")
            .expect("deveria virar achado");
        assert_eq!(inline.severity, Severity::High);
        assert!(!inline.evidence.contains("S3cr3tP"));
    }

    #[test]
    fn additional_high_signal_token_prefixes_are_detected_without_values() {
        let gitlab = ["glpat-", &"a".repeat(20)].concat();
        let npm = ["npm_", &"b".repeat(36)].concat();
        for raw in [gitlab, npm] {
            let html = format!("<script>const t='{raw}';</script>");
            let found = secrets(&html);
            assert!(!found.is_empty(), "deveria detectar {raw}");
            assert!(
                found.iter().all(|(_, hint, _, _)| !hint.contains(&raw)),
                "o valor completo nunca pode aparecer"
            );
        }
    }

    #[test]
    fn connection_strings_with_placeholders_or_without_password_are_ignored() {
        // variável de template
        assert!(connection_credential("mysql://user:${DB_PASS}@host/db").is_none());
        // placeholder literal
        assert!(connection_credential("mongodb://user:password@host").is_none());
        // sem senha embutida
        assert!(connection_credential("postgres://localhost:5432/db").is_none());
        assert!(connection_credential("postgresql://appuser@db/app").is_none());
        // esquema fora do conjunto (evita exemplos de basic-auth em http)
        assert!(connection_credential("https://user:pass@example.com").is_none());
    }

    #[test]
    fn mixed_content_and_password_over_http() {
        let f = analyze("<iframe src=\"http://x.example/\"></iframe>", &page());
        assert!(f
            .iter()
            .any(|f| f.detector_id == "page.mixed-content" && f.severity == Severity::Medium));
        let http = Url::parse("http://app.example/").unwrap();
        let f = analyze("<input type=password name=p>", &http);
        assert!(f.iter().any(|f| f.detector_id == "page.password-over-http"));
    }

    #[test]
    fn forms_and_internal_addresses() {
        let html = r#"<form method="POST" action="/login"><input name="user"><input type="password" name="p"></form>
            <form method="post"><input type="hidden" name="csrf_token" value="x"></form>
            <form method="get"><input name="q"></form>
            <!-- backend em 10.0.3.17 e 192.168.1.20; versão 10.0.3.17.5 e 8.8.8.8 -->
            <svg><path d="M 10.5.3.2 172.16.0.1"/></svg>"#;
        let lower = html.to_ascii_lowercase();
        assert_eq!(forms_without_csrf(html, &lower), 1);
        assert_eq!(private_addresses(html), vec!["10.0.3.17", "192.168.1.20"]);
        let f = analyze(html, &page());
        assert!(f.iter().any(|f| f.detector_id == "page.csrf-token"
            && f.confidence == scanner_core::Confidence::Tentative));
        assert!(f.iter().any(|f| f.detector_id == "page.private-ip"));
        // Alvo em IP privado não é sinalizado por citar a própria rede.
        let private_target = Url::parse("http://192.168.1.20/").unwrap();
        assert!(!analyze(html, &private_target)
            .iter()
            .any(|f| f.detector_id == "page.private-ip"));
    }

    #[test]
    fn same_origin_scripts_are_listed_once() {
        let html = r#"<script src="/static/app.js?v=3"></script><script src="/static/app.js"></script>
            <script src="https://cdn.example/x.js"></script><script src="vendor.JS"></script><script src="/data.json"></script>"#;
        let scripts = same_origin_scripts(html, &page());
        let paths: Vec<_> = scripts.iter().map(|u| u.path()).collect();
        assert_eq!(paths, vec!["/static/app.js", "/vendor.JS"]);
    }

    #[test]
    fn preloaded_modules_count_as_scripts() {
        let html = r#"<link rel="modulepreload" href="/assets/vendor-abc.js"><link rel="preload" as="script" href="/assets/app.mjs">
            <link rel="preload" as="style" href="/a.css"><link rel="stylesheet" href="/b.js"><script type="module" src="/assets/index-1.js"></script>"#;
        let paths: Vec<_> = same_origin_scripts(html, &page())
            .iter()
            .map(|u| u.path().to_string())
            .collect();
        assert_eq!(
            paths,
            vec![
                "/assets/index-1.js",
                "/assets/vendor-abc.js",
                "/assets/app.mjs"
            ]
        );
    }

    #[test]
    fn chunks_are_followed_only_inside_the_origin() {
        let script = Url::parse("https://app.example/assets/index-1.js").unwrap();
        let base = page();
        let bundle = r#"const m=()=>import("./Login-9f.js");__vite__mapDeps(["assets/Dash-1a.js","assets/x.css"]);
            n.push(["static/chunks/pages/admin-77.js"]);a="https://cdn.other.com/lib.js";b="/_next/static/chunks/main-3.js";
            c="https://app.example/abs.mjs";d='not a path.js';e="//cdn.x.com/y.js";f="../legacy.js""#;
        let found: Vec<_> = chunk_references(bundle, &script, &base)
            .iter()
            .map(|u| u.path().to_string())
            .collect();
        assert_eq!(
            found,
            vec![
                "/assets/Login-9f.js",
                "/assets/Dash-1a.js",
                "/_next/static/chunks/pages/admin-77.js",
                "/_next/static/chunks/main-3.js",
                "/abs.mjs",
                "/legacy.js",
            ]
        );
    }

    #[test]
    fn source_mapping_url_comment_forms() {
        assert_eq!(
            source_mapping_url("a();\n//# sourceMappingURL=app.js.map\n"),
            Some("app.js.map")
        );
        assert_eq!(
            source_mapping_url("a();/*# sourceMappingURL=/maps/app.map */"),
            Some("/maps/app.map")
        );
        assert_eq!(
            source_mapping_url("x='sourceMappingURL=fake.map'"),
            None,
            "string no código não é o comentário"
        );
        assert_eq!(source_mapping_url("a();"), None);
    }

    #[test]
    fn sensitive_html_comments_are_counted_without_content() {
        let html = "<html><!-- TODO: remover --><!-- admin password: hunter2 --><!--[if IE]><p>x</p><![endif]--><!-- api em http://api.internal:8080 --></html>";
        assert_eq!(sensitive_comments(html), (2, vec!["senha", "host interno"]));
        let f = analyze(html, &page());
        let c = f
            .iter()
            .find(|f| f.detector_id == "page.html-comment")
            .unwrap();
        assert!(!c.evidence.contains("hunter2") && !c.evidence.contains("api.internal"));
        assert_eq!(
            sensitive_comments("<!-- build 2026 --><p>senha</p>"),
            (0, vec![])
        );
    }

    #[test]
    fn clean_page_has_no_findings() {
        assert!(analyze(
            "<html><script src=\"/app.js\"></script><p>AKIA curto</p></html>",
            &page()
        )
        .is_empty());
    }

    #[test]
    fn crypto_libraries_with_only_the_pem_header_are_not_private_keys() {
        // Trecho no estilo do jsencrypt: o cabeçalho é constante, não há material de chave.
        let library = r#"t="-----BEGIN RSA PRIVATE KEY-----\n";t+=e(this.getPrivateBaseKeyB64());t+="\n-----END RSA PRIVATE KEY-----""#;
        assert!(secrets(library).is_empty());
        let material = "A".repeat(80);
        let leaked = format!(
            r#"const k="-----BEGIN PRIVATE KEY-----\n{material}\n-----END PRIVATE KEY-----";"#
        );
        assert!(secrets(&leaked)
            .iter()
            .any(|(kind, _, _, _)| *kind == "chave privada PEM"));
    }

    #[test]
    fn plain_links_are_not_mixed_content_and_css_is_not_a_vulnerable_script() {
        let html = concat!(
            "<html><head>",
            "<link rel=\"profile\" href=\"http://gmpg.org/xfn/11\">",
            "<link rel=\"canonical\" href=\"http://exemplo.com/\">",
            "<link rel=\"stylesheet\" href=\"/css/bootstrap-3.3.7.min.css\">",
            "</head></html>"
        );
        let findings = analyze(html, &page());
        assert!(
            findings
                .iter()
                .all(|f| f.detector_id != "page.mixed-content"),
            "{findings:?}"
        );
        assert!(findings
            .iter()
            .all(|f| f.detector_id != "page.outdated-library"));
        // Estilo realmente carregado por HTTP continua sendo conteúdo misto.
        let mixed = analyze(
            "<html><link rel=\"stylesheet\" href=\"http://cdn.exemplo.com/a.css\"></html>",
            &page(),
        );
        assert!(mixed.iter().any(|f| f.detector_id == "page.mixed-content"));
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.detector_id.as_str()).collect()
    }

    /// Assinatura de minerador montada em tempo de execução: o texto literal faria o
    /// antivírus bloquear o arquivo-fonte e o binário de teste.
    fn miner_src() -> String {
        format!(
            "https://www.{}.com/scripts/min.js",
            ["coin", "imp"].concat()
        )
    }

    #[test]
    fn owner_and_visitor_risks_in_the_page_are_found() {
        let html = format!(
            r#"<html><head>
            <script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script>
            <script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
            <script src="{}"></script>
            </head><body>
            <form action="https://login-seguro.example.net/entrar" method="post">
              <input name="u"><input type="password" name="p"></form>
            </body></html>"#,
            miner_src()
        );
        let found = analyze(&html, &page());
        let got = ids(&found);
        for id in [
            "page.compromised-cdn",
            "page.cryptominer",
            "page.trackers-consent",
            "page.password-external",
        ] {
            assert!(got.contains(&id), "{id} ausente em {got:?}");
        }
        let cdn = found
            .iter()
            .find(|f| f.detector_id == "page.compromised-cdn")
            .unwrap();
        assert_eq!(cdn.severity, Severity::High);
        assert!(cdn.cwe.starts_with("CWE-"), "classificado");
    }

    #[test]
    fn legitimate_setups_do_not_raise_these_alarms() {
        let html = r#"<html><head>
            <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
            <script src="https://js.stripe.com/v3/"></script>
            <script src="https://consent.cookiebot.com/uc.js"></script>
            <script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
            </head><body>
            <p>Artigo sobre mineradores de criptomoeda no navegador.</p>
            <form action="https://auth.app.example/login" method="post"><input type="password" name="p"></form>
            <form action="/entrar" method="post"><input type="password" name="p"></form>
            </body></html>"#;
        let page = Url::parse("https://www.app.example/").unwrap();
        let got = analyze(html, &page);
        let ids = ids(&got);
        for id in [
            "page.sri",
            "page.cryptominer",
            "page.trackers-consent",
            "page.password-external",
            "page.compromised-cdn",
        ] {
            assert!(!ids.contains(&id), "falso alarme {id}: {ids:?}");
        }
    }

    #[test]
    fn redirect_links_and_external_script_hosts_are_collected() {
        let html = r#"<a href="/sair?next=/home">sair</a><a href="/sair?next=/outra">de novo</a>
            <a href="https://outro.example/?url=x">fora</a><form action="/entrar?redirect=/painel"></form>
            <script src="https://cdn.terceiro.example/a.js"></script><script src="/local.js"></script>"#;
        let candidates = redirect_candidates(html, &page());
        let found: Vec<(&str, &str)> = candidates
            .iter()
            .map(|(u, p)| (u.path(), p.as_str()))
            .collect();
        assert_eq!(found, vec![("/sair", "next"), ("/entrar", "redirect")]);
        assert_eq!(
            external_script_hosts(html, &page()),
            vec!["cdn.terceiro.example".to_string()]
        );
    }

    #[test]
    fn public_keys_become_info_and_smtp_urls_are_credentials() {
        let page = Url::parse("https://site.example/").unwrap();
        let key = concat!("AIza", "SyA9xQ2vL8mR4cT6zN1pS5uW3kExZ12abcd");
        let html = format!("<script>maps('{key}')</script>");
        let f = analyze(&html, &page);
        let public = f
            .iter()
            .find(|f| f.detector_id == "page.public-key")
            .unwrap();
        assert_eq!(public.severity, Severity::Info);
        assert!(!public.evidence.contains("SyA9xQ2v"));
        assert!(!f.iter().any(|f| f.detector_id == "page.inline-secret"));
        let firebase = format!("<script>firebase.initializeApp({{apiKey:'{key}'}})</script>");
        assert!(!analyze(&firebase, &page)
            .iter()
            .any(|f| f.detector_id == "page.public-key"));
        let smtp = concat!(
            "const mail='smtp://avisos:",
            "Kx9mPq2Lw7Zt",
            "@mail.site.example:587';"
        );
        let found = secrets(smtp);
        assert!(found
            .iter()
            .any(|(l, h, _, c)| *l == "credencial em string de conexão"
                && h.starts_with("smtp://")
                && *c == Confidence::Firm));
    }

    #[test]
    fn version_numbers_are_not_private_addresses() {
        for text in [
            "<script src=\"/lib-10.1.2.3.js\"></script>",
            "pacote@10.0.0.1",
            "Version 10.2.0.1 instalada",
            "build 192.168.1.4",
        ] {
            assert!(private_addresses(text).is_empty(), "{text}");
        }
        assert_eq!(
            private_addresses("api em http://10.0.0.5:8080/"),
            vec!["10.0.0.5"]
        );
        assert_eq!(
            private_addresses("servidor 192.168.0.10"),
            vec!["192.168.0.10"]
        );
    }
}
