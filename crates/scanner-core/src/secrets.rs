//! Catálogo único de segredos, usado pela auditoria web (HTML, bundles, source maps) e pela
//! análise de código local. Nunca devolve o valor: só o tipo, um prefixo público e o tamanho.
//!
//! Regras de falso positivo: exige prefixo conhecido + tamanho + alfabeto do provedor; tokens
//! genéricos exigem também entropia. Placeholders (`example`, `changeme`, `${`…) são ignorados.
//! Chaves públicas por desenho (Supabase anon/publishable, Firebase `AIza`, Stripe `pk_`) não
//! entram aqui.
use crate::Severity;

/// Um segredo reconhecido. `masked` é seguro para relatório (prefixo + tamanho).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretMatch {
    pub label: &'static str,
    /// Identificador estável da regra (mesmo usado no histórico da análise de código).
    pub rule: &'static str,
    pub severity: Severity,
    /// `pattern` (formato do provedor) ou `heuristic` (nome + entropia).
    pub confidence: &'static str,
    pub masked: String,
}

pub fn entropy(value: &str) -> f64 {
    let mut frequencies = [0usize; 256];
    for byte in value.bytes() {
        frequencies[byte as usize] += 1;
    }
    let length = value.len() as f64;
    frequencies
        .iter()
        .filter(|n| **n > 0)
        .map(|n| {
            let p = *n as f64 / length;
            -p * p.log2()
        })
        .sum()
}

pub fn placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "example",
        "placeholder",
        "changeme",
        "replace_me",
        "your_key",
        "your_token",
        "test-only",
        "dummy",
        "redacted",
        "process.env",
        "os.environ",
        "${",
        "xxxxxxxx",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

/// Papel declarado num JWT (`role`), sem validar assinatura. Só lê o payload.
pub fn jwt_role(value: &str) -> Option<String> {
    let mut segments = value.split('.');
    let _header = segments.next()?;
    let payload = segments.next()?;
    let _signature = segments.next()?;
    if segments.next().is_some() || payload.len() > 4096 || payload.len() % 4 == 1 {
        return None;
    }
    let decoded = base64_decode(payload)?;
    let value: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    value
        .get("role")?
        .as_str()
        .filter(|role| role.len() < 64)
        .map(str::to_string)
}

/// Base64 padrão ou URL-safe, com ou sem `=`. `None` se houver caractere inválido.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(text.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes().take_while(|b| *b != b'=') {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push((accumulator >> bits) as u8);
        }
    }
    Some(decoded)
}

/// Chave pública por desenho: pode estar no navegador sem ser vazamento por si só.
pub fn public_key(value: &str, firebase_context: bool) -> bool {
    value.starts_with("sb_publishable_")
        || (firebase_context && value.starts_with("AIza"))
        || jwt_role(value).is_some_and(|role| role == "anon")
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
fn upper(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}
fn hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}
fn lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

struct Rule {
    prefix: &'static str,
    /// Tamanho mínimo e máximo do corpo (depois do prefixo).
    body: (usize, usize),
    charset: fn(u8) -> bool,
    /// Entropia mínima do corpo (0 = não exige).
    entropy: f64,
    label: &'static str,
    rule: &'static str,
    severity: Severity,
}

const fn rule(
    prefix: &'static str,
    body: (usize, usize),
    charset: fn(u8) -> bool,
    entropy: f64,
    label: &'static str,
    rule: &'static str,
    severity: Severity,
) -> Rule {
    Rule {
        prefix,
        body,
        charset,
        entropy,
        label,
        rule,
        severity,
    }
}

const ANY: usize = 512;
const GENERIC: &str = "secrets.possible-credential";

/// Prefixos mais específicos primeiro (`sk-ant-` antes de `sk-`).
fn rules() -> [Rule; 33] {
    use Severity::{High, Medium};
    [
        rule(
            "AKIA",
            (16, 16),
            upper,
            2.0,
            "chave de acesso AWS",
            GENERIC,
            High,
        ),
        rule(
            "ASIA",
            (16, 16),
            upper,
            2.0,
            "chave temporária AWS",
            GENERIC,
            High,
        ),
        rule(
            "ghp_",
            (36, 251),
            alnum,
            0.0,
            "token pessoal do GitHub",
            GENERIC,
            High,
        ),
        rule(
            "gho_",
            (36, 251),
            alnum,
            0.0,
            "token OAuth do GitHub",
            GENERIC,
            High,
        ),
        rule(
            "ghu_",
            (36, 251),
            alnum,
            0.0,
            "token de usuário de app GitHub",
            GENERIC,
            High,
        ),
        rule(
            "ghs_",
            (36, 251),
            alnum,
            0.0,
            "token de servidor do GitHub",
            GENERIC,
            High,
        ),
        rule(
            "ghr_",
            (36, 251),
            alnum,
            0.0,
            "token de renovação do GitHub",
            GENERIC,
            High,
        ),
        rule(
            "github_pat_",
            (29, 244),
            token,
            3.0,
            "token granular do GitHub",
            GENERIC,
            High,
        ),
        rule(
            "glpat-",
            (20, ANY),
            token,
            0.0,
            "token de acesso GitLab",
            "leaks.gitlab-token",
            High,
        ),
        rule(
            "xoxb-",
            (20, ANY),
            token,
            0.0,
            "token de bot do Slack",
            "leaks.slack-token",
            High,
        ),
        rule(
            "xoxp-",
            (20, ANY),
            token,
            0.0,
            "token de usuário do Slack",
            "leaks.slack-token",
            High,
        ),
        rule(
            "xoxa-",
            (20, ANY),
            token,
            0.0,
            "token de app do Slack",
            "leaks.slack-token",
            High,
        ),
        rule(
            "npm_",
            (36, 36),
            alnum,
            0.0,
            "token de automação npm",
            "leaks.npm-token",
            High,
        ),
        rule(
            "sk_live_",
            (16, ANY),
            alnum,
            3.0,
            "chave secreta Stripe (produção)",
            "leaks.stripe-key",
            High,
        ),
        rule(
            "rk_live_",
            (16, ANY),
            alnum,
            3.0,
            "chave restrita Stripe (produção)",
            "leaks.stripe-key",
            High,
        ),
        rule(
            "sk_test_",
            (16, ANY),
            alnum,
            3.0,
            "chave secreta Stripe (teste)",
            "leaks.stripe-key",
            Medium,
        ),
        rule(
            "whsec_",
            (24, ANY),
            alnum,
            3.0,
            "segredo de webhook Stripe",
            "leaks.stripe-key",
            High,
        ),
        rule(
            "sb_secret_",
            (14, ANY),
            token,
            3.0,
            "chave secreta Supabase",
            "leaks.supabase-service-key",
            High,
        ),
        rule(
            "sbp_",
            (40, 40),
            hex,
            3.0,
            "token de acesso pessoal Supabase",
            "leaks.supabase-access-token",
            High,
        ),
        rule(
            "sk-ant-",
            (32, ANY),
            token,
            3.5,
            "chave de API Anthropic",
            "leaks.ai-api-key",
            High,
        ),
        rule(
            "sk-proj-",
            (32, ANY),
            token,
            3.5,
            "chave de API OpenAI (projeto)",
            "leaks.ai-api-key",
            High,
        ),
        rule(
            "sk-svcacct-",
            (32, ANY),
            token,
            3.5,
            "chave de API OpenAI (conta de serviço)",
            "leaks.ai-api-key",
            High,
        ),
        rule(
            "sk-",
            (48, 48),
            alnum,
            3.5,
            "chave de API OpenAI",
            "leaks.ai-api-key",
            High,
        ),
        rule(
            "shpat_",
            (32, 32),
            hex,
            3.0,
            "token de app Shopify",
            "leaks.shopify-token",
            High,
        ),
        rule(
            "shpss_",
            (32, 32),
            hex,
            3.0,
            "segredo compartilhado Shopify",
            "leaks.shopify-token",
            High,
        ),
        rule(
            "shpca_",
            (32, 32),
            hex,
            3.0,
            "token de app personalizado Shopify",
            "leaks.shopify-token",
            High,
        ),
        rule(
            "GOCSPX-",
            (28, 28),
            token,
            3.0,
            "segredo de cliente OAuth do Google",
            "leaks.google-oauth-secret",
            High,
        ),
        rule(
            "hf_",
            (34, 40),
            alnum,
            3.5,
            "token Hugging Face",
            "leaks.ai-api-key",
            High,
        ),
        rule(
            "dop_v1_",
            (64, 64),
            hex,
            3.0,
            "token DigitalOcean",
            "leaks.cloud-token",
            High,
        ),
        rule(
            "doo_v1_",
            (64, 64),
            hex,
            3.0,
            "token OAuth DigitalOcean",
            "leaks.cloud-token",
            High,
        ),
        rule(
            "key-",
            (32, 32),
            lower_alnum,
            3.3,
            "chave de API Mailgun",
            "leaks.email-api-key",
            High,
        ),
        rule(
            "SG.",
            (66, 66),
            |b| token(b) || b == b'.',
            3.5,
            "chave de API SendGrid",
            "leaks.email-api-key",
            High,
        ),
        rule(
            "eyJ",
            (20, 8192),
            |b| token(b) || b == b'.',
            0.0,
            "JWT com papel service_role",
            "leaks.supabase-service-key",
            High,
        ),
    ]
}

fn masked(prefix: &str, total: usize) -> String {
    format!("{prefix}…({total} caracteres)")
}

/// Classifica um único token (sem espaços nem pontuação ao redor).
pub fn classify(word: &str) -> Option<SecretMatch> {
    if word.len() > 8192 || placeholder(word) {
        return None;
    }
    for r in rules() {
        let Some(body) = word.strip_prefix(r.prefix) else {
            continue;
        };
        if !(r.body.0..=r.body.1).contains(&body.len())
            || !body.bytes().all(r.charset)
            || (r.entropy > 0.0 && entropy(body) < r.entropy)
        {
            continue;
        }
        if r.prefix == "SG." {
            // SG.<22>.<43>
            let parts: Vec<&str> = body.split('.').collect();
            if parts.len() != 2 || parts[0].len() != 22 || parts[1].len() != 43 {
                continue;
            }
        }
        if r.prefix == "eyJ" && jwt_role(word).as_deref() != Some("service_role") {
            continue;
        }
        return Some(SecretMatch {
            label: r.label,
            rule: r.rule,
            severity: r.severity.clone(),
            confidence: "pattern",
            masked: masked(if r.prefix == "eyJ" { "eyJ" } else { r.prefix }, word.len()),
        });
    }
    None
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Corta pontos nas pontas (fim de frase, `a.b` minificado) mas mantém os internos (JWT, SendGrid).
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_ascii() || !word_byte(c as u8))
        .map(|w| w.trim_matches('.'))
        .filter(|w| w.len() >= 12)
}

fn after(text: &str, at: usize, ok: fn(u8) -> bool) -> &str {
    let rest = &text[at..];
    let end = rest.bytes().position(|b| !ok(b)).unwrap_or(rest.len());
    &rest[..end]
}

/// Padrões que atravessam separadores (URLs de webhook, `AccountKey=`, token do Telegram).
fn structured(text: &str, found: &mut Vec<SecretMatch>) {
    let mut push = |label, rule, masked: String| {
        found.push(SecretMatch {
            label,
            rule,
            severity: Severity::High,
            confidence: "pattern",
            masked,
        })
    };
    if let Some(at) = text.find("hooks.slack.com/services/") {
        let path = after(text, at + 25, |b| token(b) || b == b'/');
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() >= 3
            && parts[0].starts_with('T')
            && parts[2].len() >= 20
            && !placeholder(path)
        {
            push(
                "URL de webhook do Slack",
                "leaks.webhook-url",
                "https://hooks.slack.com/services/…(oculto)".into(),
            );
        }
    }
    for host in ["discord.com/api/webhooks/", "discordapp.com/api/webhooks/"] {
        if let Some(at) = text.find(host) {
            let path = after(text, at + host.len(), |b| token(b) || b == b'/');
            let mut parts = path.split('/');
            let id = parts.next().unwrap_or("");
            let secret = parts.next().unwrap_or("");
            if id.len() >= 17 && id.bytes().all(|b| b.is_ascii_digit()) && secret.len() >= 60 {
                push(
                    "URL de webhook do Discord",
                    "leaks.webhook-url",
                    format!("https://{host}…(oculto)"),
                );
                break;
            }
        }
    }
    // Token de bot do Telegram: <8–10 dígitos>:AA<33 caracteres>.
    let mut from = 0;
    while let Some(pos) = text[from..].find(":AA") {
        let colon = from + pos;
        let digits = text[..colon]
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let start = colon - digits;
        let boundary = start == 0 || !word_byte(text.as_bytes()[start - 1]);
        let secret = after(text, colon + 1, token);
        if (8..=10).contains(&digits) && boundary && secret.len() == 35 {
            push(
                "token de bot do Telegram",
                "leaks.telegram-token",
                masked("…:AA", digits + 1 + secret.len()),
            );
            break;
        }
        from = colon + 3;
    }
    if let Some(at) = text.find("AccountKey=") {
        let key = after(text, at + 11, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
        });
        if key.len() >= 80 && entropy(key) >= 4.5 && !placeholder(key) {
            push(
                "chave de conta do Azure Storage",
                "leaks.cloud-token",
                masked("AccountKey=", key.len()),
            );
        }
    }
    if text.contains("\"service_account\"")
        && text.contains("\"private_key_id\"")
        && crate::private_key_material(text)
    {
        push(
            "JSON de conta de serviço do Google com chave privada",
            "leaks.private-key",
            "{\"type\": \"service_account\", \"private_key\": …}".into(),
        );
    }
}

/// Variável de build pública (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`) cujo nome
/// indica segredo e cujo valor parece real. Tudo com esse prefixo vai para o navegador.
fn public_env_secret(text: &str, found: &mut Vec<SecretMatch>) {
    const PREFIXES: [&str; 4] = ["NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_"];
    const SECRET_NAMES: [&str; 5] = [
        "SERVICE_ROLE",
        "SECRET",
        "PRIVATE_KEY",
        "PASSWORD",
        "ADMIN_KEY",
    ];
    for prefix in PREFIXES {
        let mut from = 0;
        while let Some(pos) = text[from..].find(prefix) {
            let start = from + pos;
            from = start + prefix.len();
            if start > 0 && upper(text.as_bytes()[start - 1]) {
                continue;
            }
            let name = after(text, start, |b| upper(b) || b == b'_');
            if !SECRET_NAMES
                .iter()
                .any(|s| name[prefix.len()..].contains(s))
            {
                continue;
            }
            // NOME: "valor" | NOME = "valor" | NOME=valor (.env)
            let rest = text[start + name.len()..].trim_start_matches([' ', '"', '\'']);
            let Some(rest) = rest.strip_prefix([':', '=']) else {
                continue;
            };
            let rest = rest.trim_start_matches([' ', '"', '\'', '`']);
            let value = after(rest, 0, |b| {
                token(b) || matches!(b, b'.' | b'+' | b'/' | b'=')
            });
            if value.len() >= 16 && entropy(value) >= 3.2 && !placeholder(value) {
                found.push(SecretMatch {
                    label: "variável pública de build com nome de segredo",
                    rule: "leaks.public-env-secret",
                    severity: Severity::Medium,
                    confidence: "heuristic",
                    masked: format!("{name}=…({} caracteres)", value.len()),
                });
                return;
            }
        }
    }
}

/// Todos os tipos de segredo no texto, um por tipo. Não inclui chave PEM nem string de
/// conexão (cada chamador trata esses casos com o contexto que tem).
pub fn scan_text(text: &str) -> Vec<SecretMatch> {
    let mut found: Vec<SecretMatch> = vec![];
    for word in words(text) {
        if let Some(m) = classify(word) {
            if !found.iter().any(|f| f.label == m.label) {
                found.push(m);
            }
        }
    }
    structured(text, &mut found);
    public_env_secret(text, &mut found);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<&'static str> {
        scan_text(text).into_iter().map(|m| m.label).collect()
    }

    #[test]
    fn recognises_provider_formats_and_masks_values() {
        let cases = [
            (concat!("AK", "IAQWERTYUIOPASDFGH"), "chave de acesso AWS"),
            (
                concat!("gh", "p_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
                "token pessoal do GitHub",
            ),
            (
                "ghu_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
                "token de usuário de app GitHub",
            ),
            (
                concat!("sk", "_live_51H8aB2cD3eF4gH5iJ6kL7mN8"),
                "chave secreta Stripe (produção)",
            ),
            (
                concat!("rk", "_live_51H8aB2cD3eF4gH5iJ6kL7mN8"),
                "chave restrita Stripe (produção)",
            ),
            (
                concat!("wh", "sec_Q8r2T5y7U1i3O9p4A6s8D2f5G7h1"),
                "segredo de webhook Stripe",
            ),
            (
                concat!("sb", "_secret_Q8r2T5y7U1i3O9p4A6s8"),
                "chave secreta Supabase",
            ),
            (
                concat!("sb", "p_3f9a1c7e5b2d8a4f6c0e9b1d7a3f5c8e2b4d6a1c"),
                "token de acesso pessoal Supabase",
            ),
            (
                concat!("sk", "-ant-api03-Q8r2T5y7U1i3O9p4A6s8D2f5G7h1J3k5L7z9X1c3"),
                "chave de API Anthropic",
            ),
            (
                concat!("sk", "-proj-Q8r2T5y7U1i3O9p4A6s8D2f5G7h1J3k5L7z9X1c3"),
                "chave de API OpenAI (projeto)",
            ),
            (
                "sk-Q8r2T5y7U1i3O9p4A6s8D2f5G7h1J3k5L7z9X1c3V5b7N9m1",
                "chave de API OpenAI",
            ),
            (
                concat!("sh", "pat_3f9a1c7e5b2d8a4f6c0e9b1d7a3f5c8e"),
                "token de app Shopify",
            ),
            (
                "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",
                "segredo de cliente OAuth do Google",
            ),
            (
                concat!("hf", "_Q8r2T5y7U1i3O9p4A6s8D2f5G7h1J3k5L7"),
                "token Hugging Face",
            ),
            (
                concat!(
                    "do",
                    "p_v1_3f9a1c7e5b2d8a4f6c0e9b1d7a3f5c8e2b4d6a1c3f9a1c7e5b2d8a4f6c0e9b1d"
                ),
                "token DigitalOcean",
            ),
            (
                concat!("ke", "y-3f9a1c7e5b2d8a4f6c0e9b1d7a3f5c8e"),
                "chave de API Mailgun",
            ),
            (
                concat!(
                    "SG",
                    ".Q8r2T5y7U1i3O9p4A6s8D2.f5G7h1J3k5L7z9X1c3V5b7N9m1Q8r2T5y7U1i3O9p4A"
                ),
                "chave de API SendGrid",
            ),
        ];
        for (secret, label) in cases {
            let text = format!("const k = \"{secret}\";");
            let found = scan_text(&text);
            assert_eq!(
                found.iter().map(|m| m.label).collect::<Vec<_>>(),
                vec![label],
                "{secret}"
            );
            assert!(
                !found[0].masked.contains(&secret[secret.len() - 8..]),
                "{secret}"
            );
        }
    }

    #[test]
    fn supabase_service_role_jwt_is_secret_but_anon_is_public() {
        // {"role":"service_role"} / {"role":"anon"}
        let service = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJl";
        let anon = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.c2lnbmF0dXJl";
        assert_eq!(
            kinds(&format!("x='{service}'")),
            vec!["JWT com papel service_role"]
        );
        assert!(kinds(&format!("x='{anon}'")).is_empty());
        assert!(public_key(anon, false));
        assert!(!scan_text(&format!("x='{service}'"))[0]
            .masked
            .contains("c2lnbmF0dXJl"));
    }

    #[test]
    fn structured_secrets_across_separators() {
        assert_eq!(
            kinds(concat!(
                "fetch('https://ho",
                "oks.slack.com/services/T0123ABCD/B0123ABCD/q8r2T5y7U1i3O9p4A6s8D2f5')"
            )),
            vec!["URL de webhook do Slack"]
        );
        assert_eq!(
            kinds(concat!("const u='https://di", "scord.com/api/webhooks/123456789012345678/Q8r2T5y7U1i3O9p4A6s8D2f5G7h1J3k5L7z9X1c3V5b7N9m1Q8r2T5y7U1i3O9p4A6s8'")),
            vec!["URL de webhook do Discord"]
        );
        assert_eq!(
            kinds("bot('1234567890:AAQ8r2T5y7U1i3O9p4A6s8D2f5G7h1J3k5L')"),
            vec!["token de bot do Telegram"]
        );
        let azure = format!(
            "DefaultEndpointsProtocol=https;AccountName=x;AccountKey={};EndpointSuffix=core.windows.net",
            "Q8r2T5y7U1i3O9p4A6s8D2f5G7h1J3k5L7z9X1c3V5b7N9m1Q8r2T5y7U1i3O9p4A6s8D2f5G7h1J3k5L7z9+/=="
        );
        assert_eq!(kinds(&azure), vec!["chave de conta do Azure Storage"]);
    }

    #[test]
    fn public_build_variables_with_secret_names_are_flagged() {
        let bundle = r#"{NEXT_PUBLIC_SUPABASE_URL:"https://x.supabase.co",NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY:"q8R2t5Y7u1I3o9P4a6S8d2F5"}"#;
        let found = scan_text(bundle);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Medium);
        assert_eq!(found[0].confidence, "heuristic");
        assert!(!found[0].masked.contains("q8R2t5"));
        // Nome público inofensivo ou valor placeholder: nada.
        assert!(scan_text(r#"VITE_MAPBOX_TOKEN:"pk.q8R2t5Y7u1I3o9P4a6S8d2F5""#).is_empty());
        assert!(scan_text("VITE_API_SECRET=changeme_please_now").is_empty());
    }

    #[test]
    fn common_lookalikes_are_not_secrets() {
        for text in [
            "const skeleton = 'sk-loading-placeholder-component-wrapper';",
            "key-value-store-implementation-details",
            "AKIA_EXAMPLE_KEY",
            "ghp_short",
            "hf_hub_download_and_cache_the_model_files",
            "pk_live_51H8aB2cD3eF4gH5iJ6kL7mN8",
            concat!("AI", "zaSyA9xQ2vL8mR4cT6zN1pS5uW3kExemplo12"),
            concat!("sk", "_live_xxxxxxxxxxxxxxxxxxxxxxxx"),
            concat!(
                "https://ho",
                "oks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX-example"
            ),
            "time 12:30:AA",
        ] {
            assert!(scan_text(text).is_empty(), "{text}: {:?}", scan_text(text));
        }
    }
}
