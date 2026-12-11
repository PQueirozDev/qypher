//! Leak Hunter works on local strings only. Values are discarded before a finding is built.
use crate::{SourceFinding, SECRETS_DETECTOR_VERSION};
use scanner_core::secrets::{entropy, placeholder, public_key, scan_text};
use scanner_core::Severity;
use sha2::{Digest, Sha256};

fn literal<'a>(path: &str, value: &'a str) -> Option<&'a str> {
    let value = value.trim();
    if value.starts_with(['\'', '"', '`']) {
        let quote = value.as_bytes()[0];
        let mut escaped = false;
        for (index, byte) in value.bytes().enumerate().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if byte == b'\\' {
                escaped = true;
                continue;
            }
            if byte == quote {
                return Some(&value[1..index]);
            }
        }
        None
    } else if path
        .rsplit('/')
        .next()
        .is_some_and(|name| name == ".env" || name.starts_with(".env."))
    {
        Some(
            value
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches([';', ',']),
        )
    } else {
        None
    }
}

fn credential(
    kind: &str,
    rule_id: &str,
    path: &str,
    line: usize,
    confidence: &str,
    severity: Severity,
) -> SourceFinding {
    SourceFinding {
        id: format!("{:x}", Sha256::digest(format!("{rule_id}|{path}|{line}"))),
        rule_id: rule_id.into(), detector_version: SECRETS_DETECTOR_VERSION.into(),
        title: format!("Leak Hunter: {kind}"),
        description: "Um padrão de credencial foi observado em um arquivo local. Isso não prova validade, exposição pública ou uso indevido; valide a origem sem divulgar o valor.".into(),
        category: "secrets".into(), severity, confidence: confidence.into(), path: path.into(), line,
        evidence: format!("{kind} na linha {line}. Valor e prefixo completamente ocultados; conteúdo da linha não armazenado."),
        impact: "Se a credencial for real e tiver sido compartilhada, alguém poderá usar os privilégios associados. Um arquivo local ou uma fixture não demonstra acesso externo.".into(),
        recommendation: "Confirme a finalidade sem copiar a credencial. Se for real e exposta, revogue/rotacione no fornecedor, remova o literal e o histórico compartilhado e use variáveis de ambiente ou um cofre. Não basta apagar o arquivo.".into(),
        verification: "Revogue a credencial anterior, substitua-a por uma nova fora do código, execute os testes funcionais e repita o Leak Hunter. Verifique também o histórico Git e os artefatos publicados por um processo autorizado separado.".into(),
        suggested_fix: None,
        reference: "CWE-798 — https://cwe.mitre.org/data/definitions/798.html".into(),
    }
}

pub fn analyze_line(
    path: &str,
    line: &str,
    number: usize,
    firebase_context: bool,
) -> Option<SourceFinding> {
    // Arquivo .pem real: o cabeçalho fica sozinho na linha (o material vem nas seguintes).
    // Dentro de uma linha de código, exige material de verdade depois do cabeçalho, para não
    // acusar bibliotecas que só usam o cabeçalho como constante (jsencrypt, node-forge).
    let trimmed = line.trim().trim_matches(['"', '\'', '`', ',', ';']);
    let header_only = trimmed.len() <= 64
        && trimmed.starts_with("-----BEGIN ")
        && trimmed.ends_with("PRIVATE KEY-----");
    if header_only || scanner_core::private_key_material(line) {
        return Some(credential(
            "possível chave privada",
            "leaks.private-key",
            path,
            number,
            "pattern",
            Severity::High,
        ));
    }
    // Catálogo compartilhado com a auditoria web (prefixos de provedores, JWT service_role,
    // webhooks, variáveis públicas de build com nome de segredo).
    if let Some(m) = scan_text(line).into_iter().next() {
        let confidence = if m.confidence == "heuristic" {
            "contextual"
        } else {
            "pattern"
        };
        return Some(credential(
            m.label, m.rule, path, number, confidence, m.severity,
        ));
    }
    let (key, value) = line.split_once('=').or_else(|| line.split_once(':'))?;
    let key = key.to_ascii_lowercase();
    let value = literal(path, value)?;
    if value.len() > 1024 || public_key(value, firebase_context) || placeholder(value) {
        return None;
    }
    let password = key.contains("password") || key.contains("passwd");
    let token = [
        "api_key",
        "apikey",
        "secret",
        "access_token",
        "accesskey",
        "access_key",
        "auth_token",
        "bearer_token",
    ]
    .iter()
    .any(|word| key.contains(word));
    if (password && value.len() >= 4 && !value.contains(['(', '{']))
        || (token && value.len() >= 16 && entropy(value) >= 3.2 && !value.contains([' ', '(', '{']))
    {
        return Some(credential(
            "possível credencial literal",
            "secrets.possible-credential",
            path,
            number,
            "contextual",
            Severity::High,
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use scanner_core::secrets::jwt_role;
    #[test]
    fn entropy_needs_credential_context_and_values_are_never_retained() {
        let value = "A9xQ2vL8mR4cT6zN1pS5uW3k";
        assert!(analyze_line(
            "src/app.ts",
            &format!("const checksum = '{value}';"),
            1,
            false
        )
        .is_none());
        let finding = analyze_line(
            "src/app.ts",
            &format!("const api_key = '{value}';"),
            2,
            false,
        )
        .unwrap();
        assert_eq!(finding.confidence, "contextual");
        assert!(!serde_json::to_string(&finding).unwrap().contains(value));
        assert!(analyze_line(".env", "API_KEY=replace_me_with_your_key", 1, false).is_none());
        assert!(analyze_line(
            "src/app.ts",
            "const api_key = process.env.API_KEY;",
            1,
            false
        )
        .is_none());
    }
    #[test]
    fn legitimate_public_keys_are_not_credentials_by_themselves() {
        assert!(analyze_line(
            "src/config.ts",
            concat!("const apiKey = 'AI", "zaSyA9xQ2vL8mR4cT6zN1pS5uW3k';"),
            1,
            true
        )
        .is_none());
        assert!(analyze_line(
            ".env",
            "API_KEY=sb_publishable_A9xQ2vL8mR4cT6zN1pS5uW3k",
            1,
            false
        )
        .is_none());
        let anon = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.signature";
        assert!(analyze_line(
            "src/config.ts",
            &format!("const api_key = '{anon}';"),
            1,
            false
        )
        .is_none());
        let privileged = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signature";
        let finding = analyze_line(
            "src/config.ts",
            &format!("const key = '{privileged}';"),
            1,
            false,
        )
        .unwrap();
        assert_eq!(finding.rule_id, "leaks.supabase-service-key");
        assert!(!format!("{finding:?}").contains(privileged));
    }
    #[test]
    fn hardcoded_development_password_is_reviewable_without_requiring_entropy() {
        assert!(analyze_line(".env.local", "DB_PASSWORD=admin123", 1, false).is_some());
        assert!(analyze_line("src/app.ts", "const password = '';", 1, false).is_none());
        assert!(analyze_line(
            "src/app.ts",
            "const password = 'example-password';",
            1,
            false
        )
        .is_none());
    }
    #[test]
    fn malformed_or_large_jwt_payloads_are_not_decoded() {
        assert!(jwt_role("a.invalid!.c").is_none());
        assert!(jwt_role(&format!("a.{}.c", "x".repeat(5000))).is_none());
    }
}
