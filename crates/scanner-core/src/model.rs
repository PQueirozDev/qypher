use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: String,
    pub name: String,
    pub url: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScanConfig {
    pub project_id: String,
    pub url: String,
    pub authorized: bool,
    pub allow_private: bool,
    pub path_prefix: String,
    pub max_requests: u16,
    pub max_redirects: u8,
    pub timeout_seconds: u64,
    /// Busca por arquivos expostos e análise do HTML da página. Consentimento próprio.
    #[serde(default)]
    pub discovery: bool,
    /// Testes ativos não destrutivos (reflexão de origem CORS, métodos HTTP).
    #[serde(default)]
    pub active_checks: bool,
    /// Back-ends de terceiros (Supabase, Firebase) que o dono autorizou testar, um por um.
    /// Só leitura, e só se o host também aparecer no próprio site. Ver `policy::external_kind`.
    #[serde(default)]
    pub external_hosts: Vec<String>,
    /// Consulta a base pública OSV (api.osv.dev) com nome e versão das bibliotecas
    /// identificadas. Só nome e versão saem da máquina: nunca a URL do site nem código.
    #[serde(default)]
    pub allow_osv: bool,
    /// Como e quando a autorização foi declarada, para constar no relatório.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<Authorization>,
}

/// Declaração de autorização feita por quem rodou a auditoria. O Qypher não verifica
/// propriedade do domínio: registra a declaração e o escopo a que ela se refere.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Authorization {
    /// Data e hora (UTC, RFC 3339) da declaração.
    pub declared_at: String,
    /// `flag` (--authorized) ou `prompt` (confirmação no terminal).
    pub method: String,
    /// Origem e prefixo autorizados.
    pub scope: String,
    /// Back-ends externos incluídos na autorização.
    #[serde(default)]
    pub external_hosts: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Unrated,
    /// Reservada para achados confirmados com impacto direto e amplo (ex.: SQL injection
    /// confirmada por comportamento consistente). Nunca atribuída por heurística isolada.
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// Grau de certeza de um achado.
///
/// - `Confirmed`: verificado por um teste dedicado (ex.: o arquivo exposto foi lido e o
///   conteúdo bate com o formato esperado; comportamento repetido de forma consistente).
/// - `Firm`: observado diretamente na resposta (ex.: cabeçalho ausente).
/// - `Tentative`: indício por heurística; precisa de verificação manual.
///
/// Aceita os nomes antigos dos relatórios já salvos (`observed`, `heuristic`).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Confirmed,
    #[default]
    #[serde(alias = "observed")]
    Firm,
    #[serde(alias = "heuristic", alias = "pattern")]
    Tentative,
}

impl Confidence {
    pub fn label(&self) -> &'static str {
        match self {
            Confidence::Confirmed => "confirmado",
            Confidence::Firm => "observado",
            Confidence::Tentative => "suspeita",
        }
    }
}

/// Situação de triagem de um achado. Novo achado começa `Open`; o dono marca
/// `Confirmed` ou `FalsePositive`; a comparação marca `Fixed` quando some com cobertura.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    #[default]
    Open,
    Confirmed,
    FalsePositive,
    Fixed,
}

impl FindingStatus {
    pub fn label(&self) -> &'static str {
        match self {
            FindingStatus::Open => "aberto",
            FindingStatus::Confirmed => "confirmado",
            FindingStatus::FalsePositive => "falso positivo",
            FindingStatus::Fixed => "corrigido",
        }
    }

    /// Achados descartados ou corrigidos não contam no índice de risco.
    pub fn counts(&self) -> bool {
        matches!(self, FindingStatus::Open | FindingStatus::Confirmed)
    }
}

/// Pontuação CVSS v3.1 (base). Só presente quando o vetor tem justificativa explícita.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Cvss {
    pub vector: String,
    pub score: f32,
    pub justification: String,
}

impl Cvss {
    /// Calcula a nota a partir do vetor. `None` se o vetor for inválido.
    pub fn new(vector: &str, justification: &str) -> Option<Self> {
        Some(Self {
            score: crate::cvss::base_score(vector)?,
            vector: vector.into(),
            justification: justification.into(),
        })
    }
}

fn finding_id(detector: &str, location: &str, parameter: Option<&str>) -> String {
    let key = match parameter {
        Some(p) => format!("{detector}|{location}|{p}"),
        None => format!("{detector}|{location}"),
    };
    format!("{:x}", Sha256::digest(key))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub detector_id: String,
    pub detector_version: String,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub classification: String,
    pub location: String,
    pub evidence: String,
    pub impact: String,
    pub recommendation: String,
    pub references: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub verification: String,
    /// Fraqueza correspondente (ex.: `CWE-693`). Vazio em boas práticas e snapshots antigos.
    #[serde(default)]
    pub cwe: String,
    /// Categoria do OWASP Top 10 2021. Vazio quando não se aplica.
    #[serde(default)]
    pub owasp: String,
    /// Prévia MASCARADA do conteúdo exposto publicamente (ex.: um `.env` acessível):
    /// nomes de chave e estrutura ficam visíveis, mas os valores são parcialmente ocultados,
    /// para o responsável confirmar o vazamento sem o app guardar o segredo inteiro.
    /// Redigido na exportação quando a redação está ligada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<String>,
    /// Parâmetro envolvido (ex.: `id` em `?id=`). Faz parte da identidade do achado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
    /// CVSS v3.1 base, só quando o vetor é justificável para o detector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Cvss>,
    /// Explicação técnica do risco, em linguagem direta.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub explanation: String,
    #[serde(default)]
    pub status: FindingStatus,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: &str,
        observation: &HttpObservation,
        title: &str,
        severity: Severity,
        evidence: &str,
        impact: &str,
        recommendation: &str,
        reference: &str,
    ) -> Self {
        Self::at(
            id,
            &observation.url,
            title,
            severity,
            evidence,
            impact,
            recommendation,
            reference,
        )
    }

    /// Achado associado a uma URL, sem depender de uma observação HTTP completa.
    #[allow(clippy::too_many_arguments)]
    pub fn at(
        id: &str,
        location: &str,
        title: &str,
        severity: Severity,
        evidence: &str,
        impact: &str,
        recommendation: &str,
        reference: &str,
    ) -> Self {
        let taxonomy = crate::taxonomy::taxonomy(id);
        Self {
            cwe: taxonomy.map(|t| t.cwe.to_string()).unwrap_or_default(),
            owasp: taxonomy.map(|t| t.owasp.to_string()).unwrap_or_default(),
            id: finding_id(id, location, None),
            detector_id: id.into(),
            detector_version: "1.0.0".into(),
            title: title.into(),
            category: crate::taxonomy::category(id).into(),
            severity,
            confidence: Confidence::Firm,
            classification: "configuration".into(),
            location: location.into(),
            evidence: evidence.into(),
            impact: impact.into(),
            recommendation: recommendation.into(),
            references: vec![reference.into()],
            description: format!("{title}. A interpretação depende do contexto e da cobertura da verificação."),
            verification: "Aplique a recomendação em um ambiente de teste e repita a mesma verificação, no mesmo escopo. Confira a evidência e a cobertura; ausência de achados isoladamente não comprova correção.".into(),
            sample: None,
            parameter: None,
            cvss: crate::taxonomy::cvss(id),
            explanation: crate::taxonomy::explanation(id).into(),
            status: FindingStatus::Open,
        }
    }

    /// Associa o achado a um parâmetro. A identidade passa a incluir o parâmetro, para
    /// dois parâmetros vulneráveis na mesma URL não virarem um achado só.
    pub fn with_parameter(mut self, parameter: &str) -> Self {
        self.id = finding_id(&self.detector_id, &self.location, Some(parameter));
        self.parameter = Some(parameter.into());
        self
    }

    /// Anexa uma prévia MASCARADA do conteúdo exposto. O valor inteiro nunca é guardado.
    pub fn with_sample(mut self, bytes: &[u8]) -> Self {
        self.sample = leak_sample(bytes);
        self
    }
}

/// Oculta parte de um valor sensível: mantém até 2 caracteres no início e marca o tamanho.
/// Nunca devolve o valor completo. `ab••••• (18)`; valores curtos ficam totalmente ocultos.
fn mask_value(value: &str) -> String {
    let n = value.chars().count();
    if n == 0 {
        return String::new();
    }
    let keep = if n >= 8 { 2 } else { 0 };
    let shown: String = value.chars().take(keep).collect();
    let bullets = "•".repeat((n - keep).min(10));
    format!("{shown}{bullets} ({n} caracteres)")
}

/// Há material de chave privada PEM no texto: o cabeçalho seguido de base64 de verdade
/// (ao menos 64 caracteres, ignorando quebras de linha reais ou escapadas como `\n` dentro de
/// strings JavaScript). Só o cabeçalho, como nas bibliotecas de criptografia (jsencrypt,
/// node-forge) que o usam como constante, não conta.
pub fn private_key_material(text: &str) -> bool {
    const TAIL: &str = "PRIVATE KEY-----";
    let mut from = 0;
    while let Some(offset) = text[from..].find("-----BEGIN") {
        let begin = from + offset;
        let Some(tail) = text[begin..].find(TAIL) else {
            return false;
        };
        let header_end = begin + tail + TAIL.len();
        // Cabeçalho curto (ex.: "-----BEGIN ENCRYPTED PRIVATE KEY-----"), não um trecho qualquer.
        if tail <= 40 {
            let mut count = 0;
            let mut chars = text[header_end..].chars().peekable();
            while let Some(c) = chars.next() {
                if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') {
                    count += 1;
                    if count >= 64 {
                        return true;
                    }
                } else if c == '\\' && matches!(chars.peek(), Some('n' | 'r')) {
                    chars.next();
                } else if !c.is_whitespace() {
                    break;
                }
            }
        }
        // Cabeçalho que não é de chave privada (ex.: CERTIFICATE antes da chave): segue a
        // partir dele, para não pular o cabeçalho real que vem depois.
        from = if tail <= 40 {
            header_end
        } else {
            begin + "-----BEGIN".len()
        };
    }
    false
}

/// Verifica se o lado esquerdo de um par parece um nome de campo (e não conteúdo),
/// para preservar a estrutura `chave: valor` sem revelar o valor.
fn is_key_name(key: &str) -> bool {
    let k = key.trim();
    !k.is_empty()
        && k.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '"' | ' ' | '[' | ']')
        })
}

/// Literal entre aspas que funciona como nome de campo (mantido visível para indicar O QUE
/// vazou): chave de objeto (`"k":`, `'k' =>`), índice (`['k']`), primeiro argumento de
/// `define(` e atributos de identificação (`key=`, `name=`, `id=`). Só identificadores.
fn is_key_literal(before: &str, content: &str, after: &str) -> bool {
    let identifier = !content.is_empty()
        && content.len() <= 64
        && content
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if !identifier {
        return false;
    }
    let before = before.trim_end().to_ascii_lowercase();
    let after = after.trim_start();
    after.starts_with(':')
        || after.starts_with("=>")
        || (before.ends_with('[') && after.starts_with(']'))
        || before.ends_with("define(")
        // Só o atributo inteiro (`<add key="x"`), não `apiKey=` ou `hostname=`.
        || ["key=", "name=", "id="].iter().any(|attribute| {
            before.strip_suffix(attribute).is_some_and(|rest| {
                rest.is_empty() || rest.ends_with(|c: char| c.is_whitespace() || c == '<')
            })
        })
}

/// Oculta o conteúdo de todo literal entre aspas que é valor, preservando as aspas e as chaves.
/// Aspas sem fechamento ocultam o restante da linha (lado seguro).
fn mask_literals(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < chars.len() {
        let quote = chars[i];
        if !matches!(quote, '"' | '\'' | '`') {
            out.push(quote);
            i += 1;
            continue;
        }
        let mut end = i + 1;
        while end < chars.len() && chars[end] != quote {
            end += if chars[end] == '\\' { 2 } else { 1 };
        }
        let content: String = chars[i + 1..end.min(chars.len())].iter().collect();
        out.push(quote);
        if end >= chars.len() {
            out.push_str(&mask_value(&content));
            break;
        }
        let before: String = chars[..i].iter().collect();
        let after: String = chars[end + 1..].iter().collect();
        if is_key_literal(&before, &content, &after) {
            out.push_str(&content);
        } else {
            out.push_str(&mask_value(&content));
        }
        out.push(quote);
        i = end + 1;
    }
    out
}

/// Mascara uma linha de conteúdo exposto: preserva a estrutura (chave, `=`/`:`) e oculta o valor.
fn mask_line(line: &str) -> String {
    let trimmed = line.trim();
    // Delimitadores PEM (`-----BEGIN ... -----`) são apenas cabeçalhos informativos,
    // não segredos — mantêm-se visíveis para indicar O QUE vazou.
    if trimmed.starts_with("-----") {
        return line.to_string();
    }
    // Qualquer outra linha com material de chave privada nunca é devolvida crua:
    // oculta o valor (preservando o nome do campo quando houver).
    if trimmed.contains("PRIVATE KEY") {
        if let Some(pos) = line.find(['=', ':']) {
            let key = &line[..pos];
            let is_key = is_key_name(key);
            if is_key {
                let sep = line[pos..].chars().next().unwrap_or('=');
                return format!("{key}{sep} •••••• (material de chave ocultado)");
            }
        }
        return "•••••• (material de chave ocultado)".to_string();
    }
    for sep in ['=', ':'] {
        if let Some(pos) = line.find(sep) {
            let (key, rest) = line.split_at(pos);
            let value = rest[1..].trim();
            // Só mascara quando há um valor que parece conteúdo (evita mexer em `[core]`).
            if is_key_name(key) && value.len() >= 3 {
                return format!(
                    "{key}{sep} {}",
                    mask_value(value.trim_matches(['"', '\'', ',', ';']))
                );
            }
        }
    }
    // Código e dados (PHP, XML, SQL, JSON minificado): todo literal entre aspas que não é
    // nome de campo é ocultado, seja qual for a forma da linha.
    let line = mask_literals(line);
    // Linha sem par chave/valor: mascara tokens longos (prováveis chaves/tokens).
    let mut out = String::new();
    for word in line.split_inclusive(char::is_whitespace) {
        let core = word.trim();
        let secretish = core.len() >= 16
            && core.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-' | '.')
            });
        if secretish {
            out.push_str(&mask_value(core));
            out.push_str(&word[core.len()..]);
        } else {
            out.push_str(word);
        }
    }
    out
}

/// Converte bytes expostos em uma prévia legível e MASCARADA (até ~1800 caracteres).
/// `None` para conteúdo binário. O valor completo dos segredos nunca é retornado.
pub fn leak_sample(bytes: &[u8]) -> Option<String> {
    let end = bytes.len().min(8192);
    let text = String::from_utf8_lossy(&bytes[..end]);
    let total = text.chars().count();
    let printable = text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        .count();
    // Conteúdo majoritariamente binário (zip, heapdump) não vira prévia legível.
    if total == 0 || printable * 10 < total * 9 {
        return None;
    }
    let mut out = String::new();
    for line in text.lines().take(60) {
        let clean: String = line
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        out.push_str(&mask_line(&clean));
        out.push('\n');
        if out.chars().count() >= 1800 {
            out.push_str("… (restante omitido)");
            break;
        }
    }
    let out = out.trim_end().to_string();
    (!out.is_empty()).then_some(out)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Passed,
    Finding,
    NotRun,
    Error,
}

#[cfg(test)]
mod finding_tests {
    use super::*;

    fn sample() -> Finding {
        Finding::at(
            "headers.csp",
            "https://example.com/",
            "t",
            Severity::Low,
            "e",
            "i",
            "r",
            "ref",
        )
    }

    #[test]
    fn identity_without_parameter_matches_older_reports() {
        // Relatórios salvos antes do campo `parameter` usavam sha256(detector|location).
        let expected = format!("{:x}", Sha256::digest("headers.csp|https://example.com/"));
        assert_eq!(sample().id, expected);
    }

    #[test]
    fn parameter_is_part_of_the_identity() {
        let a = sample().with_parameter("id");
        let b = sample().with_parameter("q");
        assert_ne!(a.id, b.id);
        assert_ne!(a.id, sample().id);
        assert_eq!(a.parameter.as_deref(), Some("id"));
    }

    #[test]
    fn older_confidence_names_still_load() {
        let mut value = serde_json::to_value(sample()).unwrap();
        for (old, new) in [
            ("observed", Confidence::Firm),
            ("heuristic", Confidence::Tentative),
            ("confirmed", Confidence::Confirmed),
        ] {
            value["confidence"] = serde_json::json!(old);
            let f: Finding = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(f.confidence, new);
        }
        // Campos novos ausentes num relatório antigo ganham o padrão.
        let obj = value.as_object_mut().unwrap();
        for key in ["status", "parameter", "cvss", "explanation"] {
            obj.remove(key);
        }
        let f: Finding = serde_json::from_value(value).unwrap();
        assert_eq!(f.status, FindingStatus::Open);
        assert!(f.parameter.is_none() && f.cvss.is_none());
    }

    #[test]
    fn classification_is_centralized() {
        let f = sample();
        assert_eq!(f.category, "Cabeçalhos");
        assert!(!f.explanation.is_empty());
        let env = Finding::at(
            "exposure.env",
            "https://e.com/.env",
            "t",
            Severity::High,
            "e",
            "i",
            "r",
            "ref",
        );
        assert_eq!(env.cvss.as_ref().map(|c| c.score), Some(7.5));
    }
}

#[cfg(test)]
mod leak_tests {
    use super::leak_sample;

    #[test]
    fn attribute_suffixes_do_not_keep_secret_literals_visible() {
        let exposed = br#"<setting apiKey="AKIAIOSFODNN7EXAMPLE" hostname="db.interno.example"/>
"#;
        let preview = leak_sample(exposed).unwrap();
        assert!(!preview.contains("AKIAIOSFODNN7EXAMPLE"), "{preview}");
        assert!(!preview.contains("db.interno.example"), "{preview}");
        // O atributo inteiro key=/name= continua visível (é o nome do campo).
        let named = leak_sample(
            br#"<add key="DbPassword" value="x1y2z3w4v5" />
"#,
        )
        .unwrap();
        assert!(named.contains("DbPassword"), "{named}");
    }

    #[test]
    fn private_key_after_a_certificate_is_still_found() {
        let body = "A".repeat(1600);
        let text = format!(
            r#"cert:"-----BEGIN CERTIFICATE-----\nMIID\n-----END CERTIFICATE-----", key:"-----BEGIN PRIVATE KEY-----\n{body}""#
        );
        assert!(super::private_key_material(&text));
    }
    #[test]
    fn values_are_masked_and_never_shown_whole() {
        // Valor longo o bastante para revelar um prefixo: o restante vira bullets + tamanho.
        let exposed = b"CHAVE_EXEMPLO=abcdefghijklmnop\n[core]\nREGIAO=sa-east-1\n";
        let preview = leak_sample(exposed).unwrap();
        assert!(preview.contains("CHAVE_EXEMPLO="), "a chave deve aparecer");
        assert!(
            preview.contains("ab•"),
            "deve mostrar só o prefixo do valor"
        );
        assert!(
            preview.contains("(16 caracteres)"),
            "deve indicar o tamanho"
        );
        assert!(
            !preview.contains("abcdefghijklmnop"),
            "nunca mostra o valor inteiro"
        );
        assert!(
            preview.contains("[core]"),
            "estrutura sem valor é preservada"
        );
        // Binário (assinatura de zip) não vira prévia legível.
        assert_eq!(
            leak_sample(&[0x50, 0x4b, 0x03, 0x04, 0, 1, 2, 3, 4, 5]),
            None
        );
        assert_eq!(leak_sample(b""), None);
    }

    #[test]
    fn inline_private_key_material_is_never_shown_whole() {
        // Chave privada inline numa linha de valor: o corpo jamais pode vazar.
        let exposed = b"RSA_PRIVATE_KEY=-----BEGIN RSA PRIVATE KEY-----MIIEpAIBAAKCAQEA1234567890abcdef-----END RSA PRIVATE KEY-----\n";
        let preview = leak_sample(exposed).unwrap();
        assert!(
            !preview.contains("MIIEpAIBAAKCAQEA1234567890abcdef"),
            "o material da chave nunca pode aparecer"
        );
        assert!(preview.contains("material de chave ocultado"));
        // Delimitador PEM isolado continua visível (informativo, não é segredo).
        let header = leak_sample(b"-----BEGIN PRIVATE KEY-----\n").unwrap();
        assert!(header.contains("-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn code_config_and_dump_values_are_masked_but_keys_stay_visible() {
        let exposed = concat!(
            "<?php\n",
            "define('DB_PASSWORD', 'S3nhaForte!');\n",
            "$pass = 'hunter2';\n",
            "$config['db_pass'] = \"outraSenha99\";\n",
            "<add key=\"DbPassword\" value=\"Xml$ecret#1\" />\n",
            "INSERT INTO users VALUES (1,'ana@exemplo.com','$2y$10$abcdefghijklmnopqrstuv');\n",
            "{\"db\":{\"user\":\"root\",\"password\":\"jsonSecret42\"}}\n",
            "'host' => 'db.interno', 'senha' => 'arraySecret7',\n",
            "echo 'texto sem fechamento\n",
        );
        let preview = leak_sample(exposed.as_bytes()).unwrap();
        for secret in [
            "S3nhaForte!",
            "hunter2",
            "outraSenha99",
            "Xml$ecret#1",
            "ana@exemplo.com",
            "abcdefghijklmnopqrstuv",
            "jsonSecret42",
            "arraySecret7",
            "db.interno",
            "texto sem fechamento",
        ] {
            assert!(!preview.contains(secret), "vazou {secret}:\n{preview}");
        }
        // Nomes de campo continuam visíveis para indicar o que vazou.
        for key in [
            "DB_PASSWORD",
            "'db_pass'",
            "DbPassword",
            "\"password\"",
            "'senha'",
            "INSERT INTO users",
        ] {
            assert!(preview.contains(key), "esconderia {key}:\n{preview}");
        }
    }

    #[test]
    fn masked_preview_reaches_storage_and_ipc_for_the_owner() {
        let mut finding = super::Finding::at(
            "test",
            "https://example.invalid/",
            "t",
            super::Severity::High,
            "metadata",
            "impact",
            "fix",
            "ref",
        );
        finding.sample = Some("CHAVE=ab•••••••• (18 caracteres)".into());
        let value = serde_json::to_value(&finding).unwrap();
        assert_eq!(
            value.get("sample").and_then(|v| v.as_str()),
            Some("CHAVE=ab•••••••• (18 caracteres)")
        );
        let restored: super::Finding = serde_json::from_value(value).unwrap();
        assert_eq!(
            restored.sample.as_deref(),
            Some("CHAVE=ab•••••••• (18 caracteres)")
        );
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResult {
    pub detector_id: String,
    pub detector_version: String,
    pub resource: String,
    pub status: CheckStatus,
    pub reason: String,
    pub findings: Vec<Finding>,
    /// `NotRun` por desenho (não se aplica a esta resposta ou foi omitido pela política),
    /// e não por limite da execução. Não deixa a cobertura parcial.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_applicable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookieFact {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: bool,
    /// `__Host-`/`__Secure-` sem os atributos exigidos. Ausente em snapshots antigos.
    #[serde(default)]
    pub prefix_violation: bool,
    #[serde(default)]
    pub same_site_none: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsObservation {
    pub certificate_sha256: String,
    pub expires_at: String,
    pub days_remaining: i64,
    pub issuer: String,
    #[serde(default)]
    pub key_algorithm: String,
    #[serde(default)]
    pub key_bits: u32,
    #[serde(default)]
    pub signature_algorithm: String,
    #[serde(default)]
    pub weak_signature: bool,
    #[serde(default)]
    pub validity_days: i64,
    #[serde(default)]
    pub wildcard: bool,
}

/// Resultado de sondas de handshake. `None` em cada campo = inconclusivo.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsProbe {
    pub tls10: Option<bool>,
    pub tls11: Option<bool>,
    pub weak_ciphers: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpObservation {
    pub url: String,
    pub status: u16,
    pub elapsed_ms: u64,
    pub headers: BTreeMap<String, String>,
    pub cookies: Vec<CookieFact>,
    pub tls: Option<TlsObservation>,
    #[serde(default)]
    pub tls_probe: Option<TlsProbe>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Running,
    Completed,
    Failed,
    Cancelled,
    Interrupted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub at: String,
    pub level: LogLevel,
    pub event: String,
    pub message: String,
}

impl LogEntry {
    pub fn new(event: &str, message: &str, level: LogLevel) -> Self {
        Self {
            at: Utc::now().to_rfc3339(),
            level,
            event: crate::clean(event, 64),
            message: crate::clean(message, 1024),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scan {
    pub schema_version: u8,
    pub engine_version: String,
    pub id: String,
    pub config: ScanConfig,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: ScanStatus,
    pub request_count: u16,
    pub observations: Vec<HttpObservation>,
    pub checks: Vec<CheckResult>,
    pub findings: Vec<Finding>,
    pub logs: Vec<LogEntry>,
    pub error: Option<String>,
    /// Índice de postura, calculado só quando a execução conclui. Ver `risk.rs`.
    #[serde(default)]
    pub risk: Option<crate::risk::RiskSummary>,
    /// Redirecionamento que não foi seguido. A análise conclui com o que já foi observado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_redirect: Option<BlockedRedirect>,
    /// Páginas, formulários e parâmetros descobertos pelo rastreamento (varredura profunda).
    #[serde(default, skip_serializing_if = "Inventory::is_empty")]
    pub inventory: Inventory,
    /// Ritmo das requisições (pausa pedida por 429). Só existe durante a execução.
    #[serde(skip)]
    pub pacing: Pacing,
    /// Fase e requisições em tempo real, para o indicador de progresso. Não vai para o JSON.
    #[serde(skip)]
    pub live: Live,
}

/// Fase da auditoria, mostrada no indicador de progresso.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Starting,
    Page,
    Crawl,
    Exposures,
    Bundles,
    Apis,
    Technologies,
    Backends,
    Active,
}

impl Phase {
    const ALL: [Phase; 9] = [
        Phase::Starting,
        Phase::Page,
        Phase::Crawl,
        Phase::Exposures,
        Phase::Bundles,
        Phase::Apis,
        Phase::Technologies,
        Phase::Backends,
        Phase::Active,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Phase::Starting => "Preparando",
            Phase::Page => "Página e cabeçalhos",
            Phase::Crawl => "Rastreando páginas",
            Phase::Exposures => "Arquivos expostos",
            Phase::Bundles => "Bundles JavaScript",
            Phase::Apis => "APIs",
            Phase::Technologies => "Tecnologias",
            Phase::Backends => "Back-ends",
            Phase::Active => "Testes ativos",
        }
    }

    /// Posição desta fase (a partir de 1) e quantas fases a configuração tem.
    /// Back-ends dividem a posição de Tecnologias: só rodam quando aparecem pistas.
    pub fn position(&self, config: &ScanConfig) -> (usize, usize) {
        let mut order = vec![Phase::Page];
        if config.discovery {
            order.extend([
                Phase::Crawl,
                Phase::Exposures,
                Phase::Bundles,
                Phase::Apis,
                Phase::Technologies,
            ]);
        }
        if config.active_checks {
            order.push(Phase::Active);
        }
        let me = if *self == Phase::Backends {
            Phase::Technologies
        } else {
            *self
        };
        let at = order.iter().position(|p| *p == me).map_or(0, |i| i + 1);
        (at, order.len())
    }
}

/// Andamento compartilhado entre o motor e a interface enquanto a auditoria roda.
#[derive(Clone, Debug, Default)]
pub struct Live(std::sync::Arc<LiveState>);

#[derive(Debug, Default)]
pub struct LiveState {
    requests: std::sync::atomic::AtomicU32,
    phase: std::sync::atomic::AtomicU8,
}

impl Live {
    pub fn requests(&self) -> u32 {
        self.0.requests.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn phase(&self) -> Phase {
        let i = self.0.phase.load(std::sync::atomic::Ordering::Relaxed) as usize;
        Phase::ALL.get(i).copied().unwrap_or_default()
    }
}

/// Controle de ritmo compartilhado por todas as fases que enviam requisições.
#[derive(Clone, Debug, Default)]
pub struct Pacing {
    /// Nenhuma requisição nova antes deste instante.
    pub not_before: Option<std::time::Instant>,
    /// O alvo já respondeu 429 nesta execução.
    pub throttled: bool,
}

/// Inventário do que o rastreamento encontrou. Só nomes e caminhos: nunca valores de campos.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Inventory {
    /// Páginas HTML visitadas (sem query).
    #[serde(default)]
    pub pages: Vec<String>,
    /// Endpoints distintos (método + caminho), de links, formulários e da página inicial.
    #[serde(default)]
    pub endpoints: Vec<Endpoint>,
    #[serde(default)]
    pub forms: Vec<FormInfo>,
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    /// Tecnologias identificadas (framework, CMS, bibliotecas), com versão quando exata.
    #[serde(default)]
    pub technologies: Vec<Technology>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Technology {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Onde foi visto: `cabeçalho`, `HTML`, `bundle` ou `cookie`.
    pub source: String,
    /// Pacote npm correspondente, para a consulta ao OSV.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

impl Inventory {
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
            && self.endpoints.is_empty()
            && self.forms.is_empty()
            && self.parameters.is_empty()
            && self.technologies.is_empty()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct Endpoint {
    pub method: String,
    /// URL sem query nem fragmento.
    pub url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FormInfo {
    /// Página onde o formulário aparece.
    pub page: String,
    pub method: String,
    /// Destino do envio, sem query.
    pub action: String,
    /// Nomes dos campos (sem valores). Campos de senha e ocultos aparecem marcados.
    pub fields: Vec<String>,
    /// Tem campo de senha.
    #[serde(default)]
    pub password: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct Parameter {
    pub name: String,
    pub method: String,
    /// Endpoint (sem query) que recebe o parâmetro.
    pub endpoint: String,
    /// `query` ou `form`.
    pub source: String,
    /// Valor de exemplo visto no link, para a requisição de referência. Fica só na memória
    /// (nunca vai para relatório) e é vazio quando o nome sugere token ou segredo.
    #[serde(skip)]
    pub sample: String,
}

/// Por que um redirecionamento não foi seguido.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RedirectBlock {
    /// Outra origem (não canônica): exige nova autorização para esse endereço.
    OtherOrigin,
    /// Mesma origem, mas com parâmetros na URL ou fora do caminho autorizado.
    OutOfScope,
    /// Limite de saltos atingido.
    Limit,
    /// Orçamento de requisições esgotado.
    Budget,
    /// `Location` ausente ou inválido.
    Invalid,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BlockedRedirect {
    /// Destino sem query nem fragmento (que podem carregar tokens).
    pub to: Option<String>,
    pub kind: RedirectBlock,
    pub reason: String,
}

impl Scan {
    pub fn log(&mut self, event: &str, message: &str, level: LogLevel) {
        self.logs.push(LogEntry::new(event, message, level));
    }
    /// Encerra a execução após uma falha interna do worker (por exemplo, pânico), sem
    /// inferir nada sobre os achados: a cobertura fica inconclusiva.
    pub fn mark_crashed(&mut self) {
        self.status = ScanStatus::Failed;
        self.finished_at = Some(Utc::now().to_rfc3339());
        self.risk = None;
        self.error = Some(
            "Falha interna no motor de análise; a execução foi interrompida. Cobertura inconclusiva."
                .into(),
        );
        self.log(
            "scan.crashed",
            "Falha interna no worker; nenhuma conclusão pode ser inferida.",
            LogLevel::Error,
        );
    }
    pub fn new(config: ScanConfig) -> Self {
        Self {
            schema_version: 2,
            engine_version: crate::ENGINE_VERSION.into(),
            id: Uuid::new_v4().to_string(),
            config,
            started_at: Utc::now().to_rfc3339(),
            finished_at: None,
            status: ScanStatus::Running,
            request_count: 0,
            observations: vec![],
            checks: vec![],
            findings: vec![],
            logs: vec![LogEntry::new(
                "scan.created",
                "Execução registrada; aguardando validação da política.",
                LogLevel::Info,
            )],
            error: None,
            risk: None,
            blocked_redirect: None,
            inventory: Inventory::default(),
            pacing: Pacing::default(),
            live: Live::default(),
        }
    }

    /// Conta requisições enviadas (e atualiza o andamento em tempo real).
    pub fn add_requests(&mut self, n: u16) {
        self.request_count = self.request_count.saturating_add(n);
        self.live.0.requests.store(
            u32::from(self.request_count),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Marca a fase em andamento, para o indicador de progresso.
    pub fn set_phase(&mut self, phase: Phase) {
        let i = Phase::ALL.iter().position(|p| *p == phase).unwrap_or(0) as u8;
        self.live
            .0
            .phase
            .store(i, std::sync::atomic::Ordering::Relaxed);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub projects: Vec<Project>,
    pub scans: Vec<Scan>,
}
