//! Classificação dos achados em CWE e OWASP Top 10 (2021), e rótulos em português.
//!
//! O mapeamento segue, quando existe, a classificação usada pelo OWASP ZAP para o alerta
//! equivalente. É uma referência de triagem: não substitui a análise do contexto do alvo.

use crate::{CheckStatus, ScanStatus, Severity};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taxonomy {
    pub cwe: &'static str,
    pub owasp: &'static str,
}

const A01: &str = "A01:2021 Quebra de controle de acesso";
const A02: &str = "A02:2021 Falhas criptográficas";
const A04: &str = "A04:2021 Design inseguro";
const A05: &str = "A05:2021 Configuração insegura";
const A06: &str = "A06:2021 Componentes vulneráveis e desatualizados";
const A07: &str = "A07:2021 Falhas de identificação e autenticação";
const A08: &str = "A08:2021 Falhas de integridade de software e dados";
const A09: &str = "A09:2021 Falhas de registro e monitoramento";

/// Repositório de controle de versão exposto (não confundir com `.git-credentials`).
fn is_repository(id: &str) -> bool {
    matches!(
        id,
        "exposure.git-head" | "exposure.git-config" | "exposure.svn" | "exposure.hg"
    )
}

/// Arquivos que são credenciais por si: chaves, tokens e senhas de serviço.
fn is_credentials_file(id: &str) -> bool {
    matches!(
        id,
        "exposure.git-credentials"
            | "exposure.aws-credentials"
            | "exposure.npmrc"
            | "exposure.ssh-key"
            | "exposure.sftp-config"
            | "exposure.sftp-config-sublime"
            | "exposure.rails-master-key"
            | "exposure.rails-database"
    )
}

/// Especificação OpenAPI/Swagger publicada (todas as variantes do catálogo).
pub fn is_api_spec(id: &str) -> bool {
    id.starts_with("exposure.swagger") && id != "exposure.swagger-ui"
        || id.starts_with("exposure.openapi")
        || id.starts_with("exposure.api-docs")
}

/// Retorna a classificação de um detector. `None` para boas práticas sem fraqueza associada.
pub fn taxonomy(detector_id: &str) -> Option<Taxonomy> {
    let t = |cwe, owasp| Some(Taxonomy { cwe, owasp });
    match detector_id {
        "transport.https" | "page.password-over-http" | "page.mixed-content" => t("CWE-319", A02),
        "headers.hsts" | "headers.hsts-strength" => t("CWE-319", A05),
        "headers.csp" | "headers.csp-strength" | "headers.csp-report-only" => t("CWE-693", A05),
        "headers.nosniff" | "headers.permissions" => t("CWE-693", A05),
        "headers.referrer" | "disclosure.robots" | "disclosure.bundle-routes" => t("CWE-200", A05),
        "page.token-in-url" => t("CWE-598", A04),
        "headers.framing" => t("CWE-1021", A05),
        "headers.disclosure" | "headers.version" | "page.generator" => t("CWE-497", A05),
        "headers.internal-host" | "page.html-comment" => t("CWE-200", A05),
        "headers.debug-token" | "exposure.verbose-error" => t("CWE-209", A05),
        "active.graphql-introspection" | "exposure.graphiql" => t("CWE-200", A05),
        "api.openapi-no-auth" => t("CWE-306", A07),
        "api.unauthenticated-endpoint" => t("CWE-306", A01),
        "api.excessive-data" => t("CWE-213", A01),
        "backend.supabase-rls"
        | "backend.supabase-storage"
        | "backend.firebase-database"
        | "backend.firebase-storage" => t("CWE-284", A01),
        "backend.supabase-schema" => t("CWE-200", A05),
        "backend.supabase-signup" => t("CWE-287", A07),
        "backend.supabase-detected" | "backend.firebase-detected" => t("CWE-200", A05),
        "cookies.attributes" | "cookies.prefix" => t("CWE-614", A05),
        "cors.policy" | "cors.credentials" | "active.cors-reflection" | "active.cors-null" => {
            t("CWE-942", A05)
        }
        "tls.expiry" => t("CWE-324", A02),
        "tls.certificate" => t("CWE-326", A02),
        "tls.invalid-certificate" => t("CWE-295", A02),
        "tls.legacy-version" | "tls.weak-cipher" => t("CWE-327", A02),
        "page.sri" => t("CWE-353", A08),
        "page.compromised-cdn" | "page.dangling-script" => t("CWE-829", A08),
        "page.cryptominer" => t("CWE-506", A08),
        "page.password-external" => t("CWE-522", A04),
        "page.trackers-consent" => t("CWE-359", A01),
        "active.open-redirect" => t("CWE-601", A01),
        "email.dmarc" | "email.spf" => t("CWE-290", A07),
        "page.outdated-library" | "headers.outdated-software" => t("CWE-1104", A06),
        "tech.known-vulnerability" => t("CWE-1395", A06),
        "page.inline-secret" | "page.bundle-secret" => t("CWE-798", A07),
        "page.public-key" => t("CWE-284", A05),
        "page.csrf-token" => t("CWE-352", A01),
        "page.private-ip" => t("CWE-497", A05),
        "active.http-methods" | "active.trace" => t("CWE-749", A05),
        "active.http-redirect" => t("CWE-319", A02),
        "exposure.error-page" => t("CWE-209", A05),
        "exposure.directory-listing" => t("CWE-548", A05),
        "exposure.source-map" => t("CWE-540", A05),
        "exposure.source-map-secret" => t("CWE-798", A07),
        "exposure.crossdomain" => t("CWE-942", A05),
        id if is_api_spec(id) || id == "exposure.swagger-ui" => t("CWE-200", A05),
        "exposure.wp-users" => t("CWE-200", A01),
        "exposure.wp-xmlrpc" => t("CWE-307", A07),
        id if is_repository(id) => t("CWE-527", A05),
        id if is_credentials_file(id) => t("CWE-538", A05),
        id if id.starts_with("exposure.backup")
            || id.ends_with("-sql")
            || id.starts_with("exposure.wp-config-backup")
            || id == "exposure.env-backup"
            || matches!(
                id,
                "exposure.env-old" | "exposure.env-save" | "exposure.env-tilde"
            ) =>
        {
            t("CWE-530", A05)
        }
        "exposure.env" | "exposure.htpasswd" | "exposure.ds-store" => t("CWE-538", A05),
        id if id.starts_with("exposure.env-")
            || id.starts_with("exposure.appsettings")
            || id.starts_with("exposure.spring-")
            || id.starts_with("exposure.sqlite-")
            || matches!(
                id,
                "exposure.terraform-state" | "exposure.gcp-service-account" | "exposure.kubeconfig"
            ) =>
        {
            t("CWE-538", A05)
        }
        id if id.starts_with("exposure.admin") => t("CWE-284", A05),
        id if id.starts_with("exposure.") && id.ends_with("-log") => t("CWE-532", A09),
        "exposure.package-json"
        | "exposure.package-lock"
        | "exposure.yarn-lock"
        | "exposure.composer-lock" => t("CWE-200", A05),
        id if id.starts_with("exposure.") => t("CWE-489", A05),
        _ => None,
    }
}

/// Melhoria de qualidade (busca, celular, acessibilidade, links): não é falha de segurança
/// e não entra no índice de postura.
pub fn is_quality(detector_id: &str) -> bool {
    detector_id.starts_with("quality.")
}

/// Categoria do achado, usada para agrupar no relatório e no terminal.
pub fn category(detector_id: &str) -> &'static str {
    let id = detector_id;
    match id {
        "page.inline-secret"
        | "page.bundle-secret"
        | "exposure.source-map-secret"
        | "page.public-key"
        | "page.token-in-url" => "Segredos",
        "transport.https" | "page.password-over-http" | "page.mixed-content" => "Transporte",
        "page.outdated-library"
        | "headers.outdated-software"
        | "headers.disclosure"
        | "headers.version"
        | "page.generator" => "Tecnologia",
        "active.open-redirect" => "Redirecionamento",
        "active.graphql-introspection" | "exposure.swagger-ui" | "exposure.graphiql" => "API",
        _ if is_api_spec(id) => "API",
        _ if is_quality(id) => "Qualidade",
        _ if id.starts_with("injection.") => "Injeção",
        _ if id.starts_with("xss.") => "XSS",
        _ if id.starts_with("api.") => "API",
        _ if id.starts_with("tech.") => "Tecnologia",
        _ if id.starts_with("cors.") || id.starts_with("active.cors") => "CORS",
        _ if id.starts_with("cookies.") => "Cookies",
        _ if id.starts_with("tls.") => "TLS",
        _ if id.starts_with("headers.") => "Cabeçalhos",
        _ if id.starts_with("email.") => "E-mail",
        _ if id.starts_with("backend.") => "Back-end",
        _ if id.starts_with("infra.") => "Infraestrutura",
        _ if id.starts_with("exposure.") || id.starts_with("disclosure.") => "Exposição",
        _ if id.starts_with("page.") => "Página",
        _ => "Configuração",
    }
}

/// CVSS v3.1 base, só para detectores em que o vetor se justifica pelo próprio achado.
/// Os demais ficam sem nota: depende do contexto, e inventar uma nota engana a triagem.
pub fn cvss(detector_id: &str) -> Option<crate::Cvss> {
    const READ_ANONYMOUS: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
    let id = detector_id;
    let justification = if is_repository(id) {
        "O repositório é lido pela rede, sem autenticação nem interação; expõe código e histórico (confidencialidade alta) sem alterar dados."
    } else if id == "exposure.env"
        || id.starts_with("exposure.env-")
        || id.starts_with("exposure.backup")
        || id.ends_with("-sql")
        || id.starts_with("exposure.wp-config-backup")
        || is_credentials_file(id)
        || matches!(
            id,
            "exposure.terraform-state" | "exposure.gcp-service-account" | "exposure.kubeconfig"
        )
    {
        "O arquivo é lido pela rede, sem autenticação nem interação; esse tipo de arquivo guarda credenciais ou dados (confidencialidade alta) e a leitura não altera nada."
    } else {
        return None;
    };
    crate::Cvss::new(READ_ANONYMOUS, justification)
}

/// Explicação técnica curta do risco, por família de detector.
pub fn explanation(detector_id: &str) -> &'static str {
    match category(detector_id) {
        "Segredos" => "Credenciais publicadas em arquivos que o navegador baixa podem ser copiadas por qualquer visitante e usadas fora do site, com os privilégios da conta dona da chave.",
        "Transporte" => "Sem HTTPS, quem está na mesma rede (Wi-Fi público, provedor) pode ler e alterar o que trafega, inclusive senhas e cookies de sessão.",
        "Tecnologia" => "Nomes e versões de software expostos ajudam a escolher ataques prontos; versões antigas podem ter falhas públicas já exploradas.",
        "Redirecionamento" => "Um redirecionamento aberto usa o domínio confiável do site para levar a vítima a uma página falsa, o que facilita phishing.",
        "API" => "Documentação ou introspecção pública entrega o mapa completo da API, o que acelera a busca por endpoints sem proteção.",
        "Injeção" => "Entrada do usuário que chega ao banco sem parametrização pode mudar a consulta e expor ou alterar dados.",
        "XSS" => "Entrada refletida sem codificação pode virar código no navegador da vítima, com acesso à sessão e às ações dela no site.",
        "CORS" => "Uma política CORS permissiva deixa outros sites lerem respostas da API com a sessão do visitante.",
        "Cookies" => "Cookies sem os atributos certos podem vazar em HTTP, ser lidos por scripts ou enviados em requisições de outros sites.",
        "TLS" => "Configuração TLS fraca ou certificado inválido abre espaço para interceptação ou para o navegador bloquear o site.",
        "Cabeçalhos" => "Os cabeçalhos de segurança dizem ao navegador como se defender de XSS, clickjacking e vazamento de dados; sem eles a proteção fica só no código.",
        "E-mail" => "Sem SPF e DMARC corretos, outras pessoas conseguem enviar e-mails que parecem vir do seu domínio.",
        "Back-end" => "Regras de acesso fracas no back-end deixam qualquer pessoa ler ou gravar dados direto na API, sem passar pelo site.",
        "Infraestrutura" => "A borda (CDN/WAF) protege a aplicação só enquanto o tráfego passa por ela; se a origem for alcançável direto ou o DNS expuser o endereço antigo, a proteção é contornada.",
        "Qualidade" => "Não é uma falha de segurança: afeta como o site aparece na busca, funciona no celular ou atende quem usa leitor de tela.",
        "Exposição" => "Arquivos internos acessíveis pela web costumam conter código, configuração ou credenciais que não deveriam ser públicos.",
        _ => "",
    }
}

/// Endereço da definição da CWE (`CWE-79` → página no MITRE).
pub fn cwe_url(cwe: &str) -> String {
    format!(
        "https://cwe.mitre.org/data/definitions/{}.html",
        cwe.trim_start_matches("CWE-")
    )
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Critical => "Crítica",
            Severity::High => "Alta",
            Severity::Medium => "Média",
            Severity::Low => "Baixa",
            Severity::Info => "Informativa",
            Severity::Unrated => "Não pontuada",
        }
    }
}

impl ScanStatus {
    pub fn label(&self) -> &'static str {
        match self {
            ScanStatus::Running => "em execução",
            ScanStatus::Completed => "concluída",
            ScanStatus::Failed => "falhou / parcial",
            ScanStatus::Cancelled => "cancelada",
            ScanStatus::Interrupted => "interrompida",
        }
    }
}

impl CheckStatus {
    pub fn label(&self) -> &'static str {
        match self {
            CheckStatus::Passed => "sem achado",
            CheckStatus::Finding => "achado observado",
            CheckStatus::NotRun => "não executado",
            CheckStatus::Error => "erro",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_files_logs_and_new_detectors_are_classified_precisely() {
        let cwe = |id: &str| taxonomy(id).map(|t| t.cwe).unwrap_or_default();
        // .git-credentials é credencial, não repositório.
        assert_eq!(cwe("exposure.git-credentials"), "CWE-538");
        assert_eq!(cwe("exposure.git-head"), "CWE-527");
        assert_eq!(cwe("exposure.rails-master-key"), "CWE-538");
        assert_eq!(cwe("exposure.laravel-log"), "CWE-532");
        assert_eq!(cwe("exposure.php-error-log"), "CWE-532");
        assert_eq!(cwe("exposure.wp-config-backup-swp"), "CWE-530");
        assert_eq!(cwe("page.token-in-url"), "CWE-598");
        assert_eq!(category("page.token-in-url"), "Segredos");
        assert_eq!(category("exposure.swagger-aspnet"), "API");
        assert_eq!(category("exposure.graphiql"), "API");
        assert_eq!(category("disclosure.bundle-routes"), "Exposição");
        assert!(
            cvss("exposure.npmrc").is_some() && cvss("exposure.wp-config-backup-tilde").is_some()
        );
        assert!(cvss("exposure.package-lock").is_none());
    }

    #[test]
    fn every_classification_is_well_formed() {
        for id in [
            "transport.https",
            "headers.csp-strength",
            "headers.framing",
            "cookies.prefix",
            "cors.credentials",
            "tls.weak-cipher",
            "page.sri",
            "page.inline-secret",
            "active.cors-reflection",
            "exposure.git-head",
            "exposure.env",
            "exposure.backup-zip",
            "exposure.dump-sql",
            "exposure.phpinfo",
            "exposure.admin-phpmyadmin",
            "page.compromised-cdn",
            "page.cryptominer",
            "page.dangling-script",
            "page.password-external",
            "page.trackers-consent",
            "active.open-redirect",
            "email.dmarc",
            "email.spf",
        ] {
            let t = taxonomy(id).unwrap_or_else(|| panic!("{id} sem classificação"));
            assert!(t.cwe.starts_with("CWE-") && t.cwe[4..].parse::<u32>().is_ok());
            assert!(t.owasp.starts_with("A0") && t.owasp.contains(":2021 "));
        }
        assert_eq!(taxonomy("exposure.git-config").unwrap().cwe, "CWE-527");
        assert_eq!(taxonomy("exposure.database-sql").unwrap().cwe, "CWE-530");
        assert_eq!(taxonomy("disclosure.security-txt"), None);
        assert_eq!(category("page.bundle-secret"), "Segredos");
        assert_eq!(category("headers.csp"), "Cabeçalhos");
        assert_eq!(category("exposure.env"), "Exposição");
        assert_eq!(cvss("exposure.git-config").unwrap().score, 7.5);
        assert_eq!(cvss("exposure.env").unwrap().score, 7.5);
        assert!(cvss("headers.csp").is_none());
        assert!(cvss("page.bundle-secret").is_none());
        assert_eq!(
            cwe_url("CWE-79"),
            "https://cwe.mitre.org/data/definitions/79.html"
        );
    }
}
