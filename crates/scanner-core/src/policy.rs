use crate::ScanConfig;
use std::net::IpAddr;
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error)]
#[error("{0}")]
pub struct PolicyError(pub String);

/// Teto de requisições por execução (inclui sondas TLS, exposição e testes ativos).
pub const MAX_REQUESTS: u16 = 250;

fn reject<T>(message: &str) -> Result<T, PolicyError> {
    Err(PolicyError(message.into()))
}

pub fn parse_target(value: &str) -> Result<Url, PolicyError> {
    if value.len() > 2048 || value.contains('\\') || value.chars().any(char::is_control) {
        return reject("URL inválida ou muito longa.");
    }
    let url =
        Url::parse(value).map_err(|_| PolicyError("Informe uma URL HTTP(S) válida.".into()))?;
    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
        return reject("Somente HTTP e HTTPS são permitidos.");
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return reject("Credenciais, parâmetros e fragmentos não são aceitos na URL neste MVP.");
    }
    let path = url.path().to_ascii_lowercase();
    if ["%2f", "%5c", "%2e", "%25", "%00"]
        .iter()
        .any(|s| path.contains(s))
    {
        return reject("Caminho com codificação ambígua não permitido.");
    }
    Ok(url)
}

impl ScanConfig {
    pub fn validate(&self) -> Result<Url, PolicyError> {
        if !self.authorized {
            return reject("Confirme que tem autorização para auditar este alvo.");
        }
        if !(1..=MAX_REQUESTS).contains(&self.max_requests)
            || self.max_redirects > 5
            || !(2..=30).contains(&self.timeout_seconds)
        {
            return reject(
                "Limites inválidos: 1–250 requisições, 0–5 redirecionamentos, timeout 2–30 s.",
            );
        }
        if !self.path_prefix.starts_with('/')
            || self.path_prefix.len() > 1024
            || self.path_prefix.contains("//")
            || self.path_prefix.contains(['%', '\\', '?', '#'])
            || self.path_prefix.split('/').any(|p| matches!(p, "." | ".."))
            || self.path_prefix.chars().any(char::is_control)
        {
            return reject("Prefixo de caminho inválido.");
        }
        if self.external_hosts.len() > MAX_EXTERNAL_HOSTS {
            return reject("No máximo 4 back-ends externos por auditoria.");
        }
        if let Some(host) = self
            .external_hosts
            .iter()
            .find(|h| external_kind(h).is_none())
        {
            let shown: String = host.chars().take(80).collect();
            return reject(&format!(
                "Host externo não aceito: {shown}. Só projetos Supabase (*.supabase.co), Realtime Database (*.firebaseio.com, *.firebasedatabase.app) e buckets do Firebase Storage (*.appspot.com, *.firebasestorage.app)."
            ));
        }
        let url = parse_target(&self.url)?;
        self.check_url(&url)?;
        Ok(url)
    }

    /// O dono autorizou testar este back-end externo.
    pub fn external_allowed(&self, host: &str) -> bool {
        self.external_hosts.iter().any(|h| h == host)
    }

    pub fn check_url(&self, target: &Url) -> Result<(), PolicyError> {
        let initial = parse_target(&self.url)?;
        parse_target(target.as_str())?;
        if target.origin() != initial.origin() {
            return reject("Redirecionamento bloqueado: origem fora da allowlist.");
        }
        let prefix = self.path_prefix.trim_end_matches('/');
        if !prefix.is_empty()
            && target.path() != prefix
            && !target.path().starts_with(&format!("{prefix}/"))
        {
            return reject("URL fora do prefixo de caminho autorizado.");
        }
        Ok(())
    }
}

/// Back-ends externos por auditoria.
pub const MAX_EXTERNAL_HOSTS: usize = 4;

/// Tipo de back-end externo que pode ser testado com consentimento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalKind {
    /// Projeto Supabase (`<ref>.supabase.co`): REST, Storage e Auth.
    Supabase,
    /// Firebase Realtime Database.
    FirebaseDatabase,
    /// Bucket do Firebase Storage (lido via `firebasestorage.googleapis.com`).
    FirebaseStorage,
}

/// Classifica um host externo aceito; `None` para qualquer outro (inclusive com porta ou caminho).
pub fn external_kind(host: &str) -> Option<ExternalKind> {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return None;
    }
    let label =
        |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-');
    let prefix = |suffix: &str, max_labels: usize| {
        host.strip_suffix(suffix).filter(|rest| {
            let labels: Vec<&str> = rest.split('.').collect();
            labels.len() <= max_labels && labels.iter().all(|l| label(l))
        })
    };
    if prefix(".supabase.co", 1).is_some() {
        Some(ExternalKind::Supabase)
    } else if prefix(".firebaseio.com", 1).is_some() || prefix(".firebasedatabase.app", 2).is_some()
    {
        Some(ExternalKind::FirebaseDatabase)
    } else if prefix(".appspot.com", 1).is_some() || prefix(".firebasestorage.app", 1).is_some() {
        Some(ExternalKind::FirebaseStorage)
    } else {
        None
    }
}

/// Por que um alvo não cabe no escopo autorizado de um projeto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectScopeError {
    /// Origem (esquema, host, porta) diferente da cadastrada.
    Origin,
    /// O prefixo pedido amplia o caminho cadastrado no projeto.
    Widened,
}

/// Regra única (desktop, Lab e CLI): o alvo tem a mesma origem do projeto e o prefixo
/// pedido fica igual ou abaixo do caminho cadastrado.
pub fn check_project_scope(
    project: &Url,
    target: &Url,
    path_prefix: &str,
) -> Result<(), ProjectScopeError> {
    if project.origin() != target.origin() {
        return Err(ProjectScopeError::Origin);
    }
    let registered = project.path().trim_end_matches('/');
    let requested = path_prefix.trim_end_matches('/');
    if !registered.is_empty()
        && requested != registered
        && !requested.starts_with(&format!("{registered}/"))
    {
        return Err(ProjectScopeError::Widened);
    }
    Ok(())
}

pub fn literal_ip(url: &Url) -> Option<IpAddr> {
    match url.host()? {
        Host::Ipv4(ip) => Some(ip.into()),
        Host::Ipv6(ip) => Some(ip.into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address_allowed;
    fn config() -> ScanConfig {
        ScanConfig {
            project_id: "x".into(),
            url: "https://example.com/app".into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/app".into(),
            max_requests: 3,
            max_redirects: 2,
            timeout_seconds: 5,
            discovery: false,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        }
    }
    #[test]
    fn scope_is_origin_and_segment_bound() {
        let c = config();
        assert!(c.validate().is_ok());
        for u in [
            "https://evil.com/app",
            "http://example.com/app",
            "https://example.com/application",
            "https://example.com/app/%2fadmin",
            "https://example.com/app?token=x",
        ] {
            assert!(c.check_url(&Url::parse(u).unwrap()).is_err(), "{u}");
        }
        assert!(c
            .check_url(&Url::parse("https://example.com/app/page").unwrap())
            .is_ok());
    }
    #[test]
    fn deny_reserved_and_metadata_even_with_private_authorization() {
        for ip in [
            "169.254.169.254",
            "168.63.129.16",
            "fd00:ec2::254",
            "fd20:ce::254",
            "100.100.100.200",
            "0.0.0.0",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "::",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2002:7f00:1::",
            "::ffff:169.254.169.254",
        ] {
            assert!(!address_allowed(ip.parse().unwrap(), true), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.1.1.1",
            "172.16.0.1",
            "192.168.0.1",
            "::1",
            "fd00::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!address_allowed(ip.parse().unwrap(), false));
            assert!(address_allowed(ip.parse().unwrap(), true));
        }
        assert!(address_allowed("1.1.1.1".parse().unwrap(), false));
        // Só 192.0.0.0/24 e 192.0.2.0/24 são reservados; WordPress.com usa 192.0.78.x.
        assert!(address_allowed("192.0.78.9".parse().unwrap(), false));
        assert!(!address_allowed("192.0.0.170".parse().unwrap(), true));
    }
    #[test]
    fn authorization_is_not_optional() {
        let mut c = config();
        c.authorized = false;
        assert!(c.validate().is_err());
        assert!(parse_target("https://user:pass@example.com").is_err());
        assert!(parse_target("file:///etc/passwd").is_err());
    }
    #[test]
    fn project_scope_never_widens_the_registered_path() {
        let u = |s: &str| Url::parse(s).unwrap();
        let root = u("https://example.com/");
        let app = u("https://example.com/app");
        let target = u("https://example.com/app/login");
        assert_eq!(check_project_scope(&root, &target, "/"), Ok(()));
        assert_eq!(check_project_scope(&app, &target, "/app"), Ok(()));
        assert_eq!(check_project_scope(&app, &target, "/app/login"), Ok(()));
        assert_eq!(
            check_project_scope(&app, &target, "/"),
            Err(ProjectScopeError::Widened)
        );
        assert_eq!(
            check_project_scope(&app, &target, "/application"),
            Err(ProjectScopeError::Widened)
        );
        assert_eq!(
            check_project_scope(&u("https://other.com/"), &target, "/"),
            Err(ProjectScopeError::Origin)
        );
    }
    #[test]
    fn budget_cap_is_250() {
        let mut c = config();
        c.max_requests = MAX_REQUESTS;
        assert!(c.validate().is_ok());
        c.max_requests = MAX_REQUESTS + 1;
        assert!(c.validate().is_err());
        c.max_requests = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn only_known_backends_can_be_authorized() {
        use super::{external_kind, ExternalKind::*};
        assert_eq!(
            external_kind("abcdefghijklmnopqrst.supabase.co"),
            Some(Supabase)
        );
        assert_eq!(
            external_kind("app-default-rtdb.firebaseio.com"),
            Some(FirebaseDatabase)
        );
        assert_eq!(
            external_kind("app-default-rtdb.europe-west1.firebasedatabase.app"),
            Some(FirebaseDatabase)
        );
        assert_eq!(external_kind("app.appspot.com"), Some(FirebaseStorage));
        assert_eq!(
            external_kind("app.firebasestorage.app"),
            Some(FirebaseStorage)
        );
        for bad in [
            "supabase.co",
            ".supabase.co",
            "a.b.supabase.co",
            "evil.com",
            "x.supabase.co.evil.com",
            "X.supabase.co",
            "x.supabase.co:443",
            "x.supabase.co/rest",
            "firebasestorage.googleapis.com",
            "-x.firebaseio.com",
        ] {
            assert_eq!(external_kind(bad), None, "{bad}");
        }
    }
}
