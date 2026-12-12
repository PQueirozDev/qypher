//! Intensidades de varredura e montagem de `ScanConfig`, iguais às do app
//! (`apps/desktop/src/scanPresets.ts`). O CLI usa estas; o desktop usa a cópia em TS,
//! e os testes dos dois lados fixam os mesmos números.

use crate::ScanConfig;
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    /// Página inicial e alguns redirecionamentos (http→https→www). Só cabeçalhos.
    Quick,
    /// Catálogo de exposição, bundles, source maps, robots/sitemap e testes ativos.
    Deep,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanPreset {
    pub max_requests: u16,
    pub discovery: bool,
}

pub const QUICK: ScanPreset = ScanPreset {
    max_requests: 5,
    discovery: false,
};
pub const DEEP: ScanPreset = ScanPreset {
    max_requests: 200,
    discovery: true,
};
pub const DEFAULT_REDIRECTS: u8 = 5;
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 10;

pub fn preset(mode: ScanMode) -> ScanPreset {
    match mode {
        ScanMode::Quick => QUICK,
        ScanMode::Deep => DEEP,
    }
}

/// O link aponta para um caminho além da raiz (ex.: `https://app.com/login`).
pub fn has_path(target: &Url) -> bool {
    !matches!(target.path(), "" | "/")
}

/// Prefixo autorizado: o site inteiro (`/`) ou só o caminho informado.
pub fn scope_prefix(target: &Url, whole_site: bool) -> String {
    if whole_site || !has_path(target) {
        "/".into()
    } else {
        target.path().to_string()
    }
}

pub struct ScanOptions<'a> {
    pub project_id: &'a str,
    pub target: &'a Url,
    pub mode: ScanMode,
    pub whole_site: bool,
    pub active_checks: bool,
    pub allow_private: bool,
}

/// Config pronta para `validate()`. `authorized` vem do chamador: só é `true` depois que a
/// pessoa confirmou explicitamente que pode auditar o alvo.
pub fn build_scan_config(options: ScanOptions<'_>, authorized: bool) -> ScanConfig {
    let preset = preset(options.mode);
    let target = options.target;
    let path = if target.path().is_empty() {
        "/"
    } else {
        target.path()
    };
    ScanConfig {
        project_id: options.project_id.into(),
        url: format!("{}{}", target.origin().ascii_serialization(), path),
        authorized,
        allow_private: options.allow_private,
        path_prefix: scope_prefix(target, options.whole_site),
        max_requests: preset.max_requests,
        max_redirects: DEFAULT_REDIRECTS,
        timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
        discovery: preset.discovery,
        active_checks: options.mode == ScanMode::Deep && options.active_checks,
        external_hosts: vec![],
        allow_osv: false,
        authorization: None,
    }
}

/// Endereço literal de rede local (não casa nomes públicos como `10.exemplo.com`).
pub fn is_private_host(hostname: &str) -> bool {
    let host = hostname.to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    let v6 = host.trim_start_matches('[').trim_end_matches(']');
    if v6 != host {
        let v6_private = v6.len() >= 5
            && v6.as_bytes()[0] == b'f'
            && matches!(v6.as_bytes()[1], b'c' | b'd')
            && v6[2..4].bytes().all(|b| b.is_ascii_hexdigit())
            && v6.as_bytes()[4] == b':';
        return v6 == "::1" || v6_private;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4
        || parts
            .iter()
            .any(|p| p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let n: Vec<u32> = parts.iter().map(|p| p.parse().unwrap_or(999)).collect();
    if n.iter().any(|v| *v > 255) {
        return false;
    }
    let (a, b) = (n[0], n[1]);
    a == 10 || a == 127 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_REQUESTS;

    #[test]
    fn presets_match_the_desktop_app() {
        // Mesmos números de `SCAN_PRESETS` em apps/desktop/src/scanPresets.ts.
        assert_eq!(QUICK, preset(ScanMode::Quick));
        assert_eq!(
            (
                QUICK.max_requests,
                QUICK.discovery,
                DEEP.max_requests,
                DEEP.discovery
            ),
            (5, false, 200, true)
        );
        const { assert!(DEEP.max_requests <= MAX_REQUESTS) };
    }

    #[test]
    fn config_scopes_to_path_unless_whole_site() {
        let target = Url::parse("https://app.com/login").unwrap();
        let options = |whole_site, mode, active| ScanOptions {
            project_id: "p",
            target: &target,
            mode,
            whole_site,
            active_checks: active,
            allow_private: false,
        };
        let c = build_scan_config(options(false, ScanMode::Deep, true), true);
        assert_eq!(c.url, "https://app.com/login");
        assert_eq!(c.path_prefix, "/login");
        assert!(c.active_checks && c.discovery);
        assert!(c.validate().is_ok());
        let c = build_scan_config(options(true, ScanMode::Quick, true), true);
        assert_eq!(c.path_prefix, "/");
        // Testes ativos só na varredura profunda.
        assert!(!c.active_checks && !c.discovery);
        let c = build_scan_config(options(true, ScanMode::Quick, false), false);
        assert!(c.validate().is_err(), "sem autorização não valida");
    }

    #[test]
    fn private_hosts_are_literal_only() {
        for h in [
            "localhost",
            "app.localhost",
            "127.0.0.1",
            "10.0.0.5",
            "172.16.1.1",
            "192.168.0.10",
            "[::1]",
            "[fd12:3456::1]",
        ] {
            assert!(is_private_host(h), "{h}");
        }
        for h in [
            "10.exemplo.com",
            "example.com",
            "172.32.0.1",
            "8.8.8.8",
            "[2001:db8::1]",
            "300.1.1.1",
        ] {
            assert!(!is_private_host(h), "{h}");
        }
    }
}
