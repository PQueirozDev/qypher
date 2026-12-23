pub mod analysis;
mod api;
mod backends;
mod crawl;
pub mod detectors;
pub mod discovery;
pub mod dns;
pub mod lab;
pub mod page;
pub mod passive;
pub mod probes;
pub mod quality;
pub mod software;
mod tech;
mod throttle;
pub mod tls;
use chrono::{DateTime, Utc};
use reqwest::{header::HeaderMap, redirect::Policy, Client};
use scanner_core::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::net::lookup_host;
use tokio_util::sync::CancellationToken;
use url::Url;
use x509_parser::prelude::*;

pub use tokio_util::sync::CancellationToken as ScanCancellation;

/// Um redirecionamento é "canônico" (mesmo site) quando só muda o esquema de http para
/// https (nas portas padrão) e/ou alterna o prefixo `www.` do host. Nesses casos seguir é
/// seguro e esperado; rebaixar para http, trocar de porta ou de host continua exigindo nova
/// autorização do usuário.
fn canonical_redirect(from: &Url, to: &Url) -> bool {
    let same_host = match (from.host_str(), to.host_str()) {
        (Some(a), Some(b)) => {
            let bare = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_ascii_lowercase();
            bare(a) == bare(b)
        }
        _ => false,
    };
    let same_transport = from.scheme() == to.scheme() && from.port() == to.port();
    let upgrade = from.scheme() == "http"
        && to.scheme() == "https"
        && from.port().is_none()
        && to.port().is_none();
    same_host && (same_transport || upgrade)
}

/// Destino de um redirecionamento, resolvido contra a URL atual (antes de qualquer DNS).
fn redirect_location(url: &Url, headers: &HeaderMap) -> Result<Url, &'static str> {
    let location = headers
        .get("location")
        .ok_or("Redirecionamento sem Location.")?
        .to_str()
        .map_err(|_| "Location inválido.")?;
    let next = url
        .join(location)
        .map_err(|_| "URL de redirecionamento inválida.")?;
    if matches!(next.scheme(), "http" | "https") {
        Ok(next)
    } else {
        Err("Redirecionamento para esquema não HTTP.")
    }
}

/// Texto do bloqueio por escopo: aponta o caminho de destino (sem query) e o motivo comum.
fn out_of_scope_reason(next: &Url) -> String {
    if next.query().is_some() || next.fragment().is_some() || !next.username().is_empty() {
        format!(
            "O site redireciona para {} com parâmetros na URL (comum em telas de login). Por segurança, URLs com parâmetros não são seguidas.",
            next.path()
        )
    } else {
        format!(
            "O site redireciona para {}, fora do caminho autorizado.",
            next.path()
        )
    }
}

/// Erro do rustls dentro de `io::Error` aninhados (o hyper embrulha duas vezes, e
/// `io::Error::source` pula o nível interno).
fn rustls_error<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    if let Some(tls) = error.downcast_ref::<rustls::Error>() {
        return Some(tls);
    }
    let inner = error.downcast_ref::<std::io::Error>()?.get_ref()?;
    rustls_error(inner)
}

/// Problema de certificado que fez o handshake falhar, se for esse o motivo do erro.
fn certificate_problem(error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    use rustls::CertificateError as C;
    let mut current = Some(error);
    while let Some(e) = current {
        if let Some(rustls::Error::InvalidCertificate(problem)) = rustls_error(e) {
            return Some(match problem {
                C::Expired | C::ExpiredContext { .. } => "o certificado expirou",
                C::NotValidYet | C::NotValidYetContext { .. } => "o certificado ainda não é válido",
                C::UnknownIssuer => {
                    "o emissor não é reconhecido (certificado autoassinado ou cadeia intermediária ausente)"
                }
                C::NotValidForName | C::NotValidForNameContext { .. } => {
                    "o certificado não corresponde ao nome do site"
                }
                C::Revoked => "o certificado foi revogado",
                C::BadSignature => "a assinatura do certificado é inválida",
                _ => "o certificado foi rejeitado na validação",
            });
        }
        current = e.source();
    }
    None
}

/// Certificado inválido vira achado (e análise concluída), não falha da execução: é
/// exatamente o tipo de problema que o usuário precisa ver. Nada mais é requisitado sem
/// um canal confiável.
fn record_invalid_certificate(scan: &mut Scan, url: &Url, problem: &str) {
    let mut finding = Finding::at(
        "tls.invalid-certificate",
        url.as_str(),
        "Certificado TLS inválido",
        Severity::High,
        &format!("A validação do certificado falhou no handshake: {problem}."),
        "Navegadores exibem alerta de site inseguro e bloqueiam o acesso; quem ignora o aviso fica exposto a interceptação (man-in-the-middle).",
        "Renove ou corrija o certificado (Let's Encrypt é gratuito), sirva a cadeia intermediária completa e confira se o nome do site consta no certificado.",
        "OWASP WSTG-CRYP-01 — https://owasp.org/www-project-web-security-testing-guide/",
    );
    finding.confidence = scanner_core::Confidence::Confirmed;
    scan.checks.push(CheckResult {
        detector_id: "tls.invalid-certificate".into(),
        detector_version: "1.0.0".into(),
        resource: url.to_string(),
        status: CheckStatus::Finding,
        reason: "Handshake recusado pela validação do certificado; nenhuma outra requisição foi feita a este endereço.".into(),
        findings: vec![finding.clone()],
        not_applicable: false,
    });
    scan.findings.push(finding);
    scan.log(
        "tls.invalid",
        &format!("Certificado inválido: {problem}. As demais verificações não rodam sem um canal confiável."),
        LogLevel::Warn,
    );
}

/// Redirecionamento que não pode ser seguido: registra o motivo e conclui com cobertura
/// parcial. As fases que não dependem da página final (arquivos expostos e testes ativos na
/// origem autorizada) ainda rodam, se foram pedidas.
#[allow(clippy::too_many_arguments)]
async fn stop_at_redirect(
    scan: &mut Scan,
    url: &Url,
    client: &Client,
    to: Option<Url>,
    kind: RedirectBlock,
    reason: String,
    cancel: &CancellationToken,
    progress: &(impl Fn(&Scan) + Send + Sync),
) -> Result<(), String> {
    let to = to.map(|mut target| {
        target.set_query(None);
        target.set_fragment(None);
        let _ = target.set_username("");
        let _ = target.set_password(None);
        target.to_string()
    });
    scan.log(
        "redirect.blocked",
        &format!(
            "Redirecionamento não seguido. {reason} A análise continua com a resposta já obtida."
        ),
        LogLevel::Warn,
    );
    scan.checks.push(CheckResult {
        detector_id: "redirect.follow".into(),
        detector_version: "1.0.0".into(),
        resource: url.to_string(),
        status: CheckStatus::NotRun,
        reason: reason.clone(),
        findings: vec![],
        not_applicable: false,
    });
    scan.blocked_redirect = Some(BlockedRedirect { to, kind, reason });
    progress(scan);
    if scan.config.discovery {
        scan.checks.push(CheckResult {
            detector_id: "page.content".into(),
            detector_version: "1.0.0".into(),
            resource: url.to_string(),
            status: CheckStatus::NotRun,
            reason: "Página final não alcançada: o redirecionamento não foi seguido, então o HTML não foi analisado.".into(),
            findings: vec![],
            not_applicable: false,
        });
        let mut hints = backends::Hints::default();
        scan.set_phase(Phase::Exposures);
        discovery::exposures(scan, url, client, &[], &mut hints, cancel, progress).await?;
    }
    if scan.config.active_checks {
        scan.set_phase(Phase::Active);
        progress(scan);
        discovery::active(scan, url, client, cancel).await?;
        probes::http_redirect(scan, url, cancel).await?;
        progress(scan);
    }
    Ok(())
}

/// Identificação enviada em todos os pedidos, para o dono do alvo reconhecer a auditoria.
pub(crate) const USER_AGENT: &str = concat!(
    "Qypher/",
    env!("CARGO_PKG_VERSION"),
    " (authorized security audit)"
);

pub(crate) fn header_facts(headers: &HeaderMap) -> (BTreeMap<String, String>, Vec<CookieFact>) {
    // `Vary` repetido (ex.: `Vary: Accept-Encoding` e `Vary: Origin`) vale como uma lista só;
    // ler só o primeiro gerava um falso "Vary: Origin ausente".
    let vary = headers
        .get_all("vary")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    facts_from(
        |name| {
            if name == "vary" {
                (!vary.is_empty()).then_some(vary.as_str())
            } else {
                headers.get(name).and_then(|h| h.to_str().ok())
            }
        },
        headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok()),
    )
}

/// Resumo de cabeçalhos e cookies a partir de qualquer fonte (resposta própria ou
/// cabeçalhos já recebidos pelo navegador). Valores sensíveis nunca são guardados.
pub(crate) fn facts_from<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
    set_cookies: impl Iterator<Item = &'a str>,
) -> (BTreeMap<String, String>, Vec<CookieFact>) {
    let mut facts = BTreeMap::new();
    for name in [
        "strict-transport-security",
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "content-security-policy-report-only",
        "x-frame-options",
        "vary",
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-debug-token",
        "x-debug-token-link",
        "x-runtime",
        "x-generator",
        "x-backend-server",
        "via",
        "location",
        // Presença (nunca o valor) de bordas/CDN/WAF e de limite de requisições, para o
        // detector infra.edge. São cabeçalhos característicos de cada provedor.
        "cf-ray",
        "x-amz-cf-id",
        "x-fastly-request-id",
        "x-sucuri-id",
        "x-iinfo",
        "x-azure-ref",
        "x-vercel-id",
        "x-nf-request-id",
        "x-akamai-transformed",
        "ratelimit-limit",
        "x-ratelimit-limit",
        "x-rate-limit-limit",
    ] {
        // Vários cabeçalhos CSP são combinados pelo navegador; analisamos o primeiro,
        // que é o comportamento conservador para relatar fraquezas.
        if let Some(value) = get(name).filter(|v| !v.trim().is_empty()) {
            let summary: String = match name {
                "strict-transport-security" => analysis::hsts_summary(value),
                "content-security-policy" | "content-security-policy-report-only" => {
                    analysis::csp_summary(value)
                }
                "x-frame-options" => analysis::x_frame_options_summary(value).into(),
                "vary" => analysis::vary_summary(value).into(),
                "x-content-type-options" => {
                    if value.trim().eq_ignore_ascii_case("nosniff") {
                        "nosniff".into()
                    } else {
                        "invalid".into()
                    }
                }
                "access-control-allow-origin" => match value.trim() {
                    "*" => "wildcard".into(),
                    "null" => "null".into(),
                    _ => "specific origin (redacted)".into(),
                },
                "access-control-allow-credentials" => {
                    if value.trim().eq_ignore_ascii_case("true") {
                        "true".into()
                    } else {
                        "other".into()
                    }
                }
                // Só os tokens Produto/versão são mantidos; o restante é descartado.
                "server" | "x-powered-by" => software::summary(value, None),
                "x-aspnet-version" => software::summary(value, Some("ASP.NET")),
                "x-aspnetmvc-version" => software::summary(value, Some("ASP.NET-MVC")),
                // Só interessa quando aponta para a rede interna; o valor não é guardado.
                "x-backend-server" | "via" | "location" => {
                    if analysis::internal_reference(value) {
                        "internal".into()
                    } else if name == "location" {
                        continue;
                    } else {
                        "present (value not stored)".into()
                    }
                }
                _ => "present (value not stored)".into(),
            };
            facts.insert(name.to_string(), summary);
        }
    }
    let cookies = set_cookies
        .take(64)
        .map(|v| {
            let mut parts = v.split(';');
            let name = clean(
                parts
                    .next()
                    .and_then(|p| p.split_once('='))
                    .map(|(n, _)| n.trim())
                    .unwrap_or("[invalid]"),
                64,
            );
            let attrs: Vec<_> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
            let secure = attrs.iter().any(|p| p == "secure");
            let prefix_violation = analysis::cookie_prefix_violation(&name, &attrs, secure);
            let same_site_none = attrs.iter().any(|p| {
                p.split_once('=')
                    .is_some_and(|(k, v)| k.trim() == "samesite" && v.trim() == "none")
            });
            CookieFact {
                name,
                secure,
                prefix_violation,
                same_site_none,
                http_only: attrs.iter().any(|p| p == "httponly"),
                same_site: attrs.iter().any(|p| {
                    p.split_once('=').is_some_and(|(k, v)| {
                        k.trim() == "samesite"
                            && (matches!(v.trim(), "lax" | "strict")
                                || (v.trim() == "none" && secure))
                    })
                }),
            }
        })
        .collect();
    (facts, cookies)
}

/// Resolve o host e valida todos os endereços pela política de rede.
/// Mesma fronteira usada pelo cliente HTTP e pelas sondas TLS.
pub(crate) async fn resolve_checked(
    url: &Url,
    config: &ScanConfig,
    cancel: &CancellationToken,
) -> Result<Vec<SocketAddr>, String> {
    let host = url.host_str().ok_or("Host ausente")?;
    let port = url.port_or_known_default().ok_or("Porta ausente")?;
    let addrs: Vec<SocketAddr> = if let Some(ip) = literal_ip(url) {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::select! {
            biased;
            _=cancel.cancelled()=>return Err("cancelled".into()),
            resolved=tokio::time::timeout(Duration::from_secs(config.timeout_seconds),lookup_host((host,port)))=>
                resolved.map_err(|_|"Timeout na resolução DNS")?.map_err(|_|"Falha na resolução DNS")?.collect()
        }
    };
    if addrs.len() > 64 {
        return Err(
            "DNS retornou endereços demais; conexão recusada por limite de recursos.".into(),
        );
    }
    if addrs.is_empty()
        || addrs
            .iter()
            .any(|a| !address_allowed(a.ip(), config.allow_private))
    {
        return Err(
            "Destino bloqueado pela política de rede (privado, reservado ou metadados).".into(),
        );
    }
    Ok(addrs)
}

async fn checked_client(
    url: &Url,
    config: &ScanConfig,
    cancel: &CancellationToken,
) -> Result<Client, String> {
    let addrs = resolve_checked(url, config, cancel).await?;
    client_for_addresses(url, config, &addrs)
}

fn client_for_addresses(
    url: &Url,
    config: &ScanConfig,
    addrs: &[SocketAddr],
) -> Result<Client, String> {
    let host = url.host_str().ok_or("Host ausente")?;
    Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .resolve_to_addrs(host, addrs)
        .timeout(Duration::from_secs(config.timeout_seconds))
        .connect_timeout(Duration::from_secs(config.timeout_seconds))
        .tls_info(true)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|_| "Falha ao inicializar cliente TLS".into())
}

pub async fn run(
    mut scan: Scan,
    cancel: CancellationToken,
    progress: impl Fn(&Scan) + Send + Sync,
) -> Scan {
    let result = execute(&mut scan, &cancel, &progress).await;
    dedupe(&mut scan.findings);
    match result {
        Ok(()) => {
            scan.status = ScanStatus::Completed;
            // Sem nenhuma resposta final (só saltos de redirecionamento não seguidos), os
            // cabeçalhos de página não foram avaliados: uma nota daria falsa segurança.
            let page_reached = scan
                .observations
                .iter()
                .any(|o| !(300..400).contains(&o.status));
            scan.risk = if scan.blocked_redirect.is_some() && !page_reached {
                None
            } else {
                risk_for_scan(&scan)
            };
            scan.log("scan.completed","Análise concluída. Cobertura limitada à resposta HTTP e redirecionamentos permitidos.",LogLevel::Info);
        }
        Err(e) if e == "cancelled" => {
            scan.status = ScanStatus::Cancelled;
            scan.log(
                "scan.cancelled",
                "Cancelamento confirmado. Nenhuma nova requisição será iniciada.",
                LogLevel::Warn,
            );
        }
        Err(e) => {
            scan.status = ScanStatus::Failed;
            scan.error = Some(e.clone());
            scan.log("scan.failed", &e, LogLevel::Error);
        }
    }
    scan.finished_at = Some(Utc::now().to_rfc3339());
    progress(&scan);
    scan
}

/// Mesmo detector já achou algo na mesma origem (esquema, host e porta).
fn already_seen_on_origin(findings: &[Finding], candidate: &Finding) -> bool {
    let origin = |location: &str| Url::parse(location).ok().map(|u| u.origin());
    let wanted = origin(&candidate.location);
    findings.iter().any(|f| {
        f.detector_id == candidate.detector_id
            && f.parameter == candidate.parameter
            && origin(&f.location) == wanted
    })
}

/// Remove achados repetidos (mesmo ID), mantendo o primeiro.
fn dedupe(findings: &mut Vec<Finding>) {
    let mut seen = std::collections::BTreeSet::new();
    findings.retain(|f| seen.insert(f.id.clone()));
}

async fn execute(
    scan: &mut Scan,
    cancel: &CancellationToken,
    progress: &(impl Fn(&Scan) + Send + Sync),
) -> Result<(), String> {
    let mut url = scan.config.validate().map_err(|e| e.to_string())?;
    scan.log(
        "policy.validated",
        "Autorização, URL e prefixo de caminho validados.",
        LogLevel::Info,
    );
    scan.set_phase(Phase::Page);
    progress(scan);
    for redirect in 0..=scan.config.max_redirects {
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        scan.config.check_url(&url).map_err(|e| e.to_string())?;
        if scan.request_count >= scan.config.max_requests {
            return Err(
                "Orçamento de requisições esgotado antes de concluir os redirecionamentos.".into(),
            );
        }
        let client = checked_client(&url, &scan.config, cancel).await?;
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        throttle::wait_turn(scan, cancel).await?;
        scan.add_requests(1);
        scan.log(
            "http.request",
            &format!(
                "GET #{}: destino validado e resolução DNS fixada.",
                scan.request_count
            ),
            LogLevel::Info,
        );
        progress(scan);
        let start = Instant::now();
        let sent = tokio::select! {
            biased;
            _=cancel.cancelled()=>return Err("cancelled".into()),
            result=client.get(url.clone()).send()=>result,
        };
        let response = match sent {
            Ok(response) => response,
            Err(error) => {
                if let Some(problem) = certificate_problem(&error) {
                    record_invalid_certificate(scan, &url, problem);
                    return Ok(());
                }
                return Err(if error.is_timeout() {
                    "Timeout HTTP/TLS."
                } else if error.is_connect() {
                    "Falha de conexão: o servidor não respondeu ou recusou a conexão."
                } else {
                    "Falha de protocolo HTTP."
                }
                .into());
            }
        };
        throttle::record(scan, response.status().as_u16(), response.headers());
        let tls = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|t| t.peer_certificate())
            .and_then(|der| {
                let (_, cert) = parse_x509_certificate(der).ok()?;
                let expires = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)?;
                let facts = tls::cert_facts(&cert);
                Some(TlsObservation {
                    certificate_sha256: format!("{:x}", Sha256::digest(der)),
                    expires_at: expires.to_rfc3339(),
                    days_remaining: (expires - Utc::now()).num_days(),
                    issuer: clean(&cert.issuer().to_string(), 256),
                    key_algorithm: facts.key_algorithm,
                    key_bits: facts.key_bits,
                    signature_algorithm: facts.signature_algorithm,
                    weak_signature: facts.weak_signature,
                    validity_days: facts.validity_days,
                    wildcard: facts.wildcard,
                })
            });
        // Sondas de handshake apenas para HTTPS, com orçamento e autorização já concedidos.
        // Só ClientHello é enviado; nenhum dado de aplicação trafega.
        let tls_probe = if scan.config.active_checks
            && url.scheme() == "https"
            && tls.is_some()
            // Uma vez por host: os saltos dentro do mesmo site falam com o mesmo servidor TLS.
            && !scan.observations.iter().any(|o| {
                o.tls_probe.is_some()
                    && Url::parse(&o.url).is_ok_and(|u| u.host_str() == url.host_str())
            })
            && scan.request_count.saturating_add(tls::PROBE_CONNECTIONS) <= scan.config.max_requests
        {
            if let Ok(resolved) = resolve_checked(&url, &scan.config, cancel).await {
                if let Some(addr) = resolved.first().copied() {
                    scan.add_requests(tls::PROBE_CONNECTIONS);
                    let host = url.host_str().unwrap_or_default().to_string();
                    let t = Duration::from_secs(scan.config.timeout_seconds);
                    let probe = tokio::select! {
                        biased;
                        _=cancel.cancelled()=>return Err("cancelled".into()),
                        p=tls::probe_all(addr, &host, t)=>p,
                    };
                    scan.log(
                        "tls.probe",
                        "Sondas de versão/cifra TLS concluídas (apenas ClientHello).",
                        LogLevel::Info,
                    );
                    Some(probe)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        // Cookies fora do padrão ou em excesso deixam só a análise de cookies inconclusiva;
        // o resto da resposta continua valendo.
        let cookies_inconclusive = response.headers().get_all("set-cookie").iter().count() > 64
            || response
                .headers()
                .get_all("set-cookie")
                .iter()
                .any(|v| v.to_str().is_err());
        let (headers, cookies) = header_facts(response.headers());
        let observation = HttpObservation {
            url: url.to_string(),
            status: response.status().as_u16(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            headers,
            cookies,
            tls,
            tls_probe,
        };
        let mut checks = detectors::analyze(&observation);
        if cookies_inconclusive {
            for check in checks.iter_mut().filter(|c| {
                c.detector_id.starts_with("cookies.") && c.status == CheckStatus::Passed
            }) {
                check.status = CheckStatus::Error;
                check.reason = "Cabeçalhos Set-Cookie fora do padrão ou acima de 64; análise de cookies inconclusiva.".into();
            }
        }
        // Um mesmo detector na mesma origem conta uma vez: os saltos de redirecionamento
        // dentro do site repetiriam o achado do cabeçalho ou cookie em cada endereço.
        for finding in checks.iter().flat_map(|c| c.findings.iter()) {
            if !already_seen_on_origin(&scan.findings, finding) {
                scan.findings.push(finding.clone());
            }
        }
        scan.checks.extend(checks);
        scan.log(
            "http.response",
            &format!(
                "Resposta HTTP {} recebida; corpo não armazenado.",
                observation.status
            ),
            LogLevel::Info,
        );
        tech::remember(scan, tech::from_response(&observation));
        scan.observations.push(observation);
        progress(scan);
        if response.status().is_redirection() {
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Ok(());
            }
            // Resolve e valida antes de qualquer DNS ou conexão com o próximo salto.
            let next = match redirect_location(&url, response.headers()) {
                Ok(next) => next,
                Err(reason) => {
                    return stop_at_redirect(
                        scan,
                        &url,
                        &client,
                        None,
                        RedirectBlock::Invalid,
                        reason.into(),
                        cancel,
                        progress,
                    )
                    .await;
                }
            };
            let mut scope = scan.config.clone();
            let origin_changed = next.origin() != url.origin();
            if origin_changed {
                if !canonical_redirect(&url, &next) {
                    // Outro site: a origem de destino não é segredo e permite autorizar o endereço certo.
                    let reason = format!(
                        "O site redireciona para {}, fora do endereço autorizado. Analise esse endereço.",
                        next.origin().ascii_serialization()
                    );
                    return stop_at_redirect(
                        scan,
                        &url,
                        &client,
                        Some(next),
                        RedirectBlock::OtherOrigin,
                        reason,
                        cancel,
                        progress,
                    )
                    .await;
                }
                // Mesmo site (http→https ou apex↔www): a nova origem passa a ser a autorizada,
                // com o mesmo prefixo de caminho.
                let mut base = next.clone();
                base.set_query(None);
                base.set_fragment(None);
                scope.url = base.to_string();
            }
            if scope.check_url(&next).is_err() {
                let reason = out_of_scope_reason(&next);
                return stop_at_redirect(
                    scan,
                    &url,
                    &client,
                    Some(next),
                    RedirectBlock::OutOfScope,
                    reason,
                    cancel,
                    progress,
                )
                .await;
            }
            let limit = if redirect == scan.config.max_redirects {
                Some((
                    RedirectBlock::Limit,
                    "Limite de redirecionamentos atingido.",
                ))
            } else if scan.request_count >= scan.config.max_requests {
                Some((
                    RedirectBlock::Budget,
                    "Orçamento de requisições esgotado antes de concluir os redirecionamentos.",
                ))
            } else {
                None
            };
            if let Some((kind, reason)) = limit {
                return stop_at_redirect(
                    scan,
                    &url,
                    &client,
                    Some(next),
                    kind,
                    reason.into(),
                    cancel,
                    progress,
                )
                .await;
            }
            if origin_changed {
                scan.log(
                    "redirect.canonical",
                    &format!(
                        "Redirecionamento canônico seguido para {} (mesmo site).",
                        next.origin().ascii_serialization()
                    ),
                    LogLevel::Info,
                );
                scan.config = scope;
            }
            url = next;
        } else {
            dns::email(scan, &url, cancel).await?;
            progress(scan);
            return deep_checks(scan, &url, &client, response, cancel, progress).await;
        }
    }
    Err("Limite de redirecionamentos atingido.".into())
}

/// Fases opcionais sobre a resposta final, cada uma com consentimento próprio na configuração.
async fn deep_checks(
    scan: &mut Scan,
    url: &Url,
    client: &Client,
    response: reqwest::Response,
    cancel: &CancellationToken,
    progress: &(impl Fn(&Scan) + Send + Sync),
) -> Result<(), String> {
    let mut scripts = vec![];
    let mut external_scripts = vec![];
    let mut redirects = vec![];
    let mut hints = backends::Hints::default();
    if scan.config.discovery {
        let is_html = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("html"));
        if is_html {
            // Cookies já avaliados na página inicial: o rastreamento só olha os novos.
            let root_cookies: std::collections::BTreeSet<String> = header_facts(response.headers())
                .1
                .into_iter()
                .map(|c| c.name)
                .collect();
            let body = discovery::read_for_check(
                scan,
                "page.content",
                url,
                response,
                discovery::PAGE_LIMIT,
                cancel,
            )
            .await?;
            if let Some(body) = body {
                let complete = body.complete;
                let body = String::from_utf8_lossy(&body.bytes);
                let findings = page::analyze(&body, url);
                tech::remember(scan, tech::from_html(&body));
                tech::remember(scan, tech::from_scripts(&body, url));
                // Melhorias de qualidade: fora de `findings` para não mudar o resultado da
                // verificação de segurança da página.
                quality::record_home(scan, &body, url, complete);
                scripts = page::same_origin_scripts(&body, url);
                external_scripts = page::external_script_hosts(&body, url);
                redirects = page::redirect_candidates(&body, url);
                hints.collect(&body);
                scan.log(
                    "page.analyzed",
                    &format!(
                        "HTML analisado em memória ({} achado(s)); corpo descartado.",
                        findings.len()
                    ),
                    LogLevel::Info,
                );
                scan.checks.push(CheckResult {
                detector_id: "page.content".into(),
                detector_version: "1.0.0".into(),
                resource: url.to_string(),
                status: if !complete { CheckStatus::Error } else if findings.is_empty() {
                    CheckStatus::Passed
                } else {
                    CheckStatus::Finding
                },
                reason: if complete { "Análise estática do HTML: recursos externos, bibliotecas, conteúdo misto, formulários e segredos." } else { "HTML acima de 1 MiB; achados limitados ao prefixo lido e cobertura inconclusiva." }.into(),
                findings: findings.clone(),
                not_applicable: false,
            });
                scan.findings.extend(findings);
                // Rastreamento: as outras páginas do site entram no inventário e na
                // análise; scripts achados nelas também passam pela busca de segredos.
                scan.set_phase(Phase::Crawl);
                progress(scan);
                let more = crawl::crawl(scan, root_cookies, url, &body, client, cancel).await?;
                for script in more {
                    if !scripts.contains(&script) {
                        scripts.push(script);
                    }
                }
                progress(scan);
            }
        }
        scan.set_phase(Phase::Exposures);
        progress(scan);
        dns::dangling_scripts(scan, url, &external_scripts, cancel).await?;
        discovery::exposures(scan, url, client, &scripts, &mut hints, cancel, progress).await?;
        scan.set_phase(Phase::Apis);
        progress(scan);
        api::assess(scan, url, client, cancel).await?;
        scan.set_phase(Phase::Technologies);
        progress(scan);
        tech::correlate(scan, url.as_str(), cancel).await?;
        progress(scan);
        if !hints.is_empty() || !scan.config.external_hosts.is_empty() {
            scan.set_phase(Phase::Backends);
            progress(scan);
            backends::check_all(scan, &hints, cancel).await?;
            progress(scan);
        }
    }
    if scan.config.active_checks {
        scan.set_phase(Phase::Active);
        progress(scan);
        discovery::active(scan, url, client, cancel).await?;
        discovery::open_redirect(scan, &redirects, client, cancel).await?;
        probes::http_redirect(scan, url, cancel).await?;
        progress(scan);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    async fn fixture(response: &'static str) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut data = [0; 2048];
                    let _ = socket.read(&mut data).await;
                    if !response.is_empty() {
                        let _ = socket.write_all(response.as_bytes()).await;
                    } else {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                });
            }
        });
        (url, task)
    }
    fn config(url: String) -> ScanConfig {
        ScanConfig {
            project_id: "test".into(),
            url,
            authorized: true,
            allow_private: true,
            path_prefix: "/".into(),
            max_requests: 3,
            max_redirects: 2,
            timeout_seconds: 2,
            discovery: false,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        }
    }
    #[tokio::test]
    async fn real_http_is_analyzed_without_cookie_values() {
        let (url,task)=fixture("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nServer: fixture\r\nSet-Cookie: session=secret-value; SameSite=None\r\n\r\n").await;
        let s = run(Scan::new(config(url)), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed);
        assert_eq!(s.request_count, 1);
        let cookie = s
            .findings
            .iter()
            .find(|f| f.detector_id == "cookies.attributes")
            .expect("deveria avaliar os atributos do cookie");
        // 'session' sem HttpOnly/Secure é tratado como provável cookie de sessão (peso maior).
        assert_eq!(cookie.severity, Severity::Medium);
        assert!(cookie.evidence.contains("provável cookie de sessão"));
        assert!(!format!("{s:?}").contains("secret-value"));
        assert!(s
            .checks
            .iter()
            .any(|c| c.detector_id == "tls.expiry" && c.status == CheckStatus::NotRun));
    }
    #[tokio::test]
    async fn header_values_are_analyzed_but_not_stored() {
        let (url,task)=fixture("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Security-Policy: default-src 'self' https://cdn-secreto.example 'unsafe-inline'\r\nAccess-Control-Allow-Origin: null\r\nAccess-Control-Allow-Credentials: true\r\nSet-Cookie: __Host-id=v; Path=/app\r\n\r\n").await;
        let s = run(Scan::new(config(url)), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed);
        for id in [
            "headers.csp-strength",
            "headers.framing",
            "cors.credentials",
            "cookies.prefix",
        ] {
            assert!(
                s.findings.iter().any(|f| f.detector_id == id),
                "{id} deveria gerar achado"
            );
        }
        assert!(!format!("{s:?}").contains("cdn-secreto"));
    }
    /// Servidor vulnerável de teste: expõe .git/HEAD, reflete Origin e serve HTML com CDN sem SRI.
    async fn vulnerable_fixture() -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut data = [0; 4096];
                    let n = socket.read(&mut data).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&data[..n]).to_string();
                    let line = request.lines().next().unwrap_or_default().to_string();
                    let origin = request
                        .lines()
                        .find_map(|l| l.strip_prefix("origin: ").or(l.strip_prefix("Origin: ")))
                        .map(|o| o.trim().to_string());
                    let (status, ctype, body) = if line.starts_with("GET / ") {
                        ("200 OK", "text/html", "<html><script src=\"https://cdn.example/jquery-1.9.0.min.js\"></script><input type=\"password\"></html>")
                    } else if line.starts_with("GET /.git/HEAD ") {
                        ("200 OK", "text/plain", "ref: refs/heads/main\n")
                    } else if line.starts_with("OPTIONS ") {
                        ("204 No Content", "text/plain", "")
                    } else {
                        // soft-404: responde 200 com HTML genérico para qualquer caminho
                        (
                            "200 OK",
                            "text/html",
                            "<!doctype html><html>nao encontrado</html>",
                        )
                    };
                    let cors = origin
                        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\n"))
                        .unwrap_or_default();
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nAllow: GET, PUT, DELETE\r\n{cors}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (url, task)
    }
    #[tokio::test]
    async fn discovery_and_active_checks_find_real_weaknesses() {
        let (url, task) = vulnerable_fixture().await;
        let mut c = config(url);
        c.max_requests = MAX_REQUESTS;
        c.discovery = true;
        c.active_checks = true;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let ids: Vec<_> = s.findings.iter().map(|f| f.detector_id.as_str()).collect();
        for id in [
            "exposure.git-head",
            "page.sri",
            "page.outdated-library",
            "page.password-over-http",
            "active.cors-reflection",
            "active.cors-null",
            "active.http-methods",
            "disclosure.security-txt",
        ] {
            assert!(ids.contains(&id), "{id} ausente em {ids:?}");
        }
        // O soft-404 (200 com HTML genérico) não pode virar falso positivo.
        assert_eq!(
            ids.iter().filter(|i| i.starts_with("exposure.")).count(),
            1,
            "{ids:?}"
        );
        let git = s
            .findings
            .iter()
            .find(|f| f.detector_id == "exposure.git-head")
            .unwrap();
        // Uma prévia mascarada do conteúdo exposto é anexada para o responsável conferir,
        // sem jamais mostrar o valor inteiro.
        assert!(
            git.sample.is_some(),
            "A prévia do conteúdo exposto deveria ser capturada."
        );
        assert!(
            !serde_json::to_string(&s)
                .unwrap()
                .contains("refs/heads/main"),
            "O valor inteiro nunca deve atravessar o modelo (apenas a prévia mascarada)."
        );
        let cors = s
            .findings
            .iter()
            .find(|f| f.detector_id == "active.cors-reflection")
            .unwrap();
        assert_eq!(cors.severity, Severity::Medium);
        assert_eq!(cors.classification, "configuration");
        assert_eq!(cors.confidence, scanner_core::Confidence::Firm);
        assert!(s.request_count <= MAX_REQUESTS);
    }
    #[tokio::test]
    async fn deep_phases_are_off_without_consent() {
        let (url, task) = vulnerable_fixture().await;
        let mut c = config(url);
        c.max_requests = 60;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.request_count, 1);
        assert!(!s
            .findings
            .iter()
            .any(|f| f.detector_id.starts_with("exposure.")
                || f.detector_id.starts_with("active.")
                || f.detector_id.starts_with("page.")));
    }
    #[tokio::test]
    async fn discovery_respects_budget_and_path_prefix() {
        let (url, task) = vulnerable_fixture().await;
        let mut c = config(url);
        c.max_requests = 4;
        c.discovery = true;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed);
        assert_eq!(s.request_count, 4);
        assert!(s
            .checks
            .iter()
            .any(|c| c.status == CheckStatus::NotRun && c.reason.contains("Orçamento")));
    }
    #[test]
    fn canonical_redirect_recognizes_same_site_only() {
        let u = |s: &str| Url::parse(s).unwrap();
        // http→https e apex↔www são o mesmo site.
        assert!(canonical_redirect(
            &u("http://exemplo.com/"),
            &u("https://exemplo.com/")
        ));
        assert!(canonical_redirect(
            &u("https://exemplo.com/"),
            &u("https://www.exemplo.com/")
        ));
        assert!(canonical_redirect(
            &u("https://www.exemplo.com/"),
            &u("https://exemplo.com/a")
        ));
        // Outro domínio ou subdomínio de serviço NÃO é canônico.
        assert!(!canonical_redirect(
            &u("https://exemplo.com/"),
            &u("https://app.exemplo.com/")
        ));
        assert!(!canonical_redirect(
            &u("https://meusite.com.br/"),
            &u("https://meusite.vercel.app/")
        ));
        // Rebaixar para http ou trocar de porta muda a origem autorizada: não é canônico.
        assert!(!canonical_redirect(
            &u("https://exemplo.com/"),
            &u("http://exemplo.com/")
        ));
        assert!(!canonical_redirect(
            &u("https://exemplo.com/"),
            &u("https://exemplo.com:8443/")
        ));
        assert!(!canonical_redirect(
            &u("http://exemplo.com:8080/"),
            &u("https://exemplo.com:8080/")
        ));
    }
    /// Servidor que responde conforme o caminho e registra cada caminho pedido.
    async fn routed_fixture(
        route: fn(&str) -> &'static str,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let log = log.clone();
                tokio::spawn(async move {
                    let mut data = [0; 4096];
                    let n = socket.read(&mut data).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&data[..n]).to_string();
                    let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                    log.lock().unwrap().push(path.clone());
                    let _ = socket.write_all(route(&path).as_bytes()).await;
                });
            }
        });
        (url, seen, task)
    }
    #[tokio::test]
    async fn crawl_builds_inventory_and_skips_risky_and_static_links() {
        let (url, seen, task) = routed_fixture(|path| match path {
            "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<a href=\"/produtos?id=7&cat=livros\">p</a><a href=\"/sobre\">s</a><a href=\"/logout\">x</a><a href=\"/conta/excluir\">e</a><a href=\"/foto.png\">f</a><a href=\"https://outro.example/\">o</a>",
            "/produtos" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<form method=\"post\" action=\"/login\"><input name=\"email\"><input type=\"password\" name=\"senha\"></form><a href=\"/produtos/detalhe\">d</a>",
            "/sobre" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<form action=\"/busca\"><input name=\"q\"></form>",
            "/produtos/detalhe" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<a href=\"/fundo\">f</a>",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 200;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let seen = seen.lock().unwrap().clone();
        for never in ["/logout", "/conta/excluir", "/foto.png"] {
            assert!(
                !seen.iter().any(|p| p == never),
                "{never} foi pedido: {seen:?}"
            );
        }
        // Profundidade 2: /fundo (nível 3) não é visitado.
        assert!(!seen.iter().any(|p| p == "/fundo"), "{seen:?}");
        // Cada página uma vez só, e sem query (a política recusa parâmetros).
        assert_eq!(
            seen.iter().filter(|p| p.starts_with("/produtos")).count(),
            2
        );
        assert!(!seen.iter().any(|p| p.contains('?')), "{seen:?}");
        let inv = &s.inventory;
        assert!(inv.pages.iter().any(|p| p.ends_with("/produtos")));
        assert!(inv.pages.iter().any(|p| p.ends_with("/produtos/detalhe")));
        assert!(inv.forms.iter().any(|f| f.method == "POST" && f.password));
        assert!(inv
            .parameters
            .iter()
            .any(|p| p.name == "id" && p.sample == "7"));
        assert!(inv
            .parameters
            .iter()
            .any(|p| p.name == "q" && p.source == "form"));
        assert!(!inv.parameters.iter().any(|p| p.name == "senha"));
        assert!(s
            .checks
            .iter()
            .any(|c| c.detector_id == "crawl.pages" && c.status == CheckStatus::Passed));
        assert!(s.request_count <= 200);
    }

    #[tokio::test]
    async fn api_spec_is_read_and_unauthenticated_data_is_reported_without_values() {
        let (url, seen, task) = routed_fixture(|path| match path {
            "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\nok",
            "/openapi.json" => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"openapi\":\"3.0.0\",\"paths\":{\"/api/users\":{\"get\":{}},\"/api/users/{id}\":{\"get\":{},\"delete\":{}},\"/api/products\":{\"get\":{}}}}",
            "/api/users" => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n[{\"id\":1,\"email\":\"ana@exemplo.com\",\"password\":\"segredo123\"},{\"id\":2,\"email\":\"bia@exemplo.com\",\"password\":\"x\"}]",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 200;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let ids: Vec<_> = s.findings.iter().map(|f| f.detector_id.as_str()).collect();
        for id in [
            "api.openapi-no-auth",
            "api.unauthenticated-endpoint",
            "api.excessive-data",
        ] {
            assert!(ids.contains(&id), "{id} ausente: {ids:?}");
        }
        let seen = seen.lock().unwrap().clone();
        assert!(
            !seen.iter().any(|p| p.contains('{') || p.contains("%7B")),
            "{seen:?}"
        );
        assert!(
            !seen.iter().any(|p| p == "/api/products"),
            "rota sem nome protegido: {seen:?}"
        );
        assert!(s
            .inventory
            .endpoints
            .iter()
            .any(|e| e.method == "DELETE" && e.url.ends_with("/api/users/{id}")));
        let dump = serde_json::to_string(&s).unwrap();
        for value in ["ana@exemplo.com", "segredo123"] {
            assert!(!dump.contains(value), "valor da resposta vazou: {value}");
        }
    }

    #[tokio::test]
    async fn bundle_routes_crawled_cookies_and_firebase_config_are_found() {
        let (url, seen, task) = routed_fixture(|path| match path {
            "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<script src=\"/app.js\"></script><a href=\"/login\">entrar</a>",
            "/app.js" => "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nConnection: close\r\n\r\nconst r=[{path:\"/admin/usuarios\"}];fetch(\"/api/users/me\").then(x=>x);axios.post(\"/api/pedidos\",d);fetch(`${b}/api/segredo`);",
            "/login" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: session_id=abc; Path=/\r\nConnection: close\r\n\r\n<form method=\"get\" action=\"/entrar\"><input name=\"u\"><input type=\"password\" name=\"senha\"></form>",
            "/api/users/me" => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n[{\"id\":1,\"email\":\"ana@exemplo.com\"}]",
            "/__/firebase/init.json" => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"projectId\":\"loja-teste\",\"databaseURL\":\"https://loja-teste-default-rtdb.firebaseio.com\"}",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 200;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let seen = seen.lock().unwrap().clone();
        let endpoints: Vec<String> = s
            .inventory
            .endpoints
            .iter()
            .map(|e| format!("{} {}", e.method, e.url))
            .collect();
        for wanted in ["GET", "POST"]
            .iter()
            .zip(["/api/users/me", "/api/pedidos"])
        {
            assert!(
                endpoints
                    .iter()
                    .any(|e| e.starts_with(wanted.0) && e.ends_with(wanted.1)),
                "{wanted:?}: {endpoints:?}"
            );
        }
        assert!(
            !endpoints.iter().any(|e| e.contains("segredo")),
            "{endpoints:?}"
        );
        // Rotas lidas no bundle não são visitadas; só a API protegida recebe um GET.
        assert!(seen.iter().any(|p| p == "/api/users/me"), "{seen:?}");
        for never in ["/api/pedidos", "/admin/usuarios", "/entrar"] {
            assert!(
                !seen.iter().any(|p| p == never),
                "{never} chamado: {seen:?}"
            );
        }
        let find = |id: &str| s.findings.iter().find(|f| f.detector_id == id);
        let api = find("api.unauthenticated-endpoint").expect("API sem autenticação");
        assert!(api.location.ends_with("/api/users/me"));
        assert!(find("disclosure.bundle-routes")
            .unwrap()
            .evidence
            .contains("/admin/usuarios"));
        let cookie = s
            .findings
            .iter()
            .find(|f| f.detector_id == "cookies.attributes" && f.evidence.contains("session_id"))
            .expect("cookie do /login");
        assert!(cookie.location.ends_with("/login"));
        assert_eq!(
            find("page.token-in-url").unwrap().severity,
            Severity::Medium
        );
        assert!(
            s.findings
                .iter()
                .any(|f| f.detector_id == "backend.firebase-detected"
                    && f.evidence
                        .contains("loja-teste-default-rtdb.firebaseio.com")),
            "{:?}",
            s.findings
                .iter()
                .map(|f| (&f.detector_id, &f.evidence))
                .collect::<Vec<_>>()
        );
        let dump = serde_json::to_string(&s).unwrap();
        assert!(!dump.contains("ana@exemplo.com"));
    }

    #[tokio::test]
    async fn active_cors_check_also_covers_api_endpoints() {
        let (url, _seen, task) = routed_fixture(|path| match path {
            "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<a href=\"/api/status\">s</a>",
            "/api/status" => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: https://qypher-probe.invalid\r\nConnection: close\r\n\r\n{\"ok\":true}",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.active_checks = true;
        c.max_requests = 200;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        let cors: Vec<_> = s
            .findings
            .iter()
            .filter(|f| f.detector_id == "active.cors-reflection")
            .collect();
        assert_eq!(cors.len(), 1, "{cors:?}");
        assert!(cors[0].location.ends_with("/api/status"));
    }

    #[tokio::test]
    async fn crawl_spends_only_a_fraction_of_the_budget() {
        fn route(path: &str) -> &'static str {
            match path {
                "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<a href=\"/a\">a</a><a href=\"/b\">b</a><a href=\"/c\">c</a><a href=\"/d\">d</a><a href=\"/e\">e</a>",
                _ => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\nok",
            }
        }
        let (url, seen, task) = routed_fixture(route).await;
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 20; // 19 restantes / 8 = no máximo 2 páginas do rastreamento.
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        let seen = seen.lock().unwrap().clone();
        let crawled = ["/a", "/b", "/c", "/d", "/e"]
            .iter()
            .filter(|p| seen.iter().any(|s| s == *p))
            .count();
        assert!(crawled <= 2, "{seen:?}");
        assert!(s.request_count <= 20);
    }

    #[tokio::test]
    async fn a_429_on_the_page_pauses_the_next_phase() {
        let (url, _seen, task) = routed_fixture(|path| match path {
            "/" => "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Type: text/html\r\nConnection: close\r\n\r\nlento",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 8;
        let start = std::time::Instant::now();
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert!(s.logs.iter().any(|l| l.event == "http.throttled"));
        assert!(
            start.elapsed() >= Duration::from_millis(900),
            "a fase seguinte esperou o Retry-After"
        );
    }

    #[tokio::test]
    async fn same_origin_redirect_hops_do_not_repeat_findings() {
        let (url, _seen, task) = routed_fixture(|path| match path {
            "/" => "HTTP/1.1 302 Found\r\nLocation: /inicio\r\nSet-Cookie: sessao=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            _ => "HTTP/1.1 200 OK\r\nSet-Cookie: sessao=2\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        })
        .await;
        let s = run(Scan::new(config(url)), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        assert_eq!(s.observations.len(), 2);
        let cookies = s
            .findings
            .iter()
            .filter(|f| f.detector_id == "cookies.attributes")
            .count();
        assert_eq!(cookies, 1, "{:#?}", s.findings);
        let ids: std::collections::BTreeSet<_> = s.findings.iter().map(|f| &f.id).collect();
        assert_eq!(ids.len(), s.findings.len(), "sem IDs repetidos");
    }

    #[tokio::test]
    async fn redirect_out_of_scope_is_never_requested() {
        let (url,task)=fixture("HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n").await;
        let s = run(Scan::new(config(url)), CancellationToken::new(), |_| {}).await;
        task.abort();
        // A análise conclui com o que foi observado; o destino bloqueado nunca é contatado.
        assert_eq!(s.status, ScanStatus::Completed);
        assert_eq!(s.request_count, 1);
        let blocked = s
            .blocked_redirect
            .expect("redirecionamento bloqueado registrado");
        assert_eq!(blocked.kind, RedirectBlock::OtherOrigin);
        assert_eq!(
            blocked.to.as_deref(),
            Some("http://169.254.169.254/latest/meta-data/")
        );
        assert!(s
            .checks
            .iter()
            .any(|c| c.detector_id == "redirect.follow" && c.status == CheckStatus::NotRun));
    }
    #[tokio::test]
    async fn login_redirect_with_query_completes_without_following_it() {
        let (url, seen, task) = routed_fixture(|path| match path {
            "/" => "HTTP/1.1 302 Found\r\nLocation: /login?next=%2F&token=abc123\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 60;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        // Nenhuma página final foi analisada: sem nota, para não dar falsa segurança.
        assert!(s.risk.is_none());
        let blocked = s
            .blocked_redirect
            .clone()
            .expect("redirecionamento bloqueado");
        assert_eq!(blocked.kind, RedirectBlock::OutOfScope);
        assert!(blocked
            .to
            .as_deref()
            .is_some_and(|to| to.ends_with("/login")));
        let seen = seen.lock().unwrap().clone();
        assert!(
            seen.iter().all(|p| !p.starts_with("/login")),
            "o destino com parâmetros nunca é requisitado: {seen:?}"
        );
        assert!(
            seen.iter().any(|p| p == "/.env"),
            "arquivos expostos ainda são verificados na origem autorizada"
        );
        assert!(s
            .checks
            .iter()
            .any(|c| c.detector_id == "page.content" && c.status == CheckStatus::NotRun));
        assert!(!format!("{s:?}").contains("abc123"));
    }
    #[tokio::test]
    async fn open_redirect_is_reported_only_where_the_site_follows_any_destination() {
        let (url, seen, task) = routed_fixture(|path| {
            if path == "/" {
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 74\r\nConnection: close\r\n\r\n<a href=\"/sair?next=/home\">s</a><a href=\"/entrar?redirect=/painel\">e</a>  "
            } else if path.starts_with("/sair?") {
                "HTTP/1.1 302 Found\r\nLocation: https://qypher-redirect-check.invalid/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else if path.starts_with("/entrar?") {
                "HTTP/1.1 302 Found\r\nLocation: /painel\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.active_checks = true;
        c.max_requests = 250;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let open: Vec<&Finding> = s
            .findings
            .iter()
            .filter(|f| f.detector_id == "active.open-redirect")
            .collect();
        assert_eq!(
            open.len(),
            1,
            "{:?}",
            s.findings
                .iter()
                .map(|f| &f.detector_id)
                .collect::<Vec<_>>()
        );
        assert!(open[0].location.contains("/sair"));
        assert!(
            !open[0].location.contains("qypher-redirect-check"),
            "o valor de teste não vai para o relatório"
        );
        let seen = seen.lock().unwrap().clone();
        assert!(
            seen.iter().any(|p| p.starts_with("/entrar?redirect=https")),
            "{seen:?}"
        );
    }
    /// Resposta HTTP completa e estática (os fixtures exigem `&'static str`).
    fn leaked_response(status: &str, content_type: &str, body: String) -> &'static str {
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        Box::leak(response.into_boxed_str())
    }
    #[tokio::test]
    async fn spa_fallback_and_large_source_maps_are_classified_correctly() {
        use std::sync::OnceLock;
        static PAGE: OnceLock<&'static str> = OnceLock::new();
        static FALLBACK: OnceLock<&'static str> = OnceLock::new();
        static MAP: OnceLock<&'static str> = OnceLock::new();
        let (url, _seen, task) = routed_fixture(|path| match path {
            "/" => PAGE.get_or_init(|| {
                leaked_response(
                    "200 OK",
                    "text/html",
                    "<!doctype html><html><head><script type=\"module\" src=\"/assets/index.js\"></script></head><body><div id=\"root\"></div></body></html>".into(),
                )
            }),
            "/assets/index.js" => "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Length: 13\r\nConnection: close\r\n\r\nconst a = 1;\n",
            "/assets/index.js.map" => MAP.get_or_init(|| {
                leaked_response(
                    "200 OK",
                    "application/json",
                    format!(
                        "{{\"version\":3,\"file\":\"index.js\",\"sources\":[\"../src/main.ts\"],\"sourcesContent\":[\"{}\"],\"names\":[],\"mappings\":\"AAAA\"}}",
                        "const x = 1;\\n".repeat(25_000)
                    ),
                )
            }),
            // Fallback de SPA: qualquer outro caminho devolve 200 com o index.html (> 8 KiB).
            _ => FALLBACK.get_or_init(|| {
                leaked_response(
                    "200 OK",
                    "text/html",
                    format!(
                        "<!doctype html><html><head><title>App</title></head><body>{}</body></html>",
                        "<p>conteúdo</p>".repeat(1_500)
                    ),
                )
            }),
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 100;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let map = s
            .checks
            .iter()
            .find(|c| c.detector_id == "exposure.source-map")
            .expect("source map verificado");
        assert_eq!(map.status, CheckStatus::Finding, "{}", map.reason);
        let errors: Vec<_> = s
            .checks
            .iter()
            .filter(|c| c.detector_id.starts_with("exposure.") && c.status == CheckStatus::Error)
            .map(|c| format!("{} {}", c.detector_id, c.reason))
            .collect();
        assert!(
            errors.is_empty(),
            "fallback HTML não é inconclusivo: {errors:?}"
        );
        assert!(s
            .checks
            .iter()
            .any(|c| c.detector_id == "exposure.env" && c.status == CheckStatus::Passed));
    }
    #[tokio::test]
    async fn generic_200_page_that_mentions_php_is_not_reported_as_exposed() {
        use std::sync::OnceLock;
        static FALLBACK: OnceLock<&'static str> = OnceLock::new();
        // Blog que responde 200 a qualquer caminho e fala de phpinfo() e <?php.
        let (url, _seen, task) = routed_fixture(|_| {
            FALLBACK.get_or_init(|| {
                leaked_response(
                    "200 OK",
                    "text/html",
                    "<!doctype html><html><head><title>Blog PHP</title></head><body><p>Nunca deixe phpinfo() público.</p><pre>&lt;?php phpinfo(); PHP Version, Configure Command</pre></body></html>".into(),
                )
            })
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 200;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let exposed: Vec<_> = s
            .findings
            .iter()
            .filter(|f| {
                f.detector_id.starts_with("exposure.") && f.detector_id != "exposure.security-txt"
            })
            .map(|f| f.detector_id.clone())
            .collect();
        assert!(exposed.is_empty(), "soft-404 gerou achados: {exposed:?}");
        assert!(s.checks.iter().any(|c| c.detector_id == "exposure.phpinfo"
            && c.status == CheckStatus::Passed
            && c.reason.contains("caminho inexistente")));
    }
    #[tokio::test]
    async fn chunks_declared_maps_and_inline_maps_are_all_covered() {
        use std::sync::OnceLock;
        static PAGE: OnceLock<&'static str> = OnceLock::new();
        static INDEX: OnceLock<&'static str> = OnceLock::new();
        static CHUNK: OnceLock<&'static str> = OnceLock::new();
        static MAP: OnceLock<&'static str> = OnceLock::new();
        static FALLBACK: OnceLock<&'static str> = OnceLock::new();
        let (url, seen, task) = routed_fixture(|path| match path {
            "/" => PAGE.get_or_init(|| {
                leaked_response(
                    "200 OK",
                    "text/html",
                    "<!doctype html><html><head><title>App</title><script type=\"module\" src=\"/assets/index.js\"></script></head><body></body></html>".into(),
                )
            }),
            // O bundle principal só importa o chunk e declara o mapa em outra pasta.
            "/assets/index.js" => INDEX.get_or_init(|| {
                leaked_response(
                    "200 OK",
                    "text/javascript",
                    "const load=()=>import(\"./chunk-a.js\");\n//# sourceMappingURL=maps/index.map\n".into(),
                )
            }),
            // O chunk tem a chave e um source map embutido com um token no código original.
            "/assets/chunk-a.js" => CHUNK.get_or_init(|| {
                let source = concat!(r#"{"version":3,"sources":["a.ts"],"sourcesContent":["const t = 'gh"#, r#"p_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';"],"mappings":"AAAA"}"#);
                let inline = base64(source.as_bytes());
                leaked_response(
                    "200 OK",
                    "text/javascript",
                    format!(concat!("export const k=\"sk", "_live_51H8aB2cD3eF4gH5iJ6kL7mN8\";\n//# sourceMappingURL=data:application/json;base64,{inline}\n"), inline = inline),
                )
            }),
            "/assets/maps/index.map" => MAP.get_or_init(|| {
                leaked_response(
                    "200 OK",
                    "application/json",
                    r#"{"version":3,"sources":["index.ts"],"sourcesContent":["load()"],"mappings":"AAAA"}"#.into(),
                )
            }),
            _ => FALLBACK.get_or_init(|| {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }),
        })
        .await;
        fn base64(data: &[u8]) -> String {
            const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let b = [
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                ];
                let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
                for i in 0..4 {
                    if i <= chunk.len() {
                        out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                    } else {
                        out.push('=');
                    }
                }
            }
            out
        }
        let mut c = config(url);
        c.discovery = true;
        c.max_requests = 200;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let finding = |id: &str, path: &str| {
            s.findings
                .iter()
                .any(|f| f.detector_id == id && f.location.contains(path))
        };
        assert!(
            finding("page.bundle-secret", "/assets/chunk-a.js"),
            "chunk seguido"
        );
        assert!(
            finding("exposure.source-map", "/assets/maps/index.map"),
            "mapa declarado"
        );
        assert!(
            finding("exposure.source-map", "chunk-a.js#inline-source-map"),
            "mapa embutido"
        );
        assert!(finding(
            "exposure.source-map-secret",
            "chunk-a.js#inline-source-map"
        ));
        let requested = seen.lock().unwrap().clone();
        assert!(
            !requested.iter().any(|p| p == "/assets/index.js.map"),
            "com mapa declarado, não chuta <script>.map: {requested:?}"
        );
        let json = serde_json::to_string(&s).unwrap();
        assert!(
            !json.contains("51H8aB2cD3eF4gH5iJ6kL7mN8") && !json.contains("I9j0K1l2M3n4O5p6Q7r8")
        );
    }
    #[tokio::test]
    async fn debug_headers_verbose_errors_and_graphql_introspection() {
        let (url, seen, task) = routed_fixture(|path| match path {
            "/" => "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Debug-Token: 1a2b3c\r\nVia: 1.1 app-01.internal\r\nContent-Length: 13\r\nConnection: close\r\n\r\n<p>home</p>\r\n",
            "/swagger.json" => "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: 57\r\nConnection: close\r\n\r\nSQLSTATE[42S02]: Base table or view not found: 1146 users",
            "/graphql" => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 52\r\nConnection: close\r\n\r\n{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.active_checks = true;
        c.max_requests = 200;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let ids: Vec<&str> = s.findings.iter().map(|f| f.detector_id.as_str()).collect();
        for id in [
            "headers.debug-token",
            "headers.internal-host",
            "exposure.verbose-error",
            "active.graphql-introspection",
        ] {
            assert!(ids.contains(&id), "{id} ausente em {ids:?}");
        }
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("1a2b3c") && !json.contains("app-01.internal"));
        assert!(
            !seen.lock().unwrap().iter().any(|p| p == "/api/graphql"),
            "parou no primeiro endpoint com introspecção"
        );
    }
    fn raw(status: &str, headers: &str, body: &str) -> &'static str {
        Box::leak(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_boxed_str(),
        )
    }

    #[tokio::test]
    async fn authorized_backends_are_read_without_keeping_data() {
        const PROJECT: &str = "abcdefghijklmnopqrst.supabase.co";
        const OTHER: &str = "zzzzzzzzzzzzzzzzzzzz.supabase.co";
        static ANON: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let anon = ANON
            .get_or_init(|| {
                backends::test_jwt(
                    r#"{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon"}"#,
                )
            })
            .clone();
        let (site, _, site_task) = routed_fixture(|path| match path {
            "/" => {
                let anon = ANON.get().unwrap();
                let body = format!(
                    r#"<html><head><title>App</title></head><body><script>const s=createClient("https://{PROJECT}","{anon}");s.from("profiles");s.from("posts");const f={{databaseURL:"https://app-default-rtdb.firebaseio.com",storageBucket:"app.appspot.com"}};</script></body></html>"#
                );
                Box::leak(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .into_boxed_str(),
                )
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let (backend, backend_seen, backend_task) = routed_fixture(|path| match path {
            "/rest/v1/" => raw("401 Unauthorized", "", r#"{"message":"no schema"}"#),
            "/rest/v1/profiles?select=*&limit=1" => raw(
                "206 Partial Content",
                "Content-Range: 0-0/42\r\n",
                r#"[{"id":1,"email":"pessoa@exemplo.com"}]"#,
            ),
            "/rest/v1/posts?select=*&limit=1" => raw("200 OK", "Content-Range: */0\r\n", "[]"),
            "/storage/v1/bucket" => raw("200 OK", "", "[]"),
            "/auth/v1/settings" => raw(
                "200 OK",
                "",
                r#"{"disable_signup":false,"mailer_autoconfirm":true}"#,
            ),
            "/v0/b/app.appspot.com/o?maxResults=1" => raw(
                "200 OK",
                "",
                r#"{"items":[{"name":"contrato.pdf","bucket":"app.appspot.com"}]}"#,
            ),
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let (other, other_seen, other_task) = routed_fixture(|_| {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"
        })
        .await;
        {
            let mut origins = backends::TEST_ORIGINS.lock().unwrap();
            origins.insert(PROJECT.into(), backend.clone());
            origins.insert("app.appspot.com".into(), backend.clone());
            origins.insert(OTHER.into(), other.clone());
        }
        let mut c = config(site);
        c.discovery = true;
        c.max_requests = 200;
        c.external_hosts = vec![PROJECT.into(), "app.appspot.com".into(), OTHER.into()];
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        site_task.abort();
        backend_task.abort();
        other_task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let by_id = |id: &str| s.findings.iter().find(|f| f.detector_id == id);
        let rls = by_id("backend.supabase-rls").expect("tabela legível");
        assert_eq!(rls.severity, Severity::High, "profiles é sensível");
        assert!(rls.evidence.contains("profiles (42 linha(s))"));
        assert!(!rls.evidence.contains("posts"), "tabela vazia não entra");
        assert!(by_id("backend.supabase-signup").is_some());
        assert_eq!(
            by_id("backend.firebase-storage").unwrap().severity,
            Severity::High
        );
        assert!(
            by_id("backend.supabase-schema").is_none(),
            "esquema fechado"
        );
        let detected = by_id("backend.firebase-detected").expect("RTDB sem consentimento");
        assert_eq!(detected.severity, Severity::Info);
        assert!(detected
            .location
            .contains("app-default-rtdb.firebaseio.com"));
        assert!(
            other_seen.lock().unwrap().is_empty(),
            "host autorizado mas ausente do site nunca é contatado"
        );
        assert!(s.logs.iter().any(|l| l.event == "backend.not-detected"));
        assert!(
            backend_seen
                .lock()
                .unwrap()
                .iter()
                .all(|p| !p.contains(".json")),
            "o banco não autorizado não recebe pedidos"
        );
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains(&anon), "a chave pública não é guardada");
        assert!(!json.contains("pessoa@exemplo.com") && !json.contains("contrato.pdf"));
    }
    #[tokio::test]
    async fn inconclusive_backend_answers_never_count_as_safe() {
        const PROJECT: &str = "bcdefghijklmnopqrstu.supabase.co";
        const DATABASE: &str = "app2-default-rtdb.firebaseio.com";
        const BUCKET: &str = "app2.appspot.com";
        static PAGE: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
        static HUGE: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
        let anon = backends::test_jwt(r#"{"ref":"bcdefghijklmnopqrstu","role":"anon"}"#);
        PAGE.get_or_init(|| {
            let body = format!(
                r#"<html><head><title>App</title></head><body><script>createClient("https://{PROJECT}","{anon}").from("orders");const f={{databaseURL:"https://{DATABASE}",storageBucket:"{BUCKET}"}};</script></body></html>"#
            );
            leaked_response("200 OK", "text/html", body)
        });
        let (site, _, site_task) = routed_fixture(|path| match path {
            "/" => PAGE.get().unwrap(),
            _ => {
                "HTTP/1.1 404 Not Found
Content-Length: 0
Connection: close

"
            }
        })
        .await;
        let (backend, _, backend_task) = routed_fixture(|path| match path {
            "/rest/v1/" => raw("401 Unauthorized", "", "{}"),
            "/rest/v1/orders?select=*&limit=1" => raw("500 Internal Server Error", "", "{}"),
            "/storage/v1/bucket" => raw("200 OK", "", "[]"),
            "/auth/v1/settings" => raw(
                "200 OK",
                "",
                r#"{"disable_signup":true,"mailer_autoconfirm":false}"#,
            ),
            "/.json?shallow=true" => HUGE.get_or_init(|| {
                let keys: Vec<String> = (0..9000).map(|i| format!(r#""no{i:05}":true"#)).collect();
                raw("200 OK", "", &format!("{{{}}}", keys.join(",")))
            }),
            "/v0/b/app2.appspot.com/o?maxResults=1" => {
                "HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 6
Connection: close

<html>"
            }
            _ => {
                "HTTP/1.1 404 Not Found
Content-Length: 0
Connection: close

"
            }
        })
        .await;
        {
            let mut origins = backends::TEST_ORIGINS.lock().unwrap();
            for host in [PROJECT, DATABASE, BUCKET] {
                origins.insert(host.into(), backend.clone());
            }
        }
        let mut c = config(site);
        c.discovery = true;
        c.max_requests = 200;
        c.external_hosts = vec![PROJECT.into(), DATABASE.into(), BUCKET.into()];
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        site_task.abort();
        backend_task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        let summary = |id: &str, resource: &str| {
            s.checks
                .iter()
                .filter(|c| c.detector_id == id && c.resource.ends_with(resource))
                .map(|c| c.status.clone())
                .collect::<Vec<_>>()
        };
        let rls = summary("backend.supabase-rls", "/rest/v1/");
        assert!(
            rls.contains(&CheckStatus::Error) && !rls.contains(&CheckStatus::Passed),
            "erro 500 não pode virar 'nenhuma tabela legível': {rls:?}"
        );
        let database = s
            .findings
            .iter()
            .find(|f| f.detector_id == "backend.firebase-database")
            .expect("raiz maior que o limite de leitura é legível");
        assert_eq!(database.severity, Severity::High);
        assert!(
            s.findings
                .iter()
                .all(|f| f.detector_id != "backend.firebase-storage"),
            "200 sem JSON de listagem não é achado"
        );
        assert!(
            s.checks
                .iter()
                .any(|c| c.detector_id == "backend.firebase-storage"
                    && c.status == CheckStatus::Error)
        );
        assert!(!serde_json::to_string(&s).unwrap().contains("no00001"));
    }
    #[tokio::test]
    async fn tight_budget_keeps_high_value_probes_and_cuts_low_severity_paths() {
        use std::sync::OnceLock;
        static PAGE: OnceLock<&'static str> = OnceLock::new();
        let (url, _seen, task) = routed_fixture(|path| match path {
            "/" => PAGE.get_or_init(|| {
                leaked_response(
                    "200 OK",
                    "text/html",
                    "<!doctype html><html><head><script src=\"/app.js\"></script></head><body>ok</body></html>".into(),
                )
            }),
            "/app.js" => "HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Length: 13\r\nConnection: close\r\n\r\nconst a = 1;\n",
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        })
        .await;
        let mut c = config(url);
        c.discovery = true;
        c.active_checks = true;
        c.max_requests = 40;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        assert!(s.request_count <= 40);
        let ran = |id: &str| {
            s.checks
                .iter()
                .any(|c| c.detector_id == id && c.status != CheckStatus::NotRun)
        };
        for id in [
            "page.bundle-secret",
            "exposure.source-map",
            "disclosure.security-txt",
            "disclosure.robots",
            "disclosure.sitemap",
            "active.cors-reflection",
            "exposure.env",
            "exposure.git-head",
        ] {
            assert!(ran(id), "{id} deveria rodar mesmo com orçamento apertado");
        }
        assert!(s.checks.iter().any(|c| c.detector_id == "exposure.swagger"
            && c.status == CheckStatus::NotRun
            && c.reason.contains("menor severidade")));
    }
    #[test]
    fn certificate_failures_are_named() {
        let wrap = |e: rustls::CertificateError| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(e),
            )
        };
        assert_eq!(
            certificate_problem(&wrap(rustls::CertificateError::Expired)),
            Some("o certificado expirou")
        );
        assert!(
            certificate_problem(&wrap(rustls::CertificateError::UnknownIssuer))
                .is_some_and(|p| p.contains("autoassinado"))
        );
        assert!(
            certificate_problem(&wrap(rustls::CertificateError::NotValidForName))
                .is_some_and(|p| p.contains("nome do site"))
        );
        // Formato real do hyper: io::Error(Other) → io::Error(InvalidData) → rustls::Error.
        let nested = std::io::Error::other(wrap(rustls::CertificateError::Expired));
        assert_eq!(certificate_problem(&nested), Some("o certificado expirou"));
        let refused = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "recusada");
        assert_eq!(certificate_problem(&refused), None);
    }
    /// Verificação manual de ponta a ponta (rede): `cargo test -p scanner-http -- --ignored`.
    #[tokio::test]
    #[ignore = "requer rede (badssl.com)"]
    async fn expired_certificate_becomes_a_finding() {
        let mut c = config("https://expired.badssl.com/".into());
        c.allow_private = false;
        c.timeout_seconds = 10;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        assert_eq!(s.status, ScanStatus::Completed, "{:?}", s.error);
        assert!(s
            .findings
            .iter()
            .any(|f| f.detector_id == "tls.invalid-certificate" && f.evidence.contains("expirou")));
    }
    #[tokio::test]
    async fn private_target_needs_separate_consent() {
        let mut c = config("http://127.0.0.1:1234/".into());
        c.allow_private = false;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        assert_eq!(s.status, ScanStatus::Failed);
        assert_eq!(s.request_count, 0);
    }
    #[tokio::test]
    async fn cancellation_interrupts_pending_response() {
        let (url, task) = fixture("").await;
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            token.cancel();
        });
        let start = Instant::now();
        let s = run(Scan::new(config(url)), cancel, |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Cancelled);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    #[tokio::test]
    async fn budget_limits_redirect_loops() {
        let (url, task) =
            fixture("HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n").await;
        let mut c = config(url);
        c.max_requests = 1;
        let s = run(Scan::new(c), CancellationToken::new(), |_| {}).await;
        task.abort();
        assert_eq!(s.status, ScanStatus::Completed);
        assert_eq!(s.request_count, 1);
        assert_eq!(
            s.blocked_redirect.map(|b| b.kind),
            Some(RedirectBlock::Budget)
        );
    }
}
