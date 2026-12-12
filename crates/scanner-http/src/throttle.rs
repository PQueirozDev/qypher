//! Ritmo das requisições: intervalo mínimo entre envios e pausa quando o alvo responde 429.
//!
//! Todas as fases que mandam requisições ao site (página inicial, catálogo, bundles,
//! rastreamento, testes ativos e back-ends) passam por aqui, para o alvo nunca receber
//! rajadas e para um `Retry-After` valer para a execução inteira, não só para uma fase.

use chrono::{DateTime, Utc};
use reqwest::header::HeaderMap;
use scanner_core::{LogLevel, Scan};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// Intervalo mínimo entre o início de duas requisições sequenciais.
pub(crate) const SPACING: Duration = Duration::from_millis(50);
/// Intervalo depois que o alvo pediu para desacelerar.
pub(crate) const SLOW_SPACING: Duration = Duration::from_millis(500);
/// Maior pausa pedida por `Retry-After` que respeitamos; acima disso a execução seguiria
/// parada por tempo demais, então segue devagar.
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(10);
const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(2);

/// Lê `Retry-After` nas duas formas da RFC 9110 (segundos ou data HTTP), limitado a 10 s.
/// Ausente ou inválido vale 2 s.
pub(crate) fn retry_after(headers: &HeaderMap) -> Duration {
    retry_after_at(headers, Utc::now())
}

fn retry_after_at(headers: &HeaderMap, now: DateTime<Utc>) -> Duration {
    let Some(value) = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return DEFAULT_RETRY_AFTER;
    };
    let wait = if let Ok(seconds) = value.parse::<u64>() {
        Duration::from_secs(seconds)
    } else if let Ok(date) = DateTime::parse_from_rfc2822(value) {
        (date.with_timezone(&Utc) - now)
            .to_std()
            .unwrap_or(Duration::ZERO)
    } else {
        DEFAULT_RETRY_AFTER
    };
    wait.min(MAX_RETRY_AFTER)
}

/// Espera a vez da próxima requisição e reserva o intervalo seguinte.
pub(crate) async fn wait_turn(scan: &mut Scan, cancel: &CancellationToken) -> Result<(), String> {
    if let Some(at) = scan.pacing.not_before {
        let now = Instant::now();
        if at > now {
            tokio::select! { biased;
                _ = cancel.cancelled() => return Err("cancelled".into()),
                _ = tokio::time::sleep(at - now) => {}
            }
        }
    }
    let spacing = if scan.pacing.throttled {
        SLOW_SPACING
    } else {
        SPACING
    };
    scan.pacing.not_before = Some(Instant::now() + spacing);
    Ok(())
}

/// Registra a resposta: num 429, adia a próxima requisição pelo `Retry-After` e deixa o
/// resto da execução mais lento.
pub(crate) fn record(scan: &mut Scan, status: u16, headers: &HeaderMap) {
    if status != 429 {
        return;
    }
    let wait = retry_after(headers);
    let first = !scan.pacing.throttled;
    scan.pacing.throttled = true;
    let until = Instant::now() + wait;
    if scan.pacing.not_before.is_none_or(|at| at < until) {
        scan.pacing.not_before = Some(until);
    }
    if first {
        scan.log(
            "http.throttled",
            &format!(
                "O site pediu para desacelerar (HTTP 429). Pausa de {} s e ritmo reduzido no resto da auditoria.",
                wait.as_secs()
            ),
            LogLevel::Warn,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    fn headers(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("retry-after", HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn reads_seconds_and_http_dates() {
        let now = DateTime::parse_from_rfc2822("Wed, 21 Oct 2026 07:28:00 GMT")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(retry_after_at(&headers("3"), now), Duration::from_secs(3));
        assert_eq!(
            retry_after_at(&headers("Wed, 21 Oct 2026 07:28:05 GMT"), now),
            Duration::from_secs(5)
        );
        // Datas no passado não fazem esperar; acima do teto, limita a 10 s.
        assert_eq!(
            retry_after_at(&headers("Wed, 21 Oct 2026 07:27:00 GMT"), now),
            Duration::ZERO
        );
        assert_eq!(retry_after_at(&headers("3600"), now), MAX_RETRY_AFTER);
        assert_eq!(retry_after_at(&headers("amanhã"), now), DEFAULT_RETRY_AFTER);
        assert_eq!(retry_after_at(&HeaderMap::new(), now), DEFAULT_RETRY_AFTER);
    }

    #[tokio::test]
    async fn a_429_delays_the_next_request_and_slows_the_rest() {
        let mut scan = Scan::new(test_config());
        let cancel = CancellationToken::new();
        record(&mut scan, 429, &headers("1"));
        assert!(scan.pacing.throttled);
        let start = Instant::now();
        wait_turn(&mut scan, &cancel).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(900));
        let next = scan.pacing.not_before.unwrap();
        assert!(next >= Instant::now() + SLOW_SPACING - Duration::from_millis(50));
        assert_eq!(
            scan.logs
                .iter()
                .filter(|l| l.event == "http.throttled")
                .count(),
            1
        );
        // Um segundo 429 não repete o aviso.
        record(&mut scan, 429, &headers("0"));
        assert_eq!(
            scan.logs
                .iter()
                .filter(|l| l.event == "http.throttled")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn cancelling_interrupts_the_pause() {
        let mut scan = Scan::new(test_config());
        let cancel = CancellationToken::new();
        record(&mut scan, 429, &headers("10"));
        cancel.cancel();
        assert!(wait_turn(&mut scan, &cancel).await.is_err());
    }

    fn test_config() -> scanner_core::ScanConfig {
        scanner_core::ScanConfig {
            project_id: "t".into(),
            url: "http://127.0.0.1/".into(),
            authorized: true,
            allow_private: true,
            path_prefix: "/".into(),
            max_requests: 10,
            max_redirects: 0,
            timeout_seconds: 5,
            discovery: false,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        }
    }
}
