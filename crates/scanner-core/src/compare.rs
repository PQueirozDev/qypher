use crate::{CheckResult, CheckStatus, Finding, Scan, ScanStatus};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Comparison {
    pub new: Vec<Finding>,
    pub persistent: Vec<Finding>,
    pub resolved: Vec<Finding>,
    pub inconclusive: Vec<Finding>,
}

pub fn compare(before: &Scan, after: &Scan) -> Result<Comparison, String> {
    if before.id == after.id
        || before.config.project_id != after.config.project_id
        || before.config.url != after.config.url
        || before.config.path_prefix != after.config.path_prefix
        || before.config.allow_private != after.config.allow_private
        || before.started_at > after.started_at
    {
        return Err("Compare duas execuções distintas, em ordem cronológica, do mesmo projeto, alvo e escopo.".into());
    }
    let old: HashSet<_> = before.findings.iter().map(|f| &f.id).collect();
    let current: HashSet<_> = after.findings.iter().map(|f| &f.id).collect();
    let mut result = Comparison {
        new: vec![],
        persistent: vec![],
        resolved: vec![],
        inconclusive: vec![],
    };
    for f in &after.findings {
        if old.contains(&f.id) {
            result.persistent.push(f.clone());
        } else {
            result.new.push(f.clone());
        }
    }
    for f in &before.findings {
        if !current.contains(&f.id) {
            let ran =
                |c: &CheckResult| matches!(c.status, CheckStatus::Passed | CheckStatus::Finding);
            let direct = |c: &CheckResult| {
                c.detector_id == f.detector_id
                    && c.detector_version == f.detector_version
                    && c.resource == f.location
                    && ran(c)
            };
            // Checks que cobrem outros detectores no mesmo recurso.
            let umbrella = |c: &CheckResult| {
                c.resource == f.location
                    && match f.detector_id.as_str() {
                        // A análise do HTML registra um único check para todos os detectores
                        // da página; sem versão por detector, só vale na mesma versão do motor.
                        id if id.starts_with("page.") && id != "page.bundle-secret" => {
                            c.detector_id == "page.content"
                                && ran(c)
                                && before.engine_version == after.engine_version
                        }
                        // Melhorias da página inicial têm um único check. Link quebrado fica de
                        // fora: o rastreamento pode não ter chegado ao mesmo link.
                        id if id.starts_with("quality.") && id != "quality.broken-link" => {
                            c.detector_id == "quality.page"
                                && ran(c)
                                && before.engine_version == after.engine_version
                        }
                        // Sem source map exposto, o segredo que estava nele não está mais.
                        "exposure.source-map-secret" => {
                            c.detector_id == "exposure.source-map"
                                && c.status == CheckStatus::Passed
                        }
                        _ => false,
                    }
            };
            let covered = after.status == ScanStatus::Completed
                && after.checks.iter().any(|c| direct(c) || umbrella(c));
            if covered {
                result.resolved.push(f.clone());
            } else {
                result.inconclusive.push(f.clone());
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CheckResult, Finding, HttpObservation, ScanConfig, Severity};
    use std::collections::BTreeMap;
    fn pair() -> (Scan, Scan) {
        let mut before = Scan::new(ScanConfig {
            project_id: "p".into(),
            url: "https://example.com/".into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/".into(),
            max_requests: 3,
            max_redirects: 2,
            timeout_seconds: 5,
            discovery: false,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        });
        before.started_at = "2026-01-01T00:00:00Z".into();
        before.status = ScanStatus::Completed;
        let o = HttpObservation {
            url: before.config.url.clone(),
            status: 200,
            elapsed_ms: 1,
            headers: BTreeMap::new(),
            cookies: vec![],
            tls: None,
            tls_probe: None,
        };
        before.findings.push(Finding::new(
            "headers.csp",
            &o,
            "CSP",
            Severity::Low,
            "missing",
            "context",
            "configure",
            "OWASP",
        ));
        let mut after = Scan::new(before.config.clone());
        after.started_at = "2026-01-02T00:00:00Z".into();
        after.status = ScanStatus::Completed;
        after.checks.push(CheckResult {
            detector_id: "headers.csp".into(),
            detector_version: "1.0.0".into(),
            resource: o.url,
            status: CheckStatus::Passed,
            reason: "covered".into(),
            findings: vec![],
            not_applicable: false,
        });
        (before, after)
    }
    #[test]
    fn successful_same_resource_coverage_allows_resolution() {
        let (before, after) = pair();
        let result = compare(&before, &after).unwrap();
        assert_eq!(result.resolved.len(), 1);
        assert!(result.inconclusive.is_empty());
    }
    #[test]
    fn failed_cancelled_and_unexecuted_never_mean_resolved() {
        for status in [
            ScanStatus::Failed,
            ScanStatus::Cancelled,
            ScanStatus::Interrupted,
        ] {
            let (before, mut after) = pair();
            after.status = status;
            let result = compare(&before, &after).unwrap();
            assert!(result.resolved.is_empty());
            assert_eq!(result.inconclusive.len(), 1);
        }
        for status in [CheckStatus::NotRun, CheckStatus::Error] {
            let (before, mut after) = pair();
            after.checks[0].status = status;
            assert_eq!(compare(&before, &after).unwrap().inconclusive.len(), 1);
        }
    }
    #[test]
    fn version_or_resource_changes_are_inconclusive() {
        let (before, mut after) = pair();
        after.checks[0].detector_version = "2.0.0".into();
        assert_eq!(compare(&before, &after).unwrap().inconclusive.len(), 1);
        after.checks[0].detector_version = "1.0.0".into();
        after.checks[0].resource = "https://example.com/other".into();
        assert_eq!(compare(&before, &after).unwrap().inconclusive.len(), 1);
        after.checks.clear();
        assert_eq!(compare(&before, &after).unwrap().inconclusive.len(), 1);
    }
    #[test]
    fn stable_ids_correlate_and_cross_scope_is_rejected() {
        let (before, mut after) = pair();
        after.findings = before.findings.clone();
        after.findings[0].evidence = "changed description".into();
        assert_eq!(compare(&before, &after).unwrap().persistent.len(), 1);
        after.config.path_prefix = "/other".into();
        assert!(compare(&before, &after).is_err());
        assert!(compare(&before, &before).is_err());
    }
    #[test]
    fn page_findings_resolve_through_the_html_analysis_check() {
        let (mut before, mut after) = pair();
        before.findings[0].detector_id = "page.sri".into();
        after.checks[0].detector_id = "page.content".into();
        let result = compare(&before, &after).unwrap();
        assert_eq!(result.resolved.len(), 1, "mesma versão do motor");
        // Outra versão do motor: as regras da página podem ter mudado, então não conclui.
        after.engine_version = "9.9.9".into();
        assert_eq!(compare(&before, &after).unwrap().inconclusive.len(), 1);
        // O segredo no source map some quando o mapa deixa de ser publicado.
        let (mut before, mut after) = pair();
        before.findings[0].detector_id = "exposure.source-map-secret".into();
        after.checks[0].detector_id = "exposure.source-map".into();
        assert_eq!(compare(&before, &after).unwrap().resolved.len(), 1);
        after.checks[0].status = CheckStatus::Finding;
        assert_eq!(compare(&before, &after).unwrap().inconclusive.len(), 1);
    }
}
