//! SARIF 2.1.0 para auditorias web (CI, GitHub code scanning, outras ferramentas).
//! Usa o `Report` já montado: com redação ligada, URLs e amostras já saíram do modelo.
use crate::Report;
use scanner_core::{ScanStatus, Severity, ENGINE_VERSION};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn level(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Low => "warning",
        Severity::Info | Severity::Unrated => "note",
    }
}

/// Pontuação usada pelo GitHub para ordenar alertas (0–10).
fn security_severity(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
        Severity::Info | Severity::Unrated => "0.0",
    }
}

fn location(raw: &str) -> Value {
    if raw.starts_with("https://") || raw.starts_with("http://") {
        json!({ "physicalLocation": { "artifactLocation": { "uri": raw } } })
    } else {
        json!({ "logicalLocations": [{ "name": raw, "kind": "resource" }] })
    }
}

pub fn render(report: &Report) -> Result<Vec<u8>, String> {
    let scan = &report.scan;
    let mut rules: BTreeMap<&str, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(scan.findings.len());
    for f in &scan.findings {
        let tags: Vec<&str> = ["security", f.category.as_str(), &f.cwe, &f.owasp]
            .into_iter()
            .filter(|t| !t.is_empty())
            .collect();
        rules.entry(f.detector_id.as_str()).or_insert_with(|| {
            let mut rule = json!({
                "id": f.detector_id,
                "name": f.detector_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": if f.description.is_empty() { &f.impact } else { &f.description } },
                "help": { "text": f.recommendation },
                "defaultConfiguration": { "level": level(&f.severity) },
                "properties": {
                    "tags": tags,
                    "security-severity": f.cvss.as_ref().map(|c| format!("{:.1}", c.score)).unwrap_or_else(|| security_severity(&f.severity).into()),
                },
            });
            if let Some(uri) = f.references.iter().find(|r| r.starts_with("https://")) {
                rule["helpUri"] = json!(uri);
            }
            rule
        });
        results.push(json!({
            "ruleId": f.detector_id,
            "level": level(&f.severity),
            "message": { "text": format!("{} — {}", f.title, f.evidence) },
            "locations": [location(&f.location)],
            "partialFingerprints": { "qypherFindingId/v1": f.id },
            "properties": {
                "severity": f.severity.label(),
                "confidence": f.confidence,
                "status": f.status,
                "parameter": f.parameter,
                "cvss": f.cvss,
                "classification": f.classification,
                "impact": f.impact,
                "recommendation": f.recommendation,
            },
        }));
    }
    let mut invocation = json!({
        "executionSuccessful": scan.status == ScanStatus::Completed,
        "startTimeUtc": scan.started_at,
    });
    if let Some(end) = &scan.finished_at {
        invocation["endTimeUtc"] = json!(end);
    }
    let value = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "Qypher",
                "version": ENGINE_VERSION,
                "informationUri": "https://github.com/PQueirozDev/qypher",
                "rules": rules.into_values().collect::<Vec<_>>(),
            }},
            "invocations": [invocation],
            "results": results,
            "properties": {
                "redacted": report.redacted,
                "status": scan.status.label(),
                "requests": scan.request_count,
                "limitations": report.limitations,
            },
        }],
    });
    serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())
}
