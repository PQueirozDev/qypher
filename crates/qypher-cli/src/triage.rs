//! Triagem local dos achados: o dono marca um achado como confirmado, falso positivo ou
//! corrigido, e a marcação vale nas próximas auditorias e ao ver relatórios salvos.
//!
//! Arquivo: `triagem.json` ao lado da pasta de histórico. Guarda só o ID (ou o começo do
//! ID, com pelo menos 8 caracteres) e a situação; nada do achado em si.

use scanner_core::{FindingStatus, Scan};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const MIN_PREFIX: usize = 8;

fn path() -> Option<PathBuf> {
    Some(crate::history::dir()?.parent()?.join("triagem.json"))
}

pub fn parse_status(word: &str) -> Option<FindingStatus> {
    match word.to_ascii_lowercase().as_str() {
        "aberto" | "open" | "reabrir" => Some(FindingStatus::Open),
        "confirmado" | "confirmed" | "confirmar" => Some(FindingStatus::Confirmed),
        "falso-positivo" | "falso" | "false-positive" | "fp" => Some(FindingStatus::FalsePositive),
        "corrigido" | "fixed" | "resolvido" => Some(FindingStatus::Fixed),
        _ => None,
    }
}

/// Começo de ID válido: só hexadecimal, entre 8 e 64 caracteres.
pub fn valid_id(id: &str) -> bool {
    (MIN_PREFIX..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn load() -> BTreeMap<String, FindingStatus> {
    path()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn save(map: &BTreeMap<String, FindingStatus>) -> Result<PathBuf, String> {
    let path = path().ok_or("Não foi possível achar a pasta de dados do Qypher.")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "Não foi possível criar a pasta de dados.")?;
    }
    let json = serde_json::to_vec_pretty(map).map_err(|_| "Falha ao gravar a triagem.")?;
    std::fs::write(&path, json).map_err(|_| "Falha ao gravar a triagem.")?;
    Ok(path)
}

/// Marca um achado. `Open` remove a marcação (volta ao padrão).
pub fn set(id: &str, status: FindingStatus) -> Result<PathBuf, String> {
    let id = id.to_ascii_lowercase();
    if !valid_id(&id) {
        return Err(format!(
            "ID inválido: use pelo menos {MIN_PREFIX} caracteres do ID mostrado em /detalhe."
        ));
    }
    let mut map = load();
    // Um prefixo novo substitui marcações mais curtas ou mais longas do mesmo achado.
    map.retain(|k, _| !(k.starts_with(&id) || id.starts_with(k.as_str())));
    if status != FindingStatus::Open {
        map.insert(id, status);
    }
    save(&map)
}

/// Aplica as marcações aos achados. Devolve quantos mudaram.
pub fn apply_with(scan: &mut Scan, map: &BTreeMap<String, FindingStatus>) -> usize {
    let mut changed = 0;
    for f in scan
        .findings
        .iter_mut()
        .chain(scan.checks.iter_mut().flat_map(|c| c.findings.iter_mut()))
    {
        if let Some((_, status)) = map.iter().find(|(k, _)| f.id.starts_with(k.as_str())) {
            if f.status != *status {
                f.status = *status;
                changed += 1;
            }
        }
    }
    if changed > 0 && scan.risk.is_some() {
        scan.risk = scanner_core::risk_for_scan(scan);
    }
    changed
}

pub fn apply(scan: &mut Scan) -> usize {
    apply_with(scan, &load())
}

#[cfg(test)]
mod tests {
    use super::*;
    use scanner_core::{Finding, ScanStatus, Severity};

    #[test]
    fn statuses_and_ids_are_validated() {
        assert_eq!(
            parse_status("falso-positivo"),
            Some(FindingStatus::FalsePositive)
        );
        assert_eq!(parse_status("Corrigido"), Some(FindingStatus::Fixed));
        assert_eq!(parse_status("talvez"), None);
        assert!(valid_id("a1b2c3d4"));
        assert!(!valid_id("a1b2c3"));
        assert!(!valid_id("../../etc"));
    }

    #[test]
    fn marking_a_false_positive_changes_status_and_risk() {
        let mut scan = Scan::new(scanner_core::ScanConfig {
            project_id: "p".into(),
            url: "https://site.example/".into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/".into(),
            max_requests: 5,
            max_redirects: 0,
            timeout_seconds: 5,
            discovery: true,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        });
        let f = Finding::at(
            "exposure.git-head",
            "https://site.example/.git/HEAD",
            "t",
            Severity::High,
            "e",
            "i",
            "r",
            "ref",
        );
        let prefix = f.id[..10].to_string();
        scan.findings.push(f);
        scan.status = ScanStatus::Completed;
        scan.checks.push(scanner_core::CheckResult {
            detector_id: "exposure.git-head".into(),
            detector_version: "1.0.0".into(),
            resource: "https://site.example/.git/HEAD".into(),
            status: scanner_core::CheckStatus::Finding,
            reason: String::new(),
            findings: vec![],
            not_applicable: false,
        });
        scan.risk = scanner_core::risk_for_scan(&scan);
        assert_eq!(scan.risk.as_ref().unwrap().score, 55);
        let map = BTreeMap::from([(prefix, FindingStatus::FalsePositive)]);
        assert_eq!(apply_with(&mut scan, &map), 1);
        assert_eq!(scan.findings[0].status, FindingStatus::FalsePositive);
        assert_eq!(scan.risk.as_ref().unwrap().score, 100);
    }
}
