//! Histórico local de auditorias. Cada auditoria concluída vira um relatório JSON numa pasta
//! só do usuário (nada sai do computador), e a próxima auditoria do mesmo alvo é comparada
//! com ela automaticamente.
//!
//! Pasta: `QYPHER_HOME/historico` quando definido; senão `%APPDATA%\qypher\historico` no
//! Windows, `~/Library/Application Support/qypher/historico` no macOS e
//! `$XDG_DATA_HOME/qypher/historico` (ou `~/.local/share/...`) no Linux.
//! `QYPHER_NO_HISTORY=1` ou `--no-history` desligam a gravação.
use crate::commands;
use scanner_core::{Project, Scan, ScanStatus};
use scanner_source::headless;
use std::path::PathBuf;

/// Mais que isso e a listagem fica lenta; os mais antigos são ignorados (não apagados).
const MAX_ENTRIES: usize = 300;

pub struct Entry {
    pub path: PathBuf,
    pub project: Project,
    pub scan: Scan,
}

pub fn dir() -> Option<PathBuf> {
    let base = if let Some(home) = std::env::var_os("QYPHER_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(home)
    } else if cfg!(windows) {
        PathBuf::from(std::env::var_os("APPDATA")?).join("qypher")
    } else if cfg!(target_os = "macos") {
        PathBuf::from(std::env::var_os("HOME")?).join("Library/Application Support/qypher")
    } else if let Some(data) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(data).join("qypher")
    } else {
        PathBuf::from(std::env::var_os("HOME")?).join(".local/share/qypher")
    };
    Some(base.join("historico"))
}

/// Acrescenta a declaração de autorização ao registro local `autorizacoes.jsonl` (uma por
/// linha), para o dono ter o histórico de quais ativos declarou poder auditar, e quando.
/// Não libera nada: cada auditoria continua exigindo a declaração.
pub fn record_authorization(auth: &scanner_core::Authorization) -> Result<(), String> {
    use std::io::Write;
    let path = dir()
        .and_then(|d| d.parent().map(|p| p.join("autorizacoes.jsonl")))
        .ok_or("Pasta de dados indisponível.")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "Não foi possível criar a pasta de dados.")?;
    }
    let mut line = serde_json::to_vec(auth).map_err(|_| "Falha ao registrar a autorização.")?;
    line.push(b'\n');
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(&line))
        .map_err(|_| "Falha ao registrar a autorização.".into())
}

pub fn disabled_by_env() -> bool {
    std::env::var("QYPHER_NO_HISTORY").is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Grava a auditoria concluída. O relatório guarda o endereço (é local e serve para comparar
/// com a próxima), mas nunca corpos de resposta, cookies ou valores de segredos.
pub fn save(project: &Project, scan: &Scan) -> Result<PathBuf, String> {
    if scan.status != ScanStatus::Completed {
        return Err("Só auditorias concluídas entram no histórico.".into());
    }
    let folder = dir().ok_or("Pasta do histórico indisponível.")?;
    std::fs::create_dir_all(&folder)
        .map_err(|e| format!("Falha ao criar {}: {e}", folder.display()))?;
    let host: String = url::Url::parse(&scan.config.url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "alvo".into())
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stamp = chrono::DateTime::parse_from_rfc3339(&scan.started_at)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%Y%m%d-%H%M%S")
                .to_string()
        })
        .unwrap_or_else(|_| chrono::Local::now().format("%Y%m%d-%H%M%S").to_string());
    let id: String = scan
        .id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let path = folder.join(format!("{stamp}-{host}-{id}.json"));
    let report = scanner_report::build(project, scan, false);
    let bytes = scanner_report::json(&report)?;
    headless::save_new(&path, &bytes)?;
    Ok(path)
}

/// Auditorias salvas, da mais nova para a mais antiga. Arquivos ilegíveis são ignorados.
pub fn entries() -> Vec<Entry> {
    let Some(folder) = dir() else {
        return vec![];
    };
    let Ok(read) = std::fs::read_dir(&folder) else {
        return vec![];
    };
    let mut paths: Vec<PathBuf> = read
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    // O nome começa pela data, então a ordem do nome é a ordem do tempo.
    paths.sort();
    paths.reverse();
    paths
        .into_iter()
        .take(MAX_ENTRIES)
        .filter_map(|path| {
            let (project, scan, _) = commands::load_report(&path).ok()?;
            Some(Entry {
                path,
                project,
                scan,
            })
        })
        .collect()
}

/// Mesmo alvo e escopo: o que dá para comparar.
pub fn same_target(a: &Scan, b: &Scan) -> bool {
    a.config.url == b.config.url && a.config.path_prefix == b.config.path_prefix
}

/// A auditoria mais recente do mesmo alvo, anterior a `scan`.
pub fn previous(scan: &Scan) -> Option<Scan> {
    entries()
        .into_iter()
        .map(|e| e.scan)
        .find(|s| s.id != scan.id && same_target(s, scan) && s.started_at < scan.started_at)
}

/// Apaga todas as auditorias salvas e devolve quantas eram.
pub fn clear() -> Result<usize, String> {
    let Some(folder) = dir() else {
        return Ok(0);
    };
    let Ok(read) = std::fs::read_dir(&folder) else {
        return Ok(0);
    };
    let mut removed = 0;
    for entry in read.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|x| x == "json") {
            std::fs::remove_file(&path)
                .map_err(|e| format!("Falha ao apagar {}: {e}", path.display()))?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_lists_and_finds_the_previous_audit_of_the_same_target() {
        let home = std::env::temp_dir().join(format!("qypher-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        // SAFETY: teste isolado; nenhum outro teste lê QYPHER_HOME.
        unsafe { std::env::set_var("QYPHER_HOME", &home) };
        let config = |url: &str| scanner_core::ScanConfig {
            project_id: "p".into(),
            url: url.into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/".into(),
            max_requests: 5,
            max_redirects: 0,
            timeout_seconds: 5,
            discovery: false,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        };
        let project = Project {
            id: "p".into(),
            name: "a.com".into(),
            url: "https://a.com/".into(),
            created_at: "2026-12-01T10:00:00Z".into(),
        };
        let mut old = Scan::new(config("https://a.com/"));
        old.started_at = "2026-12-01T10:00:00Z".into();
        old.status = ScanStatus::Completed;
        let mut other = Scan::new(config("https://b.com/"));
        other.started_at = "2026-12-02T10:00:00Z".into();
        other.status = ScanStatus::Completed;
        let mut new = Scan::new(config("https://a.com/"));
        new.started_at = "2026-12-03T10:00:00Z".into();
        new.status = ScanStatus::Completed;
        for scan in [&old, &other] {
            save(&project, scan).unwrap();
        }
        assert_eq!(entries().len(), 2);
        assert_eq!(previous(&new).map(|s| s.id), Some(old.id.clone()));
        let mut running = Scan::new(config("https://a.com/"));
        running.status = ScanStatus::Running;
        assert!(save(&project, &running).is_err(), "só concluídas");
        assert_eq!(clear().unwrap(), 2);
        assert!(entries().is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }
}
