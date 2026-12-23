//! PDF para o cliente: gera a partir de uma auditoria concluída e lembra a assinatura (nome,
//! empresa, contato) que sai nele. A assinatura fica só neste computador, em
//! `assinatura.txt` na pasta de dados.
use crate::{history, repl, ui};
use scanner_core::{clean, Project, Scan, ScanStatus};
use scanner_source::headless;
use std::path::{Path, PathBuf};

const MAX_SIGNATURE: usize = 120;

fn signature_path() -> Option<PathBuf> {
    Some(history::dir()?.parent()?.join("assinatura.txt"))
}

fn tidy(text: &str) -> Option<String> {
    let text = clean(text.trim(), MAX_SIGNATURE);
    (!text.is_empty()).then_some(text)
}

pub fn signature() -> Option<String> {
    std::fs::read_to_string(signature_path()?)
        .ok()
        .and_then(|t| tidy(&t))
}

fn remember(name: &str) -> Result<(), String> {
    let path = signature_path().ok_or("Pasta de dados indisponível.")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "Não foi possível criar a pasta de dados.")?;
    }
    std::fs::write(path, name).map_err(|_| "Falha ao guardar a assinatura.".into())
}

/// Grava o PDF em `path`, sem sobrescrever. `by` vale só para este arquivo; sem ele, usa a
/// assinatura guardada.
pub fn save(project: &Project, scan: &Scan, path: &Path, by: Option<&str>) -> Result<(), String> {
    let by = by.and_then(tidy).or_else(signature);
    let bytes = scanner_report::client_pdf(project, scan, by.as_deref())?;
    headless::save_new(path, &bytes)?;
    *repl::LAST_REPORT.lock().unwrap() = Some(path.to_path_buf());
    Ok(())
}

/// Nome novo na pasta atual: `auditoria-site.com-20261210-1940.pdf`.
pub fn fresh_path(scan: &Scan) -> PathBuf {
    let host = url::Url::parse(&scan.config.url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "site".into());
    repl::fresh_file("auditoria", &host, "pdf")
}

/// Pergunta a assinatura (Enter mantém a guardada) e gera o PDF num arquivo novo.
pub fn ask_and_save(
    project: &Project,
    scan: &Scan,
    path: Option<PathBuf>,
    by: Option<&str>,
) -> Result<PathBuf, String> {
    // Falha antes de perguntar qualquer coisa.
    if scan.status != ScanStatus::Completed {
        return Err("O PDF para o cliente só sai de uma auditoria concluída.".into());
    }
    let path = path.unwrap_or_else(|| fresh_path(scan));
    crate::ensure_absent(&path)?;
    if by.is_none() {
        let question = match signature() {
            Some(current) => format!("Assinar como (Enter mantém \"{current}\"):"),
            None => "Seu nome, empresa ou contato para o PDF (Enter deixa sem):".into(),
        };
        if let Some(name) = ui::ask(&question).as_deref().and_then(tidy) {
            // Não conseguir lembrar não impede este PDF.
            let _ = remember(&name);
            save(project, scan, &path, Some(&name))?;
            return Ok(path);
        }
    }
    save(project, scan, &path, by)?;
    Ok(path)
}

/// Caminho completo, para a pessoa achar o arquivo.
pub fn shown(path: &Path) -> String {
    std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}
