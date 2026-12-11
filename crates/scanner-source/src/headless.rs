//! Gate pré-deploy sem interface: o mesmo pipeline do desktop (inspeção, OSV opcional,
//! conclusão), compartilhado por `qypher-check` e `qypher source`.
use crate::{advisories, engine, predeploy, report, SourceConfig, SourceScan};
use std::{
    collections::HashSet,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tokio_util::sync::CancellationToken;

const BASELINE_LIMIT: u64 = 16 * 1024 * 1024;

#[derive(Default)]
pub struct CheckOptions {
    pub path: PathBuf,
    /// Envia nomes/versões de pacotes ao OSV (nunca código).
    pub osv: bool,
    pub baseline: Option<PathBuf>,
    /// JSON nativo (caminhos relativos e nome do repositório), para comparação futura.
    pub output: Option<PathBuf>,
    /// SARIF com caminhos ocultados.
    pub sarif: Option<PathBuf>,
}

pub struct CheckOutcome {
    pub scan: SourceScan,
    pub gate: predeploy::PredeploySummary,
}

impl CheckOutcome {
    /// 0 = nenhum bloqueio na cobertura concluída, 2 = bloqueios altos, 3 = revisão/cobertura parcial.
    pub fn exit_code(&self) -> i32 {
        match self.gate.status {
            predeploy::GateStatus::NoBlockersObserved => 0,
            predeploy::GateStatus::Blocked => 2,
            predeploy::GateStatus::ReviewRequired => 3,
        }
    }
}

/// Grava um relatório novo. Nunca sobrescreve: o destino não pode existir.
pub fn save_new(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| {
            format!(
                "Não foi possível criar {}: escolha um destino gravável que ainda não exista.",
                path.display()
            )
        })?;
    file.write_all(data)
        .map_err(|_| "Falha ao gravar o relatório.".into())
}

fn regular_file(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.is_file() && metadata.file_attributes() & 0x400 == 0
    }
    #[cfg(not(windows))]
    {
        metadata.is_file() && !metadata.file_type().is_symlink()
    }
}

pub fn read_baseline(path: &Path) -> Result<SourceScan, String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| "Não foi possível inspecionar a linha de base.".to_string())?;
    if !regular_file(&metadata) || metadata.len() > BASELINE_LIMIT {
        return Err(
            "A linha de base deve ser um arquivo comum de até 16 MiB, sem links nem pontos de reparse."
                .into(),
        );
    }
    let file = std::fs::File::open(path)
        .map_err(|_| "Não foi possível abrir a linha de base.".to_string())?;
    if !regular_file(
        &file
            .metadata()
            .map_err(|_| "Não foi possível inspecionar a linha de base aberta.".to_string())?,
    ) {
        return Err("A linha de base não é um arquivo comum.".into());
    }
    let mut bytes = Vec::new();
    file.take(BASELINE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Não foi possível ler a linha de base.".to_string())?;
    if bytes.len() as u64 > BASELINE_LIMIT {
        return Err("A linha de base passa de 16 MiB.".into());
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| "Linha de base inválida (use o JSON nativo de uma análise anterior).".into())
}

/// Roda a análise local. `authorized` precisa vir de confirmação explícita da pessoa.
pub async fn run(
    options: &CheckOptions,
    authorized: bool,
    cancel: &CancellationToken,
    progress: &dyn Fn(&SourceScan),
) -> Result<CheckOutcome, String> {
    let root = engine::validate_root(&options.path)?;
    // Lida antes da análise: um caminho errado falha na hora, não depois de minutos.
    let baseline = options.baseline.as_deref().map(read_baseline).transpose()?;
    let config = SourceConfig {
        authorized,
        osv: options.osv,
        antivirus: false,
        ..SourceConfig::default()
    };
    let mut scan = SourceScan::new(
        root.file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "repository".into()),
        config,
    );
    let mut outcome = engine::inspect(&root, &mut scan, &|| cancel.is_cancelled(), progress);
    if outcome.is_ok() {
        outcome = advisories::run(&mut scan, cancel).await;
    }
    engine::finish(&mut scan, outcome);
    let gate = predeploy::evaluate(&scan, baseline.as_ref(), &HashSet::new())?;
    if let Some(path) = &options.output {
        save_new(
            path,
            &report::render(&scan, report::SourceReportFormat::Json, false)?,
        )?;
    }
    if let Some(path) = &options.sarif {
        save_new(
            path,
            &report::render(&scan, report::SourceReportFormat::Sarif, true)?,
        )?;
    }
    Ok(CheckOutcome { scan, gate })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_writer_never_overwrites_an_existing_file() {
        let path = std::env::temp_dir().join(format!("qypher-cli-report-{}", uuid::Uuid::new_v4()));
        save_new(&path, b"first").unwrap();
        assert!(save_new(&path, b"second").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        std::fs::remove_file(path).unwrap();
    }
}
