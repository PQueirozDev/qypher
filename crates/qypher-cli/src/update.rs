//! Aviso de versão nova e `qypher atualizar`.
//!
//! - Aviso: no máximo uma consulta por dia, só em terminal interativo, ao GitHub
//!   (`/releases/latest`, sem seguir o redirecionamento: só lê o nome da tag). Nada do
//!   computador ou das auditorias é enviado. `QYPHER_NO_UPDATE_CHECK=1` desliga.
//! - Atualização: baixa o executável da release e o `.sha256` publicado junto, confere,
//!   testa o arquivo novo (`version`) e só então troca o atual.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

const REPO: &str = "https://github.com/PQueirozDev/qypher/releases";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const MAX_BINARY: usize = 150 * 1024 * 1024;
const CHECK_EVERY_HOURS: i64 = 24;

fn parse(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.trim().trim_start_matches(['v', 'V']).split('.');
    let out = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(out)
}

/// `latest` é mais nova que a versão em execução?
pub fn is_newer(latest: &str) -> bool {
    matches!((parse(latest), parse(CURRENT)), (Some(l), Some(c)) if l > c)
}

fn asset() -> Option<&'static str> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Some("qypher-windows-x64.exe")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("qypher-linux-x64")
    } else if cfg!(target_os = "macos") {
        Some("qypher-macos-universal")
    } else {
        None
    }
}

fn client(timeout: Duration, follow: bool) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(concat!("qypher/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .redirect(if follow {
            reqwest::redirect::Policy::limited(10)
        } else {
            reqwest::redirect::Policy::none()
        })
        .build()
        .map_err(|_| "Falha ao preparar a conexão.".into())
}

/// Tag da última release publicada (rascunhos e pré-lançamentos não contam).
pub async fn latest(timeout: Duration) -> Result<String, String> {
    let response = client(timeout, false)?
        .get(format!("{REPO}/latest"))
        .send()
        .await
        .map_err(|_| "Não deu para consultar o GitHub. Verifique a conexão.".to_string())?;
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    tag_from_location(location).ok_or_else(|| "Nenhuma versão publicada encontrada.".into())
}

fn tag_from_location(location: &str) -> Option<String> {
    let tag = location.rsplit_once("/tag/")?.1.trim_end_matches('/');
    parse(tag).map(|(a, b, c)| format!("{a}.{b}.{c}"))
}

// ---------------------------------------------------------------- aviso diário

fn cache_path() -> Option<PathBuf> {
    Some(crate::history::dir()?.parent()?.join("atualizacao.json"))
}

fn enabled() -> bool {
    let off = std::env::var("QYPHER_NO_UPDATE_CHECK").is_ok_and(|v| !v.is_empty() && v != "0");
    !off && crate::term::Stream::Err.is_terminal()
}

fn read_cache() -> Option<(chrono::DateTime<chrono::Utc>, String)> {
    let bytes = std::fs::read(cache_path()?).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let at = chrono::DateTime::parse_from_rfc3339(v.get("checkedAt")?.as_str()?).ok()?;
    let latest = v.get("latest")?.as_str()?.to_string();
    parse(&latest)?;
    Some((at.with_timezone(&chrono::Utc), latest))
}

fn write_cache(latest: &str) {
    let Some(path) = cache_path() else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let body = serde_json::json!({
        "checkedAt": chrono::Utc::now().to_rfc3339(),
        "latest": latest,
    });
    let _ = std::fs::write(path, body.to_string());
}

/// Texto do aviso, se a última consulta encontrou versão mais nova.
pub fn notice() -> Option<String> {
    if !enabled() {
        return None;
    }
    let (_, latest) = read_cache()?;
    is_newer(&latest).then(|| {
        format!("Nova versão do qypher: {CURRENT} → {latest}. Atualize com: qypher atualizar")
    })
}

/// Consulta o GitHub em segundo plano se a última consulta tem mais de um dia.
pub fn refresh_in_background() -> Option<tokio::task::JoinHandle<()>> {
    if !enabled() {
        return None;
    }
    let fresh = read_cache().is_some_and(|(at, _)| {
        chrono::Utc::now().signed_duration_since(at) < chrono::Duration::hours(CHECK_EVERY_HOURS)
    });
    if fresh {
        return None;
    }
    Some(tokio::spawn(async {
        if let Ok(tag) = latest(Duration::from_secs(4)).await {
            write_cache(&tag);
        }
    }))
}

/// Apaga o executável antigo deixado pela última atualização no Windows.
pub fn cleanup() {
    if let Some(old) = std::env::current_exe().ok().and_then(|e| old_path(&e)) {
        let _ = std::fs::remove_file(old);
    }
}

fn old_path(exe: &Path) -> Option<PathBuf> {
    cfg!(windows).then(|| exe.with_file_name("qypher.old.exe"))
}

// ---------------------------------------------------------------- atualização

async fn download(url: &str) -> Result<Vec<u8>, String> {
    let failed = || format!("Falha ao baixar {url}.");
    let mut response = client(Duration::from_secs(300), true)?
        .get(url)
        .send()
        .await
        .map_err(|_| failed())?;
    if !response.status().is_success() {
        return Err(format!(
            "Falha ao baixar {url} (HTTP {}).",
            response.status().as_u16()
        ));
    }
    if response
        .content_length()
        .is_some_and(|n| n as usize > MAX_BINARY)
    {
        return Err("Arquivo da release maior que o esperado. Nada foi alterado.".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| failed())? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BINARY {
            return Err("Arquivo da release maior que o esperado. Nada foi alterado.".into());
        }
    }
    Ok(body)
}

fn expected_hash(text: &str) -> Option<String> {
    let hash = text.split_whitespace().next()?.to_ascii_lowercase();
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hash)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Troca o executável em uso pelo novo. No Windows o arquivo aberto pode ser renomeado,
/// mas não sobrescrito: o atual vira `qypher.old.exe` e é apagado na próxima execução.
fn replace(exe: &Path, new: &Path) -> std::io::Result<()> {
    match old_path(exe) {
        Some(old) => {
            let _ = std::fs::remove_file(&old);
            std::fs::rename(exe, &old)?;
            if let Err(e) = std::fs::rename(new, exe) {
                let _ = std::fs::rename(&old, exe);
                return Err(e);
            }
            Ok(())
        }
        None => std::fs::rename(new, exe),
    }
}

pub async fn run(check_only: bool) -> Result<i32, String> {
    install(check_only).await.map(|_| 0)
}

/// Atualiza se houver versão nova. Devolve o caminho do executável trocado quando a
/// troca aconteceu, para a sessão interativa reabrir já na versão nova.
pub async fn install(check_only: bool) -> Result<Option<PathBuf>, String> {
    println!("Versão instalada: {CURRENT}");
    let tag = latest(Duration::from_secs(15)).await?;
    write_cache(&tag);
    if !is_newer(&tag) {
        println!("Você já está na versão mais recente.");
        return Ok(None);
    }
    println!("Versão nova disponível: {tag}");
    if check_only {
        println!("Para atualizar: qypher atualizar");
        return Ok(None);
    }
    let asset =
        asset().ok_or("Não há executável pronto para este sistema; compile a partir do código.")?;
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|_| "Não deu para localizar o executável em uso.")?;
    let base = format!("{REPO}/download/v{tag}/{asset}");
    print!("Baixando {asset}… ");
    let _ = std::io::stdout().flush();
    let binary = download(&base).await?;
    let checksum = download(&format!("{base}.sha256")).await?;
    println!("ok");
    let expected = expected_hash(&String::from_utf8_lossy(&checksum))
        .ok_or("O arquivo .sha256 da release é inválido. Nada foi alterado.")?;
    let actual = sha256_hex(&binary);
    if expected != actual {
        return Err(format!(
            "O SHA-256 não confere (esperado {expected}, recebido {actual}). Nada foi alterado."
        ));
    }
    println!("SHA-256 conferido: {actual}");

    let dir = exe.parent().ok_or("Pasta do executável inválida.")?;
    let new = dir.join(if cfg!(windows) {
        "qypher.new.exe"
    } else {
        "qypher.new"
    });
    let denied = || {
        format!(
            "Sem permissão para gravar em {}. Rode o instalador de novo ou atualize com permissão de escrita nessa pasta.",
            dir.display()
        )
    };
    std::fs::write(&new, &binary).map_err(|_| denied())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755));
    }
    // O arquivo novo precisa rodar e dizer a versão certa antes de tomar o lugar do atual.
    let works = std::process::Command::new(&new)
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains(&tag));
    if !works {
        let _ = std::fs::remove_file(&new);
        return Err("A versão baixada não respondeu ao teste. Nada foi alterado.".into());
    }
    if replace(&exe, &new).is_err() {
        let _ = std::fs::remove_file(&new);
        return Err(denied());
    }
    println!("Atualizado: {CURRENT} → {tag}. Novidades: {REPO}/tag/v{tag}");
    Ok(Some(exe))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_numerically() {
        assert_eq!(parse("v0.1.10"), Some((0, 1, 10)));
        assert!(parse("0.1").is_none());
        assert!(parse("0.1.8-beta").is_none());
        assert!(is_newer("999.0.0"));
        assert!(!is_newer("0.0.1"));
        assert!(!is_newer(CURRENT));
        assert!(!is_newer("lixo"));
    }

    #[test]
    fn tag_is_read_from_the_redirect() {
        assert_eq!(
            tag_from_location("https://github.com/PQueirozDev/qypher/releases/tag/v0.1.9"),
            Some("0.1.9".into())
        );
        assert_eq!(
            tag_from_location("https://github.com/PQueirozDev/qypher/releases"),
            None
        );
        assert_eq!(
            tag_from_location("/releases/tag/v1.2.3/"),
            Some("1.2.3".into())
        );
    }

    #[test]
    fn replace_swaps_the_file_and_keeps_the_old_one_aside() {
        let dir = std::env::temp_dir().join(format!("qypher-update-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(if cfg!(windows) {
            "qypher.exe"
        } else {
            "qypher"
        });
        let new = dir.join("qypher.new");
        std::fs::write(&exe, b"velho").unwrap();
        std::fs::write(&new, b"novo").unwrap();
        replace(&exe, &new).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"novo");
        assert!(!new.exists());
        if let Some(old) = old_path(&exe) {
            assert_eq!(std::fs::read(old).unwrap(), b"velho");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checksum_file_is_validated() {
        let h = "a".repeat(64);
        assert_eq!(expected_hash(&format!("{h}  qypher.exe\n")), Some(h));
        assert!(expected_hash("abc qypher.exe").is_none());
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
