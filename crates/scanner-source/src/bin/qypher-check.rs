//! Headless local pre-deploy check using the same scanner as the desktop.
//! Same pipeline as `qypher source` (crates/qypher-cli); kept for existing CI workflows.
use scanner_source::headless;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

const HELP: &str = "Qypher pre-deploy security check\n\nUsage: qypher-check --path DIRECTORY --authorized [--allow-osv] [--baseline FILE] [--output FILE] [--sarif FILE]\n\nRead-only static analysis. Never runs repository code, installs packages or changes project files.\n--authorized confirms permission for this local directory.\n--allow-osv explicitly allows sending package names/ecosystems/versions to OSV (no source code).\n--baseline reads a previous native JSON snapshot from the same local directory identity.\n--output saves native JSON for local comparison; --sarif saves a redacted SARIF report.\nOutput files must not already exist. Native JSON includes relative paths and the repository name.\nExit codes: 0=no blockers observed in completed coverage, 2=high-severity blockers, 3=review/incomplete coverage, 1=error.\nNo result guarantees security or publishes/deploys the project. Ctrl+C stops the process; no approval is printed before completion.";

#[derive(Default)]
struct Args {
    path: Option<PathBuf>,
    authorized: bool,
    osv: bool,
    baseline: Option<PathBuf>,
    output: Option<PathBuf>,
    sarif: Option<PathBuf>,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Option<Args>, String> {
    let mut args = args.peekable();
    let mut parsed = Args::default();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--help" | "-h" => return Ok(None),
            "--authorized" => parsed.authorized = true,
            "--allow-osv" => parsed.osv = true,
            "--path" | "--baseline" | "--output" | "--sarif" => {
                let value = args
                    .next()
                    .filter(|value| !value.starts_with("--"))
                    .ok_or("Missing file/directory argument.")?;
                let destination = match flag.as_str() {
                    "--path" => &mut parsed.path,
                    "--baseline" => &mut parsed.baseline,
                    "--output" => &mut parsed.output,
                    _ => &mut parsed.sarif,
                };
                if destination.is_some() {
                    return Err("Repeated file/directory option.".into());
                }
                *destination = Some(PathBuf::from(value));
            }
            _ => return Err("Unknown option. Use --help.".into()),
        }
    }
    if parsed.path.is_none() || !parsed.authorized {
        return Err("A local --path and explicit --authorized are required.".into());
    }
    Ok(Some(parsed))
}

async fn execute(args: Args) -> Result<i32, String> {
    let options = headless::CheckOptions {
        path: args.path.ok_or("Missing directory.")?,
        osv: args.osv,
        baseline: args.baseline,
        output: args.output,
        sarif: args.sarif,
    };
    let outcome = headless::run(
        &options,
        args.authorized,
        &CancellationToken::new(),
        &|_| {},
    )
    .await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&outcome.gate)
            .map_err(|_| "Cannot serialize gate.".to_string())?
    );
    Ok(outcome.exit_code())
}

#[tokio::main]
async fn main() {
    let code = match parse(std::env::args().skip(1)) {
        Ok(None) => {
            println!("{HELP}");
            0
        }
        Ok(Some(args)) => match execute(args).await {
            Ok(code) => code,
            Err(error) => {
                eprintln!("Qypher: {error}");
                1
            }
        },
        Err(error) => {
            eprintln!("Qypher: {error}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_authorization_and_rejects_ambiguous_options() {
        let parse_args = |values: &[&str]| parse(values.iter().map(|value| value.to_string()));
        assert!(parse_args(&["--path", "."]).is_err());
        assert!(parse_args(&["--authorized", "--path", ".", "--path", "."]).is_err());
        assert!(parse_args(&["--authorized", "--path", ".", "--execute"]).is_err());
        assert!(parse_args(&["--authorized", "--path", "."])
            .unwrap()
            .is_some());
    }
}
