//! `qypher`: o Qypher inteiro pelo terminal. Mesmo motor, mesma política de escopo e de rede
//! do app desktop; não abre o banco do desktop (só gera arquivos), então pode rodar em CI e
//! ao mesmo tempo que o app.
mod args;
mod art;
mod client;
mod commands;
mod completion;
mod history;
mod prompt;
mod repl;
mod term;
mod triage;
mod ui;
mod update;

use args::{Command, FailOn, RedeArgs, ScanArgs, SourceArgs};
use scanner_core::presets::{self, ScanMode, ScanOptions};
use scanner_core::{parse_target, Project, Scan, ScanStatus, ENGINE_VERSION};
use scanner_http::ScanCancellation;
use scanner_source::headless;
use std::{
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};
use url::Url;

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_FINDINGS: i32 = 2;
const EXIT_CANCELLED: i32 = 130;

/// Dentro da sessão interativa, o segundo Ctrl+C não encerra o programa.
static INTERACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Aceita `site.com` (assume https), recusa outros esquemas, credenciais, query e fragmento.
fn normalize_target(input: &str) -> Result<Url, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Informe o endereço do site.".into());
    }
    let lower = text.to_ascii_lowercase();
    let with_scheme = if lower.starts_with("http://") || lower.starts_with("https://") {
        text.to_string()
    } else if text.contains("://") {
        return Err("Use um link HTTP ou HTTPS.".into());
    } else {
        format!("https://{text}")
    };
    parse_target(&with_scheme).map_err(|e| e.to_string())
}

/// Cancela no primeiro Ctrl+C; no segundo, encerra na hora (fora da sessão interativa).
/// A tarefa precisa ser abortada quando o comando termina, senão vale para o próximo.
fn watch_ctrl_c(cancel: ScanCancellation, quiet: bool) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let interactive = INTERACTIVE.load(std::sync::atomic::Ordering::SeqCst);
            if !quiet {
                if interactive {
                    eprintln!("\nCancelando… nenhuma nova requisição será iniciada.");
                } else {
                    eprintln!("\nCancelando… nenhuma nova requisição será iniciada. (Ctrl+C de novo encerra na hora)");
                }
            }
            cancel.cancel();
            if !interactive && tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(EXIT_CANCELLED);
            }
        }
    })
}

/// Aborta o vigia do Ctrl+C ao sair do escopo.
struct Watch(tokio::task::JoinHandle<()>);

impl Drop for Watch {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn ensure_absent(path: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "{} já existe; relatórios nunca sobrescrevem arquivos.",
            path.display()
        ));
    }
    Ok(())
}

/// Pede (ou aceita pela opção) a declaração de autorização e devolve como foi dada.
fn authorize(flag: bool, scope: &str) -> Result<&'static str, String> {
    if flag {
        Ok("flag")
    } else if ui::confirm(&format!("Você tem autorização para auditar {scope}?")) {
        Ok("prompt")
    } else {
        Err(format!(
            "Auditoria não autorizada. Rode de novo com --authorized se você pode auditar {scope}."
        ))
    }
}

fn fails(scan: &Scan, level: FailOn) -> bool {
    let min = match level {
        FailOn::High => 4,
        FailOn::Medium => 3,
        FailOn::Low => 2,
        FailOn::None => return false,
    };
    scan.findings.iter().any(|f| ui::rank(&f.severity) >= min)
}

async fn scan(args: ScanArgs) -> Result<i32, String> {
    let target = normalize_target(&args.url)?;
    let host = target.host_str().unwrap_or_default().to_string();
    if presets::is_private_host(&host) && !args.private {
        return Err(format!(
            "{host} é um endereço de rede local. Use --private se ele é seu e você quer auditá-lo."
        ));
    }
    for path in [&args.html, &args.pdf, &args.sarif, &args.client]
        .into_iter()
        .flatten()
    {
        ensure_absent(path)?;
    }
    if let Some(json) = args.json.as_deref().filter(|j| *j != "-") {
        ensure_absent(Path::new(json))?;
    }
    let mode = if args.deep {
        ScanMode::Deep
    } else {
        ScanMode::Quick
    };
    let project_id = uuid::Uuid::new_v4().to_string();
    let mut config = presets::build_scan_config(
        ScanOptions {
            project_id: &project_id,
            target: &target,
            mode,
            whole_site: true,
            active_checks: args.active,
            allow_private: args.private,
        },
        false,
    );
    config.external_hosts = args.allow_hosts.clone();
    config.allow_osv = args.allow_osv;
    if let Some(prefix) = &args.path {
        config.path_prefix = prefix.clone();
    }
    if let Some(n) = args.max_requests {
        config.max_requests = n;
    }
    if let Some(t) = args.timeout {
        config.timeout_seconds = t;
    }
    let origin = target.origin().ascii_serialization();
    let scope = commands::scope_label(&config);
    let method = authorize(args.authorized, &scope)?;
    config.authorized = true;
    config.authorization = Some(scanner_core::Authorization {
        declared_at: chrono::Utc::now().to_rfc3339(),
        method: method.into(),
        scope: scope.clone(),
        external_hosts: config.external_hosts.clone(),
    });
    if !args.no_history
        && !history::disabled_by_env()
        && (INTERACTIVE.load(std::sync::atomic::Ordering::SeqCst)
            || term::Stream::Err.is_terminal())
    {
        if let Some(auth) = &config.authorization {
            // Registro local; falhar aqui não impede a auditoria.
            let _ = history::record_authorization(auth);
        }
    }
    // Falha cedo (limites, prefixo, URL fora do prefixo) antes de qualquer requisição.
    config.validate().map_err(|e| e.to_string())?;
    let project = Project {
        id: project_id,
        name: host,
        url: format!("{origin}{}", config.path_prefix),
        created_at: chrono::Utc::now().to_rfc3339(),
    };

    let mode_label = commands::mode_label(&config);
    if !args.quiet && term::Stream::Err.is_terminal() {
        let style = ui::Style::for_stream(term::Stream::Err);
        let mut rows = vec![
            ("alvo", scope.clone()),
            ("modo", mode_label.to_string()),
            (
                "limite",
                format!(
                    "{} requisições {} Ctrl+C cancela",
                    config.max_requests, style.icons.bullet
                ),
            ),
        ];
        if !config.external_hosts.is_empty() {
            rows.push(("back-ends", config.external_hosts.join(", ")));
        }
        eprint!("{}", ui::header(&style, ENGINE_VERSION, &rows));
    }

    let cancel = ScanCancellation::new();
    let _watch = Watch(watch_ctrl_c(cancel.clone(), args.quiet));
    let progress = Arc::new(Mutex::new(ui::Progress::new(args.quiet)));
    let started = Instant::now();
    let initial = Scan::new(config);
    let fallback = initial.clone();
    let worker_progress = progress.clone();
    // Tarefa separada: um pânico no motor vira falha registrada, como no desktop.
    let worker = tokio::spawn(scanner_http::run(initial, cancel, move |s| {
        if let Ok(mut p) = worker_progress.lock() {
            p.update(s);
        }
    }));
    // Relógio do indicador: gira o símbolo e conta o tempo entre uma resposta e outra.
    let ticker_progress = progress.clone();
    let ticker = Watch(tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_millis(120));
        loop {
            every.tick().await;
            if let Ok(mut p) = ticker_progress.lock() {
                p.tick();
            }
        }
    }));
    let mut result = worker.await.unwrap_or_else(|_| {
        let mut s = fallback;
        s.mark_crashed();
        s
    });
    // Marcações de triagem do dono (falso positivo, confirmado, corrigido).
    triage::apply(&mut result);
    drop(ticker);
    if let Ok(mut p) = progress.lock() {
        p.clear();
    }
    let elapsed = started.elapsed();

    let report = scanner_report::build(&project, &result, !args.no_redact);
    let mut stdout_json = false;
    let mut reports = vec![];
    if let Some(json) = &args.json {
        let bytes = scanner_report::json(&report)?;
        if json == "-" {
            stdout_json = true;
            write_stdout_json(&bytes)?;
        } else {
            headless::save_new(Path::new(json), &bytes)?;
            reports.push(json.clone());
        }
    }
    if let Some(path) = &args.html {
        headless::save_new(path, &scanner_report::html(&report))?;
        reports.push(path.display().to_string());
        *repl::LAST_REPORT.lock().unwrap() = Some(path.clone());
    }
    if let Some(path) = &args.pdf {
        headless::save_new(path, &scanner_report::pdf(&report)?)?;
        reports.push(path.display().to_string());
    }
    if let Some(path) = &args.sarif {
        headless::save_new(path, &scanner_report::sarif(&report)?)?;
        reports.push(path.display().to_string());
    }
    if let Some(path) = &args.client {
        if result.status == ScanStatus::Completed {
            client::save(&project, &result, path, args.by.as_deref())?;
            reports.push(path.display().to_string());
        } else {
            eprintln!(
                "qypher: a auditoria não terminou, então o PDF para o cliente não foi gerado."
            );
        }
    }
    *repl::LAST.lock().unwrap() = Some(repl::Last {
        project: project.clone(),
        scan: result.clone(),
        redacted: !args.no_redact,
    });
    // Histórico local: só para quem está no terminal (CI não acumula arquivos) e só para
    // auditorias concluídas. A comparação vem antes de gravar a atual.
    let keep = !args.no_history
        && !history::disabled_by_env()
        && (INTERACTIVE.load(std::sync::atomic::Ordering::SeqCst)
            || term::Stream::Err.is_terminal())
        && result.status == ScanStatus::Completed;
    let mut since = None;
    if keep {
        if let Some(previous) = history::previous(&result) {
            let mut before = previous.clone();
            before.config.project_id = result.config.project_id.clone();
            if let Ok(c) = scanner_core::compare::compare(&before, &result) {
                since = Some(ui::Since {
                    when: commands::when(&previous.started_at),
                    new: c.new.len(),
                    resolved: c.resolved.len(),
                    score: previous
                        .risk
                        .as_ref()
                        .zip(result.risk.as_ref())
                        .map(|(a, b)| (a.score, b.score)),
                });
            }
        }
        if let Err(e) = history::save(&project, &result) {
            eprintln!("qypher: não foi possível salvar no histórico ({e}).");
        }
    }
    if !args.quiet {
        let tips = tips(&args, &result);
        let context = ui::SummaryContext {
            scope: &scope,
            mode: mode_label,
            elapsed: Some(elapsed),
            reports: &reports,
            tips: &tips,
            since: since.as_ref(),
        };
        // Com o JSON no stdout, o resumo vai para o stderr para não corromper o JSON, e só se
        // o stderr for o terminal: redirecionado (`2>$null`), ninguém o lê, e no Windows
        // PowerShell 5.1 cada linha no stderr vira erro (NativeCommandError).
        if stdout_json {
            if term::Stream::Err.is_terminal() {
                let style = ui::Style::for_stream(term::Stream::Err);
                eprint!("{}", ui::summary_with(&style, &result, &context));
            }
        } else {
            let style = ui::Style::for_stream(term::Stream::Out);
            print!("{}", ui::summary_with(&style, &result, &context));
        }
    }
    // Pergunta só num terminal; fora dele, `--cliente` gera sem perguntar.
    if args.offer_client
        && args.client.is_none()
        && !args.quiet
        && !stdout_json
        && result.status == ScanStatus::Completed
        && ui::confirm("Gerar o PDF para enviar ao cliente?")
    {
        match client::ask_and_save(&project, &result, None, args.by.as_deref()) {
            Ok(path) => eprintln!("PDF do cliente salvo em {}", client::shown(&path)),
            Err(e) => eprintln!("qypher: {e}"),
        }
    }
    Ok(match result.status {
        ScanStatus::Cancelled => EXIT_CANCELLED,
        ScanStatus::Completed if fails(&result, args.fail_on.unwrap_or(FailOn::High)) => {
            EXIT_FINDINGS
        }
        ScanStatus::Completed => EXIT_OK,
        ScanStatus::Failed | ScanStatus::Interrupted | ScanStatus::Running => EXIT_ERROR,
    })
}

/// Sugestões de próximo passo para o resumo (o terminal mostra no máximo duas).
fn tips(args: &ScanArgs, scan: &Scan) -> Vec<String> {
    // Na sessão interativa, as dicas falam a língua dela (comandos com /).
    let interactive = INTERACTIVE.load(std::sync::atomic::Ordering::SeqCst);
    let mut tips = vec![];
    if let Some(host) = scan
        .findings
        .iter()
        .filter(|f| f.detector_id.ends_with("-detected") && f.detector_id.starts_with("backend."))
        .find_map(|f| {
            f.location
                .split("://")
                .nth(1)
                .map(|h| h.trim_end_matches('/').to_string())
        })
    {
        let site = &scan.config.url;
        tips.push(if interactive {
            format!("Back-end detectado. Se o projeto for seu, teste as regras de leitura: /profunda {site} --allow-host {host}")
        } else {
            format!("Back-end detectado. Se o projeto for seu, teste as regras de leitura: --allow-host {host}")
        });
    }
    if !args.deep {
        tips.push(if interactive {
            format!(
                "Varredura rápida. Para a auditoria completa: /auditar {}",
                scan.config.url
            )
        } else {
            format!(
                "Varredura rápida. Para a auditoria completa: qypher auditar {}",
                scan.config.url
            )
        });
    }
    if !scan.findings.is_empty() && args.html.is_none() {
        tips.push(if interactive {
            "/detalhe <n> explica um achado · /prompt claude copia a correção para o seu assistente"
                .into()
        } else {
            "Relatório completo, com explicações: --html relatorio.html".into()
        });
    }
    if args.deep && !scan.findings.is_empty() {
        tips.push(if interactive {
            "/triagem <n> falso-positivo marca um alarme falso · /inventario lista páginas, APIs e tecnologias".into()
        } else {
            "Alarme falso? qypher triagem <ID> falso-positivo tira o achado das contagens".into()
        });
    }
    if let Some(json) = args.json.as_deref().filter(|j| *j != "-") {
        tips.push(format!(
            "Depois de corrigir, audite de novo com --json e compare: qypher diff {json} novo.json"
        ));
    }
    tips
}

async fn source(args: SourceArgs) -> Result<i32, String> {
    for path in [&args.json, &args.sarif].into_iter().flatten() {
        ensure_absent(path)?;
    }
    authorize(args.authorized, &format!("a pasta {}", args.path.display()))?;
    let cancel = ScanCancellation::new();
    let _watch = Watch(watch_ctrl_c(cancel.clone(), args.quiet));
    if !args.quiet {
        let style = ui::Style::for_stream(term::Stream::Err);
        eprintln!(
            "{} Analisando {} {}",
            style.cyan(style.icons.logo),
            style.bold(&args.path.display().to_string()),
            style.dim("(somente leitura)…")
        );
    }
    let options = headless::CheckOptions {
        path: args.path,
        osv: args.osv,
        baseline: args.baseline,
        output: args.json,
        sarif: args.sarif,
    };
    let outcome = headless::run(&options, true, &cancel, &|_| {}).await?;
    if cancel.is_cancelled() {
        return Ok(EXIT_CANCELLED);
    }
    if !args.quiet {
        let gate = serde_json::to_vec_pretty(&outcome.gate)
            .map_err(|_| "Falha ao serializar o resultado.")?;
        write_stdout_json(&gate)?;
    }
    Ok(outcome.exit_code())
}

/// Inventário da rede local: descobre, identifica e lê os riscos dos aparelhos. Não altera a
/// rede. Só roda na faixa privada; a autorização é pedida como nas auditorias.
async fn rede(args: RedeArgs) -> Result<i32, String> {
    if let Some(json) = args.json.as_deref().filter(|j| *j != "-") {
        ensure_absent(Path::new(json))?;
    }
    authorize(args.authorized, "esta rede local")?;

    let to_terminal = term::Stream::Out.is_terminal();
    if !args.quiet && term::Stream::Err.is_terminal() {
        let style = ui::Style::for_stream(term::Stream::Err);
        eprintln!(
            "{} Inventariando a rede local {}",
            style.cyan(style.icons.logo),
            style.dim("(varredura TCP, sem admin, não altera nada)…")
        );
    }

    let result = scanner_net::scan(&scanner_net::ScanOptions::default())
        .await
        .map_err(|e| e.to_string())?;

    let mut stdout_json = false;
    if let Some(json) = &args.json {
        let bytes = serde_json::to_vec_pretty(&result)
            .map_err(|_| "Falha ao serializar o inventário.".to_string())?;
        if json == "-" {
            stdout_json = true;
            write_stdout_json(&bytes)?;
        } else {
            headless::save_new(Path::new(json), &bytes)?;
            if !args.quiet && to_terminal {
                let style = ui::Style::for_stream(term::Stream::Out);
                print!("{}", render_network(&style, &result));
                println!("{} Inventário salvo em {json}", style.icons.ok);
            }
        }
    }
    if args.json.is_none() && !args.quiet {
        let style = ui::Style::for_stream(term::Stream::Out);
        print!("{}", render_network(&style, &result));
    } else if stdout_json && !args.quiet && term::Stream::Err.is_terminal() {
        let style = ui::Style::for_stream(term::Stream::Err);
        eprint!("{}", render_network(&style, &result));
    }
    Ok(EXIT_OK)
}

/// Monta o texto do inventário: roteador primeiro, depois os demais por endereço.
fn render_network(style: &ui::Style, scan: &scanner_net::NetworkScan) -> String {
    use std::fmt::Write;
    let icons = style.icons;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\n{} Rede {} {} {} aparelho(s)",
        style.cyan(icons.logo),
        style.bold(&scan.subnet),
        icons.bullet,
        scan.devices.len()
    );
    let _ = writeln!(
        out,
        "{}\n",
        style.dim(&format!(
            "este computador: {} {} varredura em {}",
            scan.local_ip,
            icons.bullet,
            ui::seconds(scan.elapsed)
        ))
    );

    let mut devices: Vec<&scanner_net::Device> = scan.devices.iter().collect();
    devices.sort_by_key(|d| (!d.is_gateway, d.ip.octets()));

    let (mut high, mut medium) = (0usize, 0usize);
    for d in &devices {
        // O tipo já diz "roteador" no gateway; a etiqueta só marca o próprio computador.
        let tag = if d.is_self {
            style.dim(" (este computador)")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{} {}  {}{}",
            style.cyan(icons.bullet),
            style.bold(&d.ip.to_string()),
            d.kind.label(),
            tag
        );
        let mac = d.mac.as_deref().unwrap_or("MAC desconhecido");
        let vendor = match d.vendor.as_deref() {
            Some(v) => v.to_string(),
            None if d.mac.as_deref().is_some_and(scanner_net::is_random_mac) => {
                "MAC administrado localmente (provável aleatório de privacidade)".to_string()
            }
            None => "fabricante não identificado".to_string(),
        };
        let _ = writeln!(out, "    {} {mac} {} {vendor}", icons.item, icons.bullet);
        if !d.ports.is_empty() {
            let names: Vec<String> = d
                .ports
                .iter()
                .map(|p| format!("{} ({})", p.port, p.name))
                .collect();
            let _ = writeln!(out, "    {} portas: {}", icons.item, names.join(", "));
        }
        for r in &d.risks {
            let marked = match r.level {
                scanner_net::RiskLevel::High => {
                    high += 1;
                    style.red(&format!("{} {}", icons.fail, r.label))
                }
                scanner_net::RiskLevel::Medium => {
                    medium += 1;
                    style.yellow(&format!("{} {}", icons.warn, r.label))
                }
                scanner_net::RiskLevel::Info => style.dim(&format!("{} {}", icons.info, r.label)),
            };
            let _ = writeln!(out, "    {marked}");
        }
    }

    let _ = writeln!(
        out,
        "\n{} {} aparelho(s) {} {} alerta(s) alto(s) {} {} médio(s)",
        icons.bullet,
        scan.devices.len(),
        icons.bullet,
        high,
        icons.bullet,
        medium
    );
    let _ = writeln!(
        out,
        "{} Para remover um aparelho da rede, bloqueie o MAC dele no painel do seu roteador.",
        icons.tip
    );
    out
}

/// JSON no stdout em ASCII puro: `| ConvertFrom-Json` funciona em qualquer página de código.
pub(crate) fn write_stdout_json(bytes: &[u8]) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    out.write_all(&term::ascii_json(bytes))
        .and_then(|_| out.write_all(b"\n"))
        .and_then(|_| out.flush())
        .map_err(|_| "Falha ao escrever no stdout.".to_string())
}

#[tokio::main]
async fn main() {
    update::cleanup();
    let parsed = match args::parse(std::env::args().skip(1)) {
        Ok(Command::Menu) if repl::available() => std::process::exit(repl::run().await),
        other => other,
    };
    let code = match parsed {
        Ok(command) => {
            // Aviso de versão nova ao fim de auditorias e relatórios (no stderr, só em terminal).
            let notify = matches!(
                command,
                Command::Scan(_) | Command::Source(_) | Command::View(_) | Command::History(_)
            );
            let refresh = notify.then(update::refresh_in_background).flatten();
            let code = run(command).await;
            if let Some(task) = refresh {
                let _ = tokio::time::timeout(std::time::Duration::from_millis(300), task).await;
            }
            if let Some(text) = notify.then(update::notice).flatten() {
                eprintln!("\n{text}");
            }
            code
        }
        Err(e) => {
            eprintln!("qypher: {e}");
            EXIT_ERROR
        }
    };
    std::process::exit(code);
}

fn report_error(e: String) -> i32 {
    eprintln!("qypher: {e}");
    EXIT_ERROR
}

async fn run(command: Command) -> i32 {
    match command {
        Command::Help | Command::Menu => {
            println!("{}", args::HELP);
            EXIT_OK
        }
        Command::Version => {
            println!("qypher {ENGINE_VERSION}");
            EXIT_OK
        }
        Command::Completion => {
            print!("{}", completion::powershell());
            EXIT_OK
        }
        Command::Scan(a) => scan(a).await.unwrap_or_else(report_error),
        Command::Source(a) => source(a).await.unwrap_or_else(report_error),
        Command::Rede(a) => rede(a).await.unwrap_or_else(report_error),
        Command::View(a) => commands::view(a).unwrap_or_else(report_error),
        Command::Diff(a) => commands::diff(a).unwrap_or_else(report_error),
        Command::History(a) => commands::history(a).unwrap_or_else(report_error),
        Command::Prompt(a) => commands::prompt(a).unwrap_or_else(report_error),
        Command::Doctor => commands::doctor().unwrap_or_else(report_error),
        Command::Triage(a) => commands::triage(a).unwrap_or_else(report_error),
        Command::Update(check) => update::run(check).await.unwrap_or_else(report_error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_normalization_matches_the_desktop() {
        assert_eq!(
            normalize_target("exemplo.com").unwrap().as_str(),
            "https://exemplo.com/"
        );
        assert_eq!(
            normalize_target(" HTTP://exemplo.com/app ")
                .unwrap()
                .as_str(),
            "http://exemplo.com/app"
        );
        for bad in [
            "",
            "ftp://exemplo.com",
            "https://u:p@exemplo.com",
            "https://a.com/?x=1",
        ] {
            assert!(normalize_target(bad).is_err(), "{bad}");
        }
    }
}
