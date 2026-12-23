//! Comandos que trabalham sobre relatórios já salvos (`view`, `diff`) e o diagnóstico do
//! terminal (`doctor`). Nenhum deles faz requisições de rede.
use crate::args::{DiffArgs, HistoryArgs, PromptArgs, ViewArgs};
use crate::term::{self, Stream};
use crate::ui::{self, Style};
use scanner_core::{
    compare::{compare, Comparison},
    Finding, Project, Scan, ScanConfig, ENGINE_VERSION,
};
use scanner_source::headless;
use std::path::{Path, PathBuf};

/// Relatórios maiores que isto não são de uma auditoria do Qypher.
const MAX_REPORT: u64 = 64 * 1024 * 1024;

/// `https://site.com (site inteiro)` ou `https://site.com/app`.
pub fn scope_label(config: &ScanConfig) -> String {
    // Relatório com URLs ocultadas (padrão): o endereço não está no arquivo.
    let Ok(origin) = url::Url::parse(&config.url).map(|u| u.origin().ascii_serialization()) else {
        return "endereço ocultado no relatório (gere com --no-redact para mostrar)".into();
    };
    if config.path_prefix == "/" {
        format!("{origin} (site inteiro)")
    } else {
        format!("{origin}{}", config.path_prefix)
    }
}

pub fn mode_label(config: &ScanConfig) -> &'static str {
    match (config.discovery, config.active_checks) {
        (true, true) if config.allow_osv => "completa",
        (true, true) => "profunda + testes ativos",
        (true, false) => "profunda",
        _ => "rápida",
    }
}

/// Lê um relatório JSON gerado por `qypher scan --json` (ou exportado pelo app).
pub fn load_report(path: &Path) -> Result<(Project, Scan, bool), String> {
    let size = std::fs::metadata(path)
        .map_err(|_| format!("{} não encontrado.", path.display()))?
        .len();
    if size > MAX_REPORT {
        return Err(format!(
            "{} é grande demais para um relatório.",
            path.display()
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("Falha ao ler {}: {e}", path.display()))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| format!("{} não é um JSON válido.", path.display()))?;
    let (Some(project), Some(scan)) = (value.get("project"), value.get("scan")) else {
        return Err(format!(
            "{} não é um relatório de auditoria web do Qypher (gere com `qypher scan … --json arquivo.json`).",
            path.display()
        ));
    };
    let project: Project = serde_json::from_value(project.clone())
        .map_err(|e| format!("{}: projeto em formato desconhecido ({e}).", path.display()))?;
    let scan: Scan = serde_json::from_value(scan.clone()).map_err(|e| {
        format!(
            "{}: auditoria em formato desconhecido ({e}).",
            path.display()
        )
    })?;
    let redacted = value
        .get("redacted")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    Ok((project, scan, redacted))
}

fn duration(scan: &Scan) -> Option<std::time::Duration> {
    let start = chrono::DateTime::parse_from_rfc3339(&scan.started_at).ok()?;
    let end = chrono::DateTime::parse_from_rfc3339(scan.finished_at.as_deref()?).ok()?;
    (end - start).to_std().ok()
}

/// Data local curta: `10/12/2026 19:40`.
pub fn when(timestamp: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(timestamp)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%d/%m/%Y %H:%M")
                .to_string()
        })
        .unwrap_or_else(|_| timestamp.to_string())
}

pub fn view(args: ViewArgs) -> Result<i32, String> {
    for path in [&args.html, &args.pdf, &args.sarif, &args.client]
        .into_iter()
        .flatten()
    {
        crate::ensure_absent(path)?;
    }
    let (project, mut scan, redacted) = load_report(&args.path)?;
    crate::triage::apply(&mut scan);
    let report = scanner_report::build(&project, &scan, redacted);
    let mut reports = vec![];
    if let Some(path) = &args.html {
        headless::save_new(path, &scanner_report::html(&report))?;
        reports.push(path.display().to_string());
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
        crate::client::save(&project, &scan, path, args.by.as_deref())?;
        reports.push(path.display().to_string());
    }
    let style = Style::for_stream(Stream::Out);
    let scope = scope_label(&scan.config);
    println!(
        "{}",
        style.dim(&format!(
            "{} Relatório de {} {} motor {}",
            style.icons.item,
            when(&scan.started_at),
            style.icons.bullet,
            scan.engine_version
        ))
    );
    let tips = if reports.is_empty() {
        vec![format!(
            "Converta: qypher view {} --html relatorio.html",
            args.path.display()
        )]
    } else {
        vec![]
    };
    let context = ui::SummaryContext {
        scope: &scope,
        mode: mode_label(&scan.config),
        elapsed: duration(&scan),
        reports: &reports,
        tips: &tips,
        since: None,
    };
    print!("{}", ui::summary_with(&style, &scan, &context));
    Ok(0)
}

/// Achados na ordem em que a pessoa os vê: mais grave primeiro, depois pelo título. Os
/// números de `/detalhe`, `/prompt` e `qypher prompt --only` seguem esta ordem.
pub fn ordered(scan: &Scan) -> Vec<Finding> {
    let mut list = scan.findings.clone();
    list.sort_by(|a, b| {
        ui::rank(&b.severity)
            .cmp(&ui::rank(&a.severity))
            .then(a.title.cmp(&b.title))
    });
    list
}

/// Escolhe os achados do prompt: os números pedidos ou, sem números, tudo menos os
/// informativos (que raramente pedem correção).
pub fn pick(scan: &Scan, only: &[usize]) -> Result<Vec<Finding>, String> {
    let list = ordered(scan);
    if list.is_empty() {
        return Err("Esta auditoria não tem achados para corrigir.".into());
    }
    if only.is_empty() {
        let actionable: Vec<Finding> = list
            .iter()
            .filter(|f| ui::rank(&f.severity) > ui::rank(&scanner_core::Severity::Info))
            .cloned()
            .collect();
        return Ok(if actionable.is_empty() {
            list
        } else {
            actionable
        });
    }
    only.iter()
        .map(|&n| {
            list.get(n - 1).cloned().ok_or_else(|| {
                format!(
                    "Não existe o achado {n}; esta auditoria tem {}.",
                    list.len()
                )
            })
        })
        .collect()
}

/// Lista do histórico, numerada (1 = a mais recente).
pub fn history_list(style: &Style, entries: &[crate::history::Entry]) -> String {
    let icons = style.icons;
    let mut out = String::new();
    for (i, e) in entries.iter().enumerate() {
        let s = &e.scan;
        let grade = match &s.risk {
            Some(r) => format!("{} {:>3}", style.grade(&r.grade), r.score),
            None => style.dim("  –    "),
        };
        let count = |level: scanner_core::Severity| {
            s.findings.iter().filter(|f| f.severity == level).count()
        };
        out.push_str(&format!(
            " {} {} {grade}  {} {}\n",
            style.dim(&format!("{:>2}", i + 1)),
            style.dim(&when(&s.started_at)),
            scope_label(&s.config),
            style.dim(&format!(
                "{} {} {} {}A {}M {}B",
                icons.bullet,
                mode_label(&s.config),
                icons.bullet,
                count(scanner_core::Severity::High),
                count(scanner_core::Severity::Medium),
                count(scanner_core::Severity::Low),
            )),
        ));
    }
    out
}

pub fn history(args: HistoryArgs) -> Result<i32, String> {
    let style = Style::for_stream(Stream::Out);
    let folder = crate::history::dir().ok_or("Pasta do histórico indisponível.")?;
    if args.clear {
        let total = crate::history::entries().len();
        if total == 0 {
            println!("O histórico já está vazio.");
            return Ok(0);
        }
        let question = format!(
            "Apagar as {total} auditorias salvas em {}?",
            folder.display()
        );
        if !args.yes && !ui::confirm(&question) {
            return Err(if Stream::Err.is_terminal() {
                "Nada foi apagado.".into()
            } else {
                "Fora de um terminal, confirme com --yes: qypher history --clear --yes".into()
            });
        }
        let removed = crate::history::clear()?;
        println!(
            "{} {}",
            style.green(style.icons.ok),
            ui::plural(removed, "auditoria apagada", "auditorias apagadas")
        );
        return Ok(0);
    }
    let entries = crate::history::entries();
    if entries.is_empty() {
        println!("Nenhuma auditoria salva ainda. Elas aparecem aqui depois de `qypher scan` num terminal.");
        println!("{}", style.dim(&format!("pasta: {}", folder.display())));
        return Ok(0);
    }
    print!("{}", history_list(&style, &entries));
    println!(
        "{}",
        style.dim(&format!(
            "pasta: {} {} qypher view <arquivo> mostra uma delas",
            folder.display(),
            style.icons.bullet
        ))
    );
    Ok(0)
}

pub fn prompt(args: PromptArgs) -> Result<i32, String> {
    let (scan, source) = match &args.path {
        Some(path) => (load_report(path)?.1, path.display().to_string()),
        None => {
            let entry = crate::history::entries().into_iter().next().ok_or(
                "O histórico está vazio. Informe um relatório: qypher prompt relatorio.json",
            )?;
            let source = format!("última auditoria ({})", when(&entry.scan.started_at));
            (entry.scan, source)
        }
    };
    let findings = pick(&scan, &args.only)?;
    let assistant = args
        .assistant
        .as_deref()
        .and_then(crate::prompt::Assistant::parse)
        .unwrap_or(crate::prompt::Assistant::Generic);
    let refs: Vec<&Finding> = findings.iter().collect();
    let text = crate::prompt::build(&scan.config.url, &refs, assistant);
    if args.copy {
        crate::prompt::copy(&text).map_err(|e| format!("Não foi possível copiar: {e}."))?;
        let style = Style::for_stream(Stream::Err);
        eprintln!(
            "{} Prompt copiado {} {} de {source}. Cole no seu assistente de código.",
            style.green(style.icons.ok),
            style.icons.bullet,
            ui::plural(findings.len(), "achado", "achados"),
        );
    } else {
        print!("{text}");
    }
    Ok(0)
}

pub fn diff(args: DiffArgs) -> Result<i32, String> {
    if let Some(json) = args.json.as_deref().filter(|j| *j != "-") {
        crate::ensure_absent(Path::new(json))?;
    }
    let (_, before, _) = load_report(&args.before)?;
    let (_, after, _) = load_report(&args.after)?;
    let style = Style::for_stream(if args.json.as_deref() == Some("-") {
        Stream::Err
    } else {
        Stream::Out
    });
    let (result, out) = comparison(&style, before, after)?;
    let code = if result.new.is_empty() { 0 } else { 2 };

    if let Some(json) = &args.json {
        let bytes = serde_json::to_vec_pretty(&result)
            .map_err(|_| "Falha ao serializar a comparação.".to_string())?;
        if json == "-" {
            crate::write_stdout_json(&bytes)?;
        } else {
            headless::save_new(Path::new(json), &bytes)?;
        }
    }
    let quiet_summary = args.json.as_deref() == Some("-") && !Stream::Err.is_terminal();
    if quiet_summary {
        return Ok(code);
    }
    if args.json.as_deref() == Some("-") {
        eprint!("{out}");
    } else {
        print!("{out}");
    }
    Ok(code)
}

/// Compara duas auditorias do mesmo alvo (em qualquer ordem) e devolve o resultado e o
/// resumo pronto para imprimir.
pub fn comparison(
    style: &Style,
    mut before: Scan,
    mut after: Scan,
) -> Result<(Comparison, String), String> {
    let mut notes = vec![];
    if before.started_at > after.started_at {
        std::mem::swap(&mut before, &mut after);
        notes.push("Os arquivos estavam fora de ordem; comparei do mais antigo para o mais novo.");
    }
    // Cada `qypher scan` cria um projeto novo; o que importa é ser o mesmo alvo e escopo.
    if before.config.url == after.config.url
        && before.config.path_prefix == after.config.path_prefix
    {
        before.config.project_id = after.config.project_id.clone();
    }
    if before.config.discovery != after.config.discovery {
        notes.push("As auditorias usaram modos diferentes; achados de um só modo aparecem como inconclusivos.");
    }
    let result = compare(&before, &after)?;
    let icons = style.icons;
    let mut out = String::new();
    out.push_str(&format!(
        "{} {}\n",
        style.bold(&format!("{} Comparação", icons.logo)),
        style.dim(&format!(
            "{} {} {}",
            when(&before.started_at),
            icons.arrow,
            when(&after.started_at)
        ))
    ));
    out.push_str(&format!(
        "  {} {}\n",
        style.dim("alvo"),
        scope_label(&after.config)
    ));
    let grade = |scan: &Scan| match &scan.risk {
        Some(r) => format!("{} {}/100", style.grade(&r.grade), r.score),
        None => "inconclusivo".to_string(),
    };
    out.push_str(&format!(
        "  {} {} {} {}\n",
        style.dim("índice"),
        grade(&before),
        icons.arrow,
        grade(&after)
    ));
    for note in notes {
        out.push_str(&style.yellow(&style.wrap(&format!("{} {note}", icons.warn), 2)));
    }
    let short = |f: &Finding, icon: String| {
        format!(
            "{icon} {} {}\n",
            f.title,
            style.dim(&format!("{} {}", icons.bullet, f.location))
        )
    };
    let section = |out: &mut String, title: &str, code: &str, items: &[Finding]| {
        if items.is_empty() {
            return false;
        }
        out.push('\n');
        out.push_str(&style.rule(&format!("{title} {} {}", icons.bullet, items.len()), code));
        true
    };
    if section(&mut out, "NOVOS", "1;31", &result.new) {
        for f in &result.new {
            out.push_str(&ui::finding(style, f, Some(style.red(icons.new))));
        }
    }
    if section(&mut out, "RESOLVIDOS", "1;32", &result.resolved) {
        for f in &result.resolved {
            out.push_str(&short(f, style.green(icons.resolved)));
        }
    }
    if section(&mut out, "AINDA PRESENTES", "33", &result.persistent) {
        for f in &result.persistent {
            out.push_str(&short(f, style.yellow(icons.same)));
        }
    }
    if section(&mut out, "INCONCLUSIVOS", "2", &result.inconclusive) {
        out.push_str(&style.dim(&style.wrap(
            "Não foram testados de novo na segunda auditoria; não dá para dizer se foram corrigidos.",
            2,
        )));
        for f in &result.inconclusive {
            out.push_str(&short(f, style.dim(icons.unknown)));
        }
    }
    out.push_str(&format!(
        "\n{} {} {} {} {} {} {} {}\n",
        style.bold("Resumo:"),
        plural_colored(style, result.new.len(), "novo", "novos", "1;31"),
        icons.bullet,
        plural_colored(
            style,
            result.resolved.len(),
            "resolvido",
            "resolvidos",
            "32"
        ),
        icons.bullet,
        plural_colored(
            style,
            result.persistent.len(),
            "presente",
            "presentes",
            "33"
        ),
        icons.bullet,
        ui::plural(result.inconclusive.len(), "inconclusivo", "inconclusivos"),
    ));
    Ok((result, out))
}

fn plural_colored(style: &Style, n: usize, one: &str, many: &str, code: &str) -> String {
    let text = ui::plural(n, one, many);
    if n == 0 {
        style.dim(&text)
    } else {
        match code {
            "1;31" => style.red(&text),
            "32" => style.green(&text),
            _ => style.yellow(&text),
        }
    }
}

/// Perfis do PowerShell que o instalador pode ter editado.
fn powershell_profiles() -> Vec<PathBuf> {
    let mut documents = vec![];
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        documents.push(PathBuf::from(&home).join("Documents"));
    }
    for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Some(dir) = std::env::var_os(var) {
            documents.push(PathBuf::from(dir).join("Documents"));
        }
    }
    let mut out = vec![];
    for doc in documents {
        for shell in ["PowerShell", "WindowsPowerShell"] {
            for file in ["profile.ps1", "Microsoft.PowerShell_profile.ps1"] {
                out.push(doc.join(shell).join(file));
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        out.push(PathBuf::from(home).join(".config/powershell/Microsoft.PowerShell_profile.ps1"));
    }
    out
}

pub fn doctor() -> Result<i32, String> {
    let style = Style::for_stream(Stream::Out);
    let icons = style.icons;
    let ok = style.green(icons.ok);
    let warn = style.yellow(icons.warn);
    let mut rows: Vec<(String, &str, String)> = vec![];

    let exe = std::env::current_exe().ok();
    rows.push((
        ok.clone(),
        "executável",
        exe.as_ref()
            .map_or("desconhecido".into(), |p| p.display().to_string()),
    ));

    let name = if cfg!(windows) {
        "qypher.exe"
    } else {
        "qypher"
    };
    let on_path = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file());
    let same = |a: &Path, b: &Path| {
        std::fs::canonicalize(a)
            .ok()
            .is_some_and(|a| std::fs::canonicalize(b).ok() == Some(a))
    };
    match (&on_path, &exe) {
        (Some(found), Some(exe)) if same(found, exe) => {
            rows.push((ok.clone(), "no PATH", "sim, este executável".into()))
        }
        (Some(found), _) => rows.push((
            warn.clone(),
            "no PATH",
            format!("outra cópia vem primeiro: {}", found.display()),
        )),
        (None, _) => rows.push((
            warn.clone(),
            "no PATH",
            "não; instale com .\\scripts\\install-cli.ps1 para usar `qypher` em qualquer pasta"
                .into(),
        )),
    }

    let width = term::width(Stream::Out);
    rows.push((
        if Stream::Out.is_terminal() {
            ok.clone()
        } else {
            warn.clone()
        },
        "terminal",
        match width {
            Some(w) if Stream::Out.is_terminal() => {
                format!("{} ({w} colunas)", term::terminal_name())
            }
            _ => "saída redirecionada (pipe ou arquivo)".into(),
        },
    ));
    let color = term::color(Stream::Out);
    rows.push((
        if color { ok.clone() } else { warn.clone() },
        "cores",
        if color {
            "ativadas".into()
        } else if std::env::var_os("NO_COLOR").is_some() {
            "desativadas por NO_COLOR".into()
        } else {
            "desativadas (terminal sem suporte a ANSI ou saída redirecionada)".into()
        },
    ));
    let glyphs = term::glyphs(Stream::Out);
    rows.push((
        if glyphs == term::Glyphs::Ascii {
            warn.clone()
        } else {
            ok.clone()
        },
        "ícones",
        match glyphs {
            term::Glyphs::Rich => format!(
                "completos {} {} {} {}",
                RICH_SAMPLE[0], RICH_SAMPLE[1], RICH_SAMPLE[2], RICH_SAMPLE[3]
            ),
            term::Glyphs::Basic => {
                "básicos (console clássico); o Windows Terminal mostra o conjunto completo".into()
            }
            term::Glyphs::Ascii => "ASCII (fora de um terminal ou QYPHER_ICONS=ascii)".into(),
        },
    ));
    if let Some(cp) = term::output_code_page() {
        if cp == 65001 {
            rows.push((ok.clone(), "codificação", "UTF-8 (65001)".into()));
        } else {
            rows.push((
                warn.clone(),
                "codificação",
                format!("página {cp}. O JSON já sai em ASCII; para encadear texto com acento no PowerShell: [Console]::OutputEncoding = [Text.Encoding]::UTF8"),
            ));
        }
    }
    let with_completion = powershell_profiles()
        .into_iter()
        .find(|p| std::fs::read_to_string(p).is_ok_and(|text| text.contains("qypher completion")));
    rows.push(match with_completion {
        Some(profile) => (ok.clone(), "Tab", format!("ativado em {}", profile.display())),
        None => (
            warn.clone(),
            "Tab",
            "não encontrado no perfil; nesta sessão: qypher completion powershell | Out-String | Invoke-Expression".into(),
        ),
    });

    let mut out = format!(
        "{} {}\n\n",
        style.bold(&format!("{} qypher {ENGINE_VERSION}", icons.logo)),
        style.dim("diagnóstico")
    );
    let label = rows
        .iter()
        .map(|(_, l, _)| l.chars().count())
        .max()
        .unwrap_or(0);
    for (icon, name, value) in &rows {
        let pad = " ".repeat(label - name.chars().count());
        let lead = format!("{icon} {name}{pad}  ");
        let first = value.clone();
        // Recuo das linhas seguintes alinhado ao valor.
        let wrapped = style.wrap(&first, label + 4);
        let mut lines = wrapped.lines();
        if let Some(head) = lines.next() {
            out.push_str(&format!("{lead}{}\n", head.trim_start()));
        }
        for line in lines {
            out.push_str(&format!("{line}\n"));
        }
    }
    let warnings = rows.iter().filter(|(i, _, _)| *i == warn).count();
    out.push('\n');
    out.push_str(&if warnings == 0 {
        style.green(&format!("{} Tudo certo.", icons.ok))
    } else {
        style.yellow(&format!(
            "{} {} — o qypher funciona mesmo assim.",
            icons.warn,
            ui::plural(warnings, "ponto de atenção", "pontos de atenção")
        ))
    });
    out.push('\n');
    print!("{out}");
    Ok(0)
}

const RICH_SAMPLE: [&str; 4] = ["◆", "✔", "●", "→"];

/// `qypher triagem`: lista as marcações ou marca um achado.
pub fn triage(args: crate::args::TriageArgs) -> Result<i32, String> {
    match (args.id, args.status) {
        (Some(id), Some(status)) => {
            let path = crate::triage::set(&id, status)?;
            println!(
                "Achado {} marcado como {}. Vale nas próximas auditorias e em `qypher view`.\n  {}",
                id.to_ascii_lowercase(),
                status.label(),
                path.display()
            );
        }
        _ => {
            let map = crate::triage::load();
            if map.is_empty() {
                println!("Nenhum achado marcado. Use: qypher triagem <ID> confirmado|falso-positivo|corrigido|aberto");
            }
            for (id, status) in map {
                println!("{id}  {}", status.label());
            }
        }
    }
    Ok(0)
}
