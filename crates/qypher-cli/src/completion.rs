//! `qypher completion powershell`: script de completação com Tab para o PowerShell 5.1 e 7.
//!
//! Uso no perfil: `qypher completion powershell | Out-String | Invoke-Expression`.
//! O script sai em ASCII puro (acentos como `$([char]0x00E7)`), porque passa por um pipe e
//! seria decodificado com a página de código do console.

/// (subcomando, descrição)
pub const COMMANDS: &[(&str, &str)] = &[
    (
        "auditar",
        "Auditoria completa do site, com PDF para o cliente no fim",
    ),
    ("scan", "Auditoria rápida, ou só com as partes escolhidas"),
    ("source", "Gate pré-deploy do código local (leitura apenas)"),
    (
        "rede",
        "Inventário da rede local: aparelhos, fabricante e riscos",
    ),
    ("view", "Mostra ou converte um relatório JSON salvo"),
    (
        "diff",
        "Compara duas auditorias: novos, resolvidos, presentes",
    ),
    (
        "history",
        "Auditorias salvas neste computador (--clear apaga)",
    ),
    (
        "prompt",
        "Prompt de correção para o seu assistente de código",
    ),
    ("update", "Atualiza o qypher para a versão mais recente"),
    (
        "doctor",
        "Diagnóstico do terminal: PATH, cores, ícones e Tab",
    ),
    ("version", "Versão do motor"),
    ("help", "Ajuda"),
    (
        "completion",
        "Script de completação com Tab para o PowerShell",
    ),
];

/// (opção, recebe valor, descrição)
pub const SCAN_FLAGS: &[(&str, bool, &str)] = &[
    (
        "--authorized",
        false,
        "Confirma que você tem autorização para auditar o alvo",
    ),
    ("--deep", false, "Varredura profunda (até 200 requisições)"),
    (
        "--active",
        false,
        "Testes ativos não destrutivos (exige --deep)",
    ),
    (
        "--allow-osv",
        false,
        "Consulta o OSV com nome e versão das bibliotecas (exige --deep)",
    ),
    (
        "--allow-host",
        true,
        "Autoriza testar um back-end Supabase/Firebase do site (exige --deep)",
    ),
    (
        "--path",
        true,
        "Restringe a auditoria a um caminho, ex.: /app",
    ),
    (
        "--private",
        false,
        "Permite alvo em rede local (localhost, 10.x, 192.168.x)",
    ),
    ("--max-requests", true, "Orçamento de requisições (1-250)"),
    (
        "--timeout",
        true,
        "Tempo limite por requisição em segundos (2-30)",
    ),
    ("--json", true, "Relatório JSON (- escreve no stdout)"),
    ("--html", true, "Relatório HTML"),
    ("--pdf", true, "Relatório PDF técnico"),
    ("--cliente", true, "PDF para o cliente, em linguagem comum"),
    ("--por", true, "Quem assina o PDF do cliente"),
    ("--sarif", true, "Relatório SARIF 2.1.0"),
    ("--no-redact", false, "Mantém URLs nos relatórios"),
    (
        "--no-history",
        false,
        "Não guarda esta auditoria no histórico",
    ),
    ("--fail-on", true, "Código de saída 2 a partir deste nível"),
    ("--quiet", false, "Sem progresso nem resumo"),
];

pub const SOURCE_FLAGS: &[(&str, bool, &str)] = &[
    (
        "--authorized",
        false,
        "Confirma permissão para analisar a pasta",
    ),
    (
        "--allow-osv",
        false,
        "Envia nomes e versões de pacotes ao OSV (nunca código)",
    ),
    ("--baseline", true, "JSON nativo anterior, para comparar"),
    ("--json", true, "Relatório JSON nativo"),
    ("--sarif", true, "Relatório SARIF"),
    ("--quiet", false, "Sem progresso nem resumo"),
];

pub const REDE_FLAGS: &[(&str, bool, &str)] = &[
    (
        "--authorized",
        false,
        "Confirma que você tem autorização nesta rede local",
    ),
    ("--json", true, "Inventário em JSON (- escreve no stdout)"),
    ("--quiet", false, "Sem o texto do inventário"),
];

pub const VIEW_FLAGS: &[(&str, bool, &str)] = &[
    ("--html", true, "Converte para HTML"),
    ("--pdf", true, "Converte para PDF técnico"),
    ("--cliente", true, "Gera o PDF para o cliente"),
    ("--por", true, "Quem assina o PDF do cliente"),
    ("--sarif", true, "Converte para SARIF 2.1.0"),
];

pub const DIFF_FLAGS: &[(&str, bool, &str)] =
    &[("--json", true, "Comparação em JSON (- escreve no stdout)")];

pub const HISTORY_FLAGS: &[(&str, bool, &str)] = &[
    ("--clear", false, "Apaga todas as auditorias salvas"),
    ("--yes", false, "Confirma o --clear sem perguntar"),
];

pub const PROMPT_FLAGS: &[(&str, bool, &str)] = &[
    ("--for", true, "Assistente: claude, codex ou generico"),
    ("--only", true, "Só estes achados, ex.: 1,3"),
    ("--copy", false, "Copia para a área de transferência"),
];

const FAIL_ON: &[&str] = &["high", "medium", "low", "none"];
const ASSISTANTS: &[&str] = &["claude", "codex", "generico"];

/// String do PowerShell entre aspas duplas, só com ASCII.
fn ps(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '`' | '$' => {
                out.push('`');
                out.push(c);
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("$([char]0x{unit:04X})"));
                }
            }
        }
    }
    out.push('"');
    out
}

fn table(entries: impl Iterator<Item = (String, String)>) -> String {
    entries
        .map(|(key, value)| format!("        {} = {}", ps(&key), ps(&value)))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn powershell() -> String {
    let commands = table(COMMANDS.iter().map(|(c, d)| (c.to_string(), d.to_string())));
    let flags = |list: &[(&str, bool, &str)]| {
        table(list.iter().map(|(f, _, d)| (f.to_string(), d.to_string())))
    };
    let valued = SCAN_FLAGS
        .iter()
        .chain(SOURCE_FLAGS)
        .chain(REDE_FLAGS)
        .chain(VIEW_FLAGS)
        .chain(DIFF_FLAGS)
        .chain(PROMPT_FLAGS)
        .filter(|(_, takes, _)| *takes)
        .map(|(f, _, _)| ps(f))
        .collect::<Vec<_>>()
        .join(", ");
    let fail_on = FAIL_ON.iter().map(|v| ps(v)).collect::<Vec<_>>().join(", ");
    let assistants = ASSISTANTS
        .iter()
        .map(|v| ps(v))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"# qypher: Tab completion (generated by `qypher completion powershell`).
Register-ArgumentCompleter -Native -CommandName 'qypher', 'qypher.exe' -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = [ordered]@{{
{commands}
    }}
    $flags = @{{
        'scan' = [ordered]@{{
{scan}
        }}
        'source' = [ordered]@{{
{source}
        }}
        'rede' = [ordered]@{{
{rede}
        }}
        'view' = [ordered]@{{
{view}
        }}
        'diff' = [ordered]@{{
{diff}
        }}
        'history' = [ordered]@{{
{history}
        }}
        'prompt' = [ordered]@{{
{prompt}
        }}
    }}
    $valued = @({valued})
    $failOn = @({fail_on})
    $assistants = @({assistants})
    # Words before the cursor, without the one being completed.
    $words = @($commandAst.CommandElements |
        Where-Object {{ $_.Extent.EndOffset -le $cursorPosition }} |
        ForEach-Object {{ $_.Extent.Text }})
    if ($wordToComplete -and $words.Count -gt 0) {{ $words = @($words | Select-Object -SkipLast 1) }}
    $result = {{
        param($text, $tip, $kind)
        [System.Management.Automation.CompletionResult]::new($text, $text, $kind, $tip)
    }}
    if ($words.Count -le 1) {{
        foreach ($name in $commands.Keys) {{
            if ($name -like "$wordToComplete*") {{ & $result $name $commands[$name] 'Command' }}
        }}
        return
    }}
    $sub = switch ($words[1]) {{
        'auditar' {{ 'scan' }} 'codigo' {{ 'source' }} 'ver' {{ 'view' }} 'comparar' {{ 'diff' }}
        'historico' {{ 'history' }}
        default {{ $words[1] }}
    }}
    $previous = $words[-1]
    if ($previous -in @('--fail-on', '--falhar-em')) {{
        foreach ($level in $failOn) {{
            if ($level -like "$wordToComplete*") {{ & $result $level $level 'ParameterValue' }}
        }}
        return
    }}
    if ($previous -in @('--for', '--para')) {{
        foreach ($name in $assistants) {{
            if ($name -like "$wordToComplete*") {{ & $result $name $name 'ParameterValue' }}
        }}
        return
    }}
    # Option that takes a file, path or number: let PowerShell complete paths.
    if ($previous -in $valued) {{ return }}
    if ($sub -eq 'completion') {{
        if ('powershell' -like "$wordToComplete*") {{ & $result 'powershell' 'PowerShell 5.1 e 7' 'ParameterValue' }}
        return
    }}
    $available = $flags[$sub]
    if (-not $available) {{ return }}
    if ($wordToComplete -and -not $wordToComplete.StartsWith('-')) {{ return }}
    foreach ($flag in $available.Keys) {{
        $repeatable = $flag -eq '--allow-host'
        if ($flag -like "$wordToComplete*" -and ($repeatable -or $words -notcontains $flag)) {{
            & $result $flag $available[$flag] 'ParameterName'
        }}
    }}
}}
"#,
        scan = flags(SCAN_FLAGS),
        source = flags(SOURCE_FLAGS),
        rede = flags(REDE_FLAGS),
        view = flags(VIEW_FLAGS),
        diff = flags(DIFF_FLAGS),
        history = flags(HISTORY_FLAGS),
        prompt = flags(PROMPT_FLAGS),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{parse, Command};

    fn accepts(command: &str, targets: &[&str], flags: &[(&str, bool, &str)]) {
        for (flag, takes_value, _) in flags {
            let mut argv = vec![command.to_string()];
            argv.extend(targets.iter().map(|t| t.to_string()));
            match *flag {
                "--active" | "--allow-host" => argv.push("--deep".into()),
                // Em `scan` o OSV vem dos bundles (varredura profunda); em `source`, não.
                "--allow-osv" if command == "scan" => argv.push("--deep".into()),
                "--por" => argv.extend(["--cliente".into(), "c.pdf".into()]),
                _ => {}
            }
            argv.push(flag.to_string());
            if *takes_value {
                argv.push(
                    match *flag {
                        "--allow-host" => "abc.supabase.co",
                        "--path" => "/app",
                        "--max-requests" => "10",
                        "--timeout" => "10",
                        "--fail-on" => "low",
                        _ => "saida.out",
                    }
                    .into(),
                );
            }
            assert!(
                parse(argv.clone()).is_ok(),
                "a completação oferece {flag}, mas o parser recusa: {argv:?}"
            );
        }
    }

    #[test]
    fn every_completed_flag_is_accepted() {
        accepts("scan", &["https://a.com"], SCAN_FLAGS);
        accepts("auditar", &["a.com"], SCAN_FLAGS);
        accepts("source", &["."], SOURCE_FLAGS);
        accepts("rede", &[], REDE_FLAGS);
        accepts("view", &["a.json"], VIEW_FLAGS);
        accepts("diff", &["a.json", "b.json"], DIFF_FLAGS);
        for (command, _) in COMMANDS {
            let argv = match *command {
                "scan" | "auditar" => vec![command.to_string(), "a.com".into()],
                "source" => vec!["source".into(), ".".into()],
                "view" => vec!["view".into(), "a.json".into()],
                "diff" => vec!["diff".into(), "a.json".into(), "b.json".into()],
                "completion" => vec!["completion".into(), "powershell".into()],
                other => vec![other.to_string()],
            };
            assert!(parse(argv).is_ok(), "{command}");
        }
        assert!(matches!(
            parse(["completion".to_string(), "powershell".to_string()]),
            Ok(Command::Completion)
        ));
    }

    #[test]
    fn script_is_ascii_and_escapes_accents() {
        let script = powershell();
        assert!(script.is_ascii());
        assert!(script.contains("autoriza$([char]0x00E7)$([char]0x00E3)o"));
        assert!(script.contains("'--fail-on'") || script.contains("\"--fail-on\""));
        assert_eq!(ps("a\"b$c`d"), "\"a`\"b`$c``d\"");
    }
}
