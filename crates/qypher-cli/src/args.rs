//! Argumentos sem dependências externas (mesma linha do `qypher-check`): aceita as
//! opções em português e em inglês, recusa opção desconhecida ou repetida.
use std::path::PathBuf;

pub const HELP: &str = "\
Qypher — auditoria de segurança de sites pelo terminal, local e sem conta.

Uso:
  qypher                           Sessão interativa: cole um endereço ou use comandos /
  qypher auditar <SITE> [opções]   Auditoria completa: tudo o que o Qypher sabe verificar;
                                   no fim, oferece um PDF para enviar ao cliente
  qypher scan <URL> [opções]       Auditoria rápida, ou só com as partes que você escolher
  qypher derrube <URL> [opções]    Atalho: auditoria profunda + testes ativos não destrutivos
  qypher source <PASTA> [opções]   Gate pré-deploy do código local (leitura apenas)
  qypher rede [opções]             Inventário da rede local: aparelhos, fabricante e riscos
                                   (somente com autorização; não altera nada na rede)
  qypher view <RELATÓRIO.json>     Mostra um relatório salvo; --html/--pdf/--cliente/--sarif convertem
  qypher diff <ANTES.json> <DEPOIS.json>
                                   O que é novo, resolvido e ainda presente (--json <ARQ|->)
  qypher history [--clear]         Auditorias salvas neste computador (--clear apaga)
  qypher prompt [RELATÓRIO.json] [--for claude|codex] [--only 1,3] [--copy]
                                   Prompt de correção para o seu assistente de código
                                   (padrão: a última auditoria do histórico)
  qypher triagem <ID> <situação>   Marca um achado: confirmado, falso-positivo, corrigido, aberto
  qypher update [--check]          Baixa a versão nova (confere o SHA-256); --check só verifica
  qypher doctor                    Diagnóstico do terminal: PATH, cores, ícones, Tab
  qypher completion powershell     Completação com Tab (no perfil: veja o README)
  qypher version                   Versão do motor
  qypher help                      Esta ajuda

Em português: codigo, rede, ver, comparar, historico, atualizar, diagnostico, ajuda.
O comando derrube NÃO derruba o alvo: reúne verificações profundas e sondas seguras.
Aviso de versão nova: uma consulta por dia ao GitHub; QYPHER_NO_UPDATE_CHECK=1 desliga.

`auditar` equivale a `scan --deep --active --allow-osv --max-requests 250` e aceita as opções
abaixo. Também precisa da sua autorização, não altera dados do site e não faz força bruta.

Opções de `auditar` e `scan`:
  --authorized, --autorizado     Confirma que você tem autorização para auditar o alvo.
                                 Sem ela, o terminal pergunta; fora de um terminal (CI), recusa.
  --deep, --profundo             Varredura profunda: arquivos expostos, HTML, bundles JS,
                                 source maps, robots/sitemap (até 200 requisições).
                                 Padrão: rápida (só a página e os cabeçalhos, 5 requisições).
  --active, --ativo              Testes ativos não destrutivos (CORS, métodos, TRACE, TLS,
                                 GraphQL e sinais inertes de SQLi/XSS em até 2 parâmetros GET).
                                 Só valem com --deep; não executa JavaScript nem altera dados.
  --allow-osv, --permitir-osv    Consulta a base pública OSV (api.osv.dev) com nome e versão
                                 das bibliotecas JS identificadas, para achar falhas
                                 conhecidas. Só nome e versão saem; exige --deep.
  --allow-host, --permitir-host <HOST>
                                 Autoriza testar, só com leitura, um back-end do próprio site:
                                 projeto Supabase (xxx.supabase.co), Realtime Database
                                 (xxx.firebaseio.com) ou bucket do Storage (xxx.appspot.com).
                                 Repetível (até 4). Só vale com --deep e só se o host aparecer
                                 no site. Sem ela, o Qypher apenas avisa que detectou o host.
  --path, --caminho <PREFIXO>    Restringe a auditoria a um caminho (ex.: /app).
                                 Padrão: o site inteiro.
  --private, --local             Permite alvos em rede local (localhost, 10.x, 192.168.x).
  --max-requests <N>             Orçamento de requisições (1–250).
  --timeout <SEGUNDOS>           Tempo limite por requisição (2–30, padrão 10).
  --json <ARQUIVO|->             Relatório JSON (`-` escreve no stdout).
  --html <ARQUIVO>               Relatório HTML.
  --pdf <ARQUIVO>                Relatório PDF técnico.
  --cliente, --client-pdf <ARQUIVO>
                                 PDF para o cliente: o que melhorar, em linguagem comum.
                                 Mostra o endereço do site; chaves saem mascaradas.
  --por, --by <NOME>             Quem assina o PDF do cliente (nome, empresa ou contato).
  --sarif <ARQUIVO>              SARIF 2.1.0 (CI / GitHub code scanning).
  --no-redact, --sem-ocultar     Mantém URLs nos relatórios (padrão: ocultadas).
  --no-history, --sem-historico  Não guarda esta auditoria no histórico local. O histórico
                                 só é gravado num terminal (nunca em CI); QYPHER_NO_HISTORY=1
                                 desliga sempre.
  --fail-on <high|medium|low|none>
                                 Sai com código 2 se houver achado nesse nível ou acima
                                 (padrão: high).
  --quiet, -q                    Sem progresso nem resumo (só erros e relatórios).

Opções de `rede`:
  --authorized, --autorizado     Confirma que você tem autorização nesta rede local.
                                 Sem ela, o terminal pergunta; fora de um terminal (CI), recusa.
  --json <ARQUIVO|->             Inventário em JSON (`-` escreve no stdout).
  --quiet, -q                    Sem o texto do inventário (útil com --json).
O inventário só roda na sua rede privada (192.168.x, 10.x, 172.16–31.x). Ele descobre e
identifica os aparelhos por varredura TCP comum e pela tabela ARP do sistema; não derruba,
bloqueia nem falsifica nada. Para remover um aparelho, bloqueie o MAC dele no seu roteador.

Opções de `source`:
  --authorized, --autorizado     Confirma permissão para analisar a pasta.
  --allow-osv                    Envia nomes/versões de pacotes ao OSV (nunca código).
  --baseline <ARQUIVO>           JSON nativo anterior, para comparar.
  --json <ARQUIVO>               JSON nativo (caminhos relativos e nome do repositório).
  --sarif <ARQUIVO>              SARIF com caminhos ocultados.

Aparência: NO_COLOR=1 tira as cores; QYPHER_ICONS=ascii|basic|rich escolhe os ícones;
          QYPHER_COLORS=16 usa só as 16 cores básicas.

Relatórios nunca sobrescrevem arquivos existentes. Amostras de conteúdo exposto
nunca saem nos relatórios.

Códigos de saída:
  scan:   0 = sem achados no nível de --fail-on, 2 = há achados, 1 = erro/falha,
          130 = cancelado (Ctrl+C)
  diff:   0 = nada novo, 2 = há achados novos, 1 = erro
  source: 0 = sem bloqueios, 2 = bloqueios altos, 3 = revisar/cobertura parcial,
          1 = erro, 130 = cancelado

Nenhum resultado garante segurança. Use só em sistemas que você pode auditar.";

/// Orçamento da auditoria completa: o teto aceito por `ScanConfig::validate`.
const FULL_REQUESTS: u16 = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    High,
    Medium,
    Low,
    None,
}

#[derive(Debug, Default)]
pub struct ScanArgs {
    pub url: String,
    pub authorized: bool,
    pub deep: bool,
    pub active: bool,
    pub allow_osv: bool,
    pub private: bool,
    pub path: Option<String>,
    pub allow_hosts: Vec<String>,
    pub max_requests: Option<u16>,
    pub timeout: Option<u64>,
    pub json: Option<String>,
    pub html: Option<PathBuf>,
    pub pdf: Option<PathBuf>,
    pub sarif: Option<PathBuf>,
    /// PDF em linguagem comum, para enviar ao cliente.
    pub client: Option<PathBuf>,
    /// Assinatura do PDF do cliente.
    pub by: Option<String>,
    /// No fim, num terminal, pergunta se deve gerar o PDF do cliente (`auditar`).
    pub offer_client: bool,
    pub no_redact: bool,
    /// Não grava a auditoria no histórico local.
    pub no_history: bool,
    pub fail_on: Option<FailOn>,
    pub quiet: bool,
}

#[derive(Debug, Default)]
pub struct SourceArgs {
    pub path: PathBuf,
    pub authorized: bool,
    pub osv: bool,
    pub baseline: Option<PathBuf>,
    pub json: Option<PathBuf>,
    pub sarif: Option<PathBuf>,
    pub quiet: bool,
}

#[derive(Debug, Default)]
pub struct RedeArgs {
    pub authorized: bool,
    pub json: Option<String>,
    pub quiet: bool,
}

#[derive(Debug, Default)]
pub struct ViewArgs {
    pub path: PathBuf,
    pub html: Option<PathBuf>,
    pub pdf: Option<PathBuf>,
    pub sarif: Option<PathBuf>,
    pub client: Option<PathBuf>,
    pub by: Option<String>,
}

#[derive(Debug, Default)]
pub struct HistoryArgs {
    pub clear: bool,
    pub yes: bool,
}

#[derive(Debug, Default)]
pub struct PromptArgs {
    /// Sem arquivo: a auditoria mais recente do histórico.
    pub path: Option<PathBuf>,
    pub assistant: Option<String>,
    /// Números como na lista de achados (1 = o mais grave).
    pub only: Vec<usize>,
    pub copy: bool,
}

#[derive(Debug)]
pub struct DiffArgs {
    pub before: PathBuf,
    pub after: PathBuf,
    pub json: Option<String>,
}

#[derive(Debug)]
pub enum Command {
    Scan(ScanArgs),
    Source(SourceArgs),
    /// Inventário da rede local: descobre e identifica os aparelhos conectados.
    Rede(RedeArgs),
    View(ViewArgs),
    Diff(DiffArgs),
    History(HistoryArgs),
    Prompt(PromptArgs),
    /// Marca achados como confirmados, falsos positivos ou corrigidos.
    Triage(TriageArgs),
    /// Atualiza o executável; `true` só verifica.
    Update(bool),
    Doctor,
    /// Sem argumentos: menu num terminal, ajuda fora dele.
    Menu,
    Version,
    Help,
    /// Script de completação do PowerShell.
    Completion,
}

fn set<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("Opção repetida: {flag}."));
    }
    *slot = Some(value);
    Ok(())
}

fn value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        // `-` sozinho é válido (stdout); `--algo` indica que o valor foi esquecido.
        .filter(|v| !v.starts_with("--") && !v.is_empty())
        .ok_or_else(|| format!("Falta o valor de {flag}."))
}

fn number<T: std::str::FromStr>(raw: &str, flag: &str) -> Result<T, String> {
    raw.parse()
        .map_err(|_| format!("Valor inválido para {flag}: {raw}."))
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let args: Vec<String> = args.into_iter().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Command::Help);
    }
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return Ok(Command::Menu);
    };
    match command.as_str() {
        "help" | "ajuda" => Ok(Command::Help),
        "version" | "versao" | "versão" | "--version" | "-V" => Ok(Command::Version),
        "scan" => parse_scan(args).map(Command::Scan),
        "auditar" | "audit" => parse_audit(args).map(Command::Scan),
        "derrube" => parse_derrube(args).map(Command::Scan),
        "source" | "codigo" | "código" => parse_source(args).map(Command::Source),
        "rede" | "network" => parse_rede(args).map(Command::Rede),
        "view" | "ver" => parse_view(args).map(Command::View),
        "diff" | "comparar" => parse_diff(args).map(Command::Diff),
        "history" | "historico" | "histórico" => parse_history(args).map(Command::History),
        "prompt" => parse_prompt(args).map(Command::Prompt),
        "triagem" | "triage" => parse_triage(args).map(Command::Triage),
        "update" | "upgrade" | "atualizar" => match (args.next().as_deref(), args.next()) {
            (None, _) => Ok(Command::Update(false)),
            (Some("--check" | "--verificar"), None) => Ok(Command::Update(true)),
            (Some(extra), _) => Err(format!(
                "Argumento a mais: {extra}. Use `qypher update --check` para só verificar."
            )),
        },
        "doctor" | "diagnostico" | "diagnóstico" => match args.next() {
            Some(extra) => Err(format!("Argumento a mais: {extra}.")),
            None => Ok(Command::Doctor),
        },
        "menu" => Ok(Command::Menu),
        "completion" | "completar" => {
            let shell = args.next().unwrap_or_else(|| "powershell".into());
            if let Some(extra) = args.next() {
                return Err(format!("Argumento a mais: {extra}."));
            }
            match shell.to_ascii_lowercase().as_str() {
                "powershell" | "pwsh" => Ok(Command::Completion),
                other => Err(format!(
                    "Completação disponível só para o PowerShell (pedido: {other})."
                )),
            }
        }
        other => Err(format!("Comando desconhecido: {other}. Use `qypher help`.")),
    }
}

/// Auditoria completa: liga tudo o que não altera o site, com o maior orçamento permitido.
/// A autorização continua obrigatória e nunca é presumida.
fn parse_audit(args: impl Iterator<Item = String>) -> Result<ScanArgs, String> {
    let mut expanded: Vec<String> = ["--deep", "--active", "--allow-osv"]
        .map(String::from)
        .into();
    expanded.extend(args);
    let mut parsed = parse_web(expanded.into_iter(), true).map_err(|e| {
        e.replace(
            "qypher scan https://seu-site.com --authorized",
            "qypher auditar seu-site.com",
        )
    })?;
    parsed.max_requests.get_or_insert(FULL_REQUESTS);
    parsed.offer_client = true;
    Ok(parsed)
}

/// Atalho único para a auditoria profunda: mantém autorização explícita e limites existentes.
fn parse_derrube(args: impl Iterator<Item = String>) -> Result<ScanArgs, String> {
    let mut expanded = vec!["--deep".to_string(), "--active".to_string()];
    expanded.extend(args);
    parse_scan(expanded.into_iter())
}

fn parse_scan(args: impl Iterator<Item = String>) -> Result<ScanArgs, String> {
    parse_web(args, false)
}

/// `offer`: o comando pergunta no fim se deve gerar o PDF do cliente, então a assinatura vale
/// mesmo sem `--cliente`.
fn parse_web(mut args: impl Iterator<Item = String>, offer: bool) -> Result<ScanArgs, String> {
    let mut parsed = ScanArgs::default();
    let mut url = None;
    while let Some(arg) = args.next() {
        let flag = arg.as_str();
        match flag {
            "--authorized" | "--autorizado" => parsed.authorized = true,
            "--deep" | "--profundo" => parsed.deep = true,
            "--active" | "--ativo" => parsed.active = true,
            "--allow-osv" | "--permitir-osv" => parsed.allow_osv = true,
            "--private" | "--local" => parsed.private = true,
            "--no-redact" | "--sem-ocultar" => parsed.no_redact = true,
            "--no-history" | "--sem-historico" => parsed.no_history = true,
            "--quiet" | "-q" => parsed.quiet = true,
            "--path" | "--caminho" => set(&mut parsed.path, value(&mut args, flag)?, flag)?,
            "--allow-host" | "--permitir-host" => {
                let host = value(&mut args, flag)?.trim().to_ascii_lowercase();
                if scanner_core::policy::external_kind(&host).is_none() {
                    return Err(format!(
                        "{flag} aceita só o host de um projeto Supabase (xxx.supabase.co), Realtime Database (xxx.firebaseio.com, xxx.firebasedatabase.app) ou bucket do Firebase Storage (xxx.appspot.com, xxx.firebasestorage.app), sem https:// nem caminho."
                    ));
                }
                if parsed.allow_hosts.contains(&host) {
                    return Err(format!("{flag} repetido para {host}."));
                }
                parsed.allow_hosts.push(host);
            }
            "--max-requests" => {
                let n = number(&value(&mut args, flag)?, flag)?;
                set(&mut parsed.max_requests, n, flag)?
            }
            "--timeout" => {
                let n = number(&value(&mut args, flag)?, flag)?;
                set(&mut parsed.timeout, n, flag)?
            }
            "--json" => set(&mut parsed.json, value(&mut args, flag)?, flag)?,
            "--html" => set(&mut parsed.html, value(&mut args, flag)?.into(), flag)?,
            "--pdf" => set(&mut parsed.pdf, value(&mut args, flag)?.into(), flag)?,
            "--sarif" => set(&mut parsed.sarif, value(&mut args, flag)?.into(), flag)?,
            "--cliente" | "--client-pdf" => {
                set(&mut parsed.client, value(&mut args, flag)?.into(), flag)?
            }
            "--por" | "--by" => set(&mut parsed.by, value(&mut args, flag)?, flag)?,
            "--fail-on" | "--falhar-em" => {
                let level = match value(&mut args, flag)?.to_ascii_lowercase().as_str() {
                    "high" | "alta" => FailOn::High,
                    "medium" | "media" | "média" => FailOn::Medium,
                    "low" | "baixa" => FailOn::Low,
                    "none" | "nenhum" => FailOn::None,
                    other => return Err(format!("Nível inválido em {flag}: {other}.")),
                };
                set(&mut parsed.fail_on, level, flag)?
            }
            _ if flag.starts_with('-') && flag != "-" => {
                return Err(format!("Opção desconhecida: {flag}. Use `qypher help`."))
            }
            _ => set(&mut url, arg.clone(), "URL")?,
        }
    }
    parsed.url = url.ok_or("Informe a URL: qypher scan https://seu-site.com --authorized")?;
    if !parsed.allow_hosts.is_empty() && !parsed.deep {
        return Err(
            "--allow-host só vale com --deep (o back-end é descoberto no HTML e nos bundles)."
                .into(),
        );
    }
    if parsed.allow_hosts.len() > scanner_core::policy::MAX_EXTERNAL_HOSTS {
        return Err("No máximo 4 --allow-host por auditoria.".into());
    }
    if parsed.allow_osv && !parsed.deep {
        return Err("--allow-osv só vale com --deep (as bibliotecas vêm dos bundles).".into());
    }
    if parsed.active && !parsed.deep {
        return Err(
            "--active só vale com --deep (testes ativos fazem parte da varredura profunda).".into(),
        );
    }
    if parsed.by.is_some() && parsed.client.is_none() && !offer {
        return Err("--por só vale com --cliente (é a assinatura desse PDF).".into());
    }
    let outputs = [
        parsed.client.as_deref(),
        parsed.html.as_deref(),
        parsed.pdf.as_deref(),
        parsed.sarif.as_deref(),
        parsed
            .json
            .as_deref()
            .filter(|j| *j != "-")
            .map(std::path::Path::new),
    ];
    let named: Vec<_> = outputs.iter().flatten().collect();
    if named
        .iter()
        .enumerate()
        .any(|(i, a)| named[..i].iter().any(|b| a == b))
    {
        return Err("Dois relatórios apontam para o mesmo arquivo.".into());
    }
    Ok(parsed)
}

fn parse_rede(mut args: impl Iterator<Item = String>) -> Result<RedeArgs, String> {
    let mut parsed = RedeArgs::default();
    while let Some(arg) = args.next() {
        let flag = arg.as_str();
        match flag {
            "--authorized" | "--autorizado" => parsed.authorized = true,
            "--quiet" | "-q" => parsed.quiet = true,
            "--json" => set(&mut parsed.json, value(&mut args, flag)?, flag)?,
            _ if flag.starts_with('-') && flag != "-" => {
                return Err(format!("Opção desconhecida: {flag}. Use `qypher help`."))
            }
            other => {
                return Err(format!(
                    "Argumento a mais: {other}. `rede` não recebe alvo."
                ))
            }
        }
    }
    Ok(parsed)
}

fn parse_view(mut args: impl Iterator<Item = String>) -> Result<ViewArgs, String> {
    let mut parsed = ViewArgs::default();
    let mut path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        let flag = arg.as_str();
        match flag {
            "--html" => set(&mut parsed.html, value(&mut args, flag)?.into(), flag)?,
            "--pdf" => set(&mut parsed.pdf, value(&mut args, flag)?.into(), flag)?,
            "--sarif" => set(&mut parsed.sarif, value(&mut args, flag)?.into(), flag)?,
            "--cliente" | "--client-pdf" => {
                set(&mut parsed.client, value(&mut args, flag)?.into(), flag)?
            }
            "--por" | "--by" => set(&mut parsed.by, value(&mut args, flag)?, flag)?,
            _ if flag.starts_with('-') => {
                return Err(format!("Opção desconhecida: {flag}. Use `qypher help`."))
            }
            _ => set(&mut path, PathBuf::from(&arg), "RELATÓRIO")?,
        }
    }
    parsed.path = path.ok_or("Informe o relatório: qypher view relatorio.json")?;
    if parsed.by.is_some() && parsed.client.is_none() {
        return Err("--por só vale com --cliente (é a assinatura desse PDF).".into());
    }
    Ok(parsed)
}

/// `qypher triagem` lista; `qypher triagem <ID> <situação>` marca.
#[derive(Debug, Default, PartialEq)]
pub struct TriageArgs {
    pub id: Option<String>,
    pub status: Option<scanner_core::FindingStatus>,
}

fn parse_triage(mut args: impl Iterator<Item = String>) -> Result<TriageArgs, String> {
    let Some(id) = args.next() else {
        return Ok(TriageArgs::default());
    };
    let word = args
        .next()
        .ok_or("Falta a situação: confirmado, falso-positivo, corrigido ou aberto.")?;
    let status = crate::triage::parse_status(&word).ok_or_else(|| {
        format!(
            "Situação desconhecida: {word}. Use confirmado, falso-positivo, corrigido ou aberto."
        )
    })?;
    if let Some(extra) = args.next() {
        return Err(format!("Argumento a mais: {extra}."));
    }
    if !crate::triage::valid_id(&id) {
        return Err(format!(
            "ID inválido: use pelo menos {} caracteres do ID mostrado em /detalhe.",
            crate::triage::MIN_PREFIX
        ));
    }
    Ok(TriageArgs {
        id: Some(id),
        status: Some(status),
    })
}

fn parse_history(args: impl Iterator<Item = String>) -> Result<HistoryArgs, String> {
    let mut parsed = HistoryArgs::default();
    for arg in args {
        match arg.as_str() {
            "--clear" | "--limpar" => parsed.clear = true,
            "--yes" | "--sim" | "-y" => parsed.yes = true,
            other => return Err(format!("Opção desconhecida: {other}. Use `qypher help`.")),
        }
    }
    if parsed.yes && !parsed.clear {
        return Err("--yes só vale com --clear.".into());
    }
    Ok(parsed)
}

/// `1,3` ou `1 3` → [1, 3].
pub fn numbers(text: &str) -> Result<Vec<usize>, String> {
    text.split([',', ' '])
        .filter(|p| !p.is_empty())
        .map(|p| match p.parse::<usize>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("Número de achado inválido: {p}.")),
        })
        .collect()
}

fn parse_prompt(mut args: impl Iterator<Item = String>) -> Result<PromptArgs, String> {
    let mut parsed = PromptArgs::default();
    while let Some(arg) = args.next() {
        let flag = arg.as_str();
        match flag {
            "--for" | "--para" => {
                let name = value(&mut args, flag)?;
                if crate::prompt::Assistant::parse(&name).is_none() {
                    return Err(format!(
                        "Assistente desconhecido: {name}. Use claude, codex ou generico."
                    ));
                }
                set(&mut parsed.assistant, name, flag)?;
            }
            "--only" | "--so" | "--só" => parsed.only.extend(numbers(&value(&mut args, flag)?)?),
            "--copy" | "--copiar" => parsed.copy = true,
            _ if flag.starts_with('-') => {
                return Err(format!("Opção desconhecida: {flag}. Use `qypher help`."))
            }
            _ => set(&mut parsed.path, PathBuf::from(&arg), "RELATÓRIO")?,
        }
    }
    Ok(parsed)
}

fn parse_diff(mut args: impl Iterator<Item = String>) -> Result<DiffArgs, String> {
    let mut files: Vec<PathBuf> = vec![];
    let mut json = None;
    while let Some(arg) = args.next() {
        let flag = arg.as_str();
        match flag {
            "--json" => set(&mut json, value(&mut args, flag)?, flag)?,
            _ if flag.starts_with('-') => {
                return Err(format!("Opção desconhecida: {flag}. Use `qypher help`."))
            }
            _ if files.len() == 2 => return Err(format!("Argumento a mais: {arg}.")),
            _ => files.push(PathBuf::from(&arg)),
        }
    }
    let mut files = files.into_iter();
    match (files.next(), files.next()) {
        (Some(before), Some(after)) => Ok(DiffArgs {
            before,
            after,
            json,
        }),
        _ => Err("Informe dois relatórios: qypher diff antes.json depois.json".into()),
    }
}

fn parse_source(mut args: impl Iterator<Item = String>) -> Result<SourceArgs, String> {
    let mut parsed = SourceArgs::default();
    let mut path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        let flag = arg.as_str();
        match flag {
            "--authorized" | "--autorizado" => parsed.authorized = true,
            "--allow-osv" => parsed.osv = true,
            "--quiet" | "-q" => parsed.quiet = true,
            "--baseline" => set(&mut parsed.baseline, value(&mut args, flag)?.into(), flag)?,
            "--json" | "--output" => set(&mut parsed.json, value(&mut args, flag)?.into(), flag)?,
            "--sarif" => set(&mut parsed.sarif, value(&mut args, flag)?.into(), flag)?,
            _ if flag.starts_with('-') => {
                return Err(format!("Opção desconhecida: {flag}. Use `qypher help`."))
            }
            _ => set(&mut path, PathBuf::from(&arg), "PASTA")?,
        }
    }
    parsed.path = path.ok_or("Informe a pasta: qypher source ./meu-projeto --authorized")?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(|a| a.to_string()))
    }
    #[test]
    fn auditar_runs_everything_without_presuming_authorization() {
        let Command::Scan(a) = run(&["auditar", "meusite.com.br"]).unwrap() else {
            panic!("auditar deve mapear para scan");
        };
        assert!(a.deep && a.active && a.allow_osv && a.offer_client);
        assert_eq!(a.max_requests, Some(250));
        assert!(!a.authorized && !a.private);
        let Command::Scan(a) =
            run(&["auditar", "a.com", "--max-requests", "60", "--por", "Ana"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(a.max_requests, Some(60));
        assert_eq!(a.by.as_deref(), Some("Ana"));
        assert!(run(&["auditar"]).unwrap_err().contains("qypher auditar"));
        // `scan` continua rápida.
        let Command::Scan(a) = run(&["scan", "a.com"]).unwrap() else {
            panic!()
        };
        assert!(!a.deep && !a.active && !a.allow_osv && !a.offer_client);
    }

    #[test]
    fn client_pdf_options_are_checked() {
        assert!(run(&["scan", "a.com", "--por", "Ana"]).is_err());
        assert!(run(&["scan", "a.com", "--cliente", "r.pdf", "--pdf", "r.pdf"]).is_err());
        assert!(run(&["view", "r.json", "--cliente", "c.pdf", "--por", "Ana"]).is_ok());
        assert!(run(&["view", "r.json", "--por", "Ana"]).is_err());
    }

    #[test]
    fn derrube_is_a_deep_active_audit_without_bypassing_authorization() {
        let Command::Scan(a) = run(&["derrube", "https://a.com"]).unwrap() else {
            panic!("derrube deve mapear para scan");
        };
        assert!(a.deep && a.active);
        assert!(!a.authorized, "o atalho nunca presume autorização");
        assert_eq!(a.url, "https://a.com");
    }

    #[test]
    fn scan_accepts_portuguese_and_english_flags() {
        let Command::Scan(a) = run(&[
            "scan",
            "https://a.com",
            "--autorizado",
            "--profundo",
            "--ativo",
            "--caminho",
            "/app",
            "--json",
            "-",
            "--fail-on",
            "medium",
        ])
        .unwrap() else {
            panic!()
        };
        assert!(a.authorized && a.deep && a.active);
        assert_eq!(a.path.as_deref(), Some("/app"));
        assert_eq!(a.json.as_deref(), Some("-"));
        assert_eq!(a.fail_on, Some(FailOn::Medium));
    }
    #[test]
    fn rejects_ambiguous_or_unsafe_input() {
        assert!(run(&["scan"]).is_err(), "sem URL");
        assert!(run(&["scan", "https://a.com", "https://b.com"]).is_err());
        assert!(run(&["scan", "https://a.com", "--execute"]).is_err());
        assert!(run(&["scan", "https://a.com", "--json"]).is_err());
        assert!(run(&["scan", "https://a.com", "--json", "--deep"]).is_err());
        assert!(run(&["scan", "https://a.com", "--active"]).is_err());
        assert!(run(&["scan", "https://a.com", "--html", "r", "--pdf", "r"]).is_err());
        assert!(run(&["scan", "https://a.com", "--max-requests", "x"]).is_err());
        assert!(run(&["scan", "https://a.com", "--fail-on", "crit"]).is_err());
        assert!(run(&["deploy"]).is_err());
    }
    #[test]
    fn allow_host_accepts_only_known_backends_with_deep() {
        let Command::Scan(a) = run(&[
            "scan",
            "https://a.com",
            "--deep",
            "--allow-host",
            "ABCDEFGHIJKLMNOPQRST.supabase.co",
            "--permitir-host",
            "app.appspot.com",
        ])
        .unwrap() else {
            panic!("scan")
        };
        assert_eq!(
            a.allow_hosts,
            vec!["abcdefghijklmnopqrst.supabase.co", "app.appspot.com"]
        );
        assert!(run(&["scan", "https://a.com", "--allow-host", "x.supabase.co"]).is_err());
        for bad in [
            "https://x.supabase.co",
            "evil.com",
            "x.supabase.co/rest",
            "x.supabase.co.evil.com",
        ] {
            assert!(
                run(&["scan", "https://a.com", "--deep", "--allow-host", bad]).is_err(),
                "{bad}"
            );
        }
        assert!(run(&[
            "scan",
            "https://a.com",
            "--deep",
            "--allow-host",
            "x.supabase.co",
            "--allow-host",
            "x.supabase.co"
        ])
        .is_err());
    }

    #[test]
    fn view_and_diff_take_report_files() {
        let Command::View(v) = run(&["ver", "a.json", "--html", "a.html"]).unwrap() else {
            panic!("view")
        };
        assert_eq!(v.path, PathBuf::from("a.json"));
        assert_eq!(v.html, Some(PathBuf::from("a.html")));
        assert!(run(&["view"]).is_err());
        assert!(run(&["view", "a.json", "b.json"]).is_err());
        let Command::Diff(d) = run(&["comparar", "a.json", "b.json", "--json", "-"]).unwrap()
        else {
            panic!("diff")
        };
        assert_eq!((d.before, d.after), ("a.json".into(), "b.json".into()));
        assert_eq!(d.json.as_deref(), Some("-"));
        assert!(run(&["diff", "a.json"]).is_err());
        assert!(run(&["diff", "a.json", "b.json", "c.json"]).is_err());
        assert!(matches!(run(&["doctor"]), Ok(Command::Doctor)));
        assert!(run(&["doctor", "x"]).is_err());
    }

    #[test]
    fn source_requires_a_single_folder() {
        assert!(run(&["source"]).is_err());
        assert!(run(&["source", "a", "b"]).is_err());
        let Command::Source(s) =
            run(&["source", ".", "--authorized", "--sarif", "x.sarif"]).unwrap()
        else {
            panic!()
        };
        assert!(s.authorized);
        assert_eq!(s.sarif, Some(PathBuf::from("x.sarif")));
    }
    #[test]
    fn no_arguments_opens_the_menu() {
        assert!(matches!(run(&[]), Ok(Command::Menu)));
        assert!(matches!(run(&["ajuda"]), Ok(Command::Help)));
        assert!(matches!(run(&["--version"]), Ok(Command::Version)));
    }
}
