//! Sessão interativa: `qypher` sem argumentos, num terminal. Uma caixa de entrada fica no
//! fim da tela; o que você digita vira comando (`/auditar site.com`) ou, se for um endereço,
//! uma auditoria no modo da sessão. A saída dos comandos rola acima da caixa, como numa
//! conversa. Tudo passa pelos mesmos caminhos da linha de comando (`crate::run`), com as
//! mesmas travas: a autorização é perguntada uma vez por site em cada sessão.
use crate::args::{self, Command};
use crate::term::Stream;
use crate::ui::{self, Style};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    queue,
    style::Print,
    terminal::{self, Clear, ClearType},
};
use scanner_core::{Finding, Project, Scan, ENGINE_VERSION};
use scanner_source::headless;
use std::collections::BTreeSet;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Última auditoria desta execução, para `/achados`, `/detalhe` e `/relatorio`.
pub struct Last {
    pub project: Project,
    pub scan: Scan,
    pub redacted: bool,
}

pub static LAST: Mutex<Option<Last>> = Mutex::new(None);
/// Último relatório HTML ou PDF do cliente salvo, para `/abrir`.
pub static LAST_REPORT: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn available() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

struct Slash {
    name: &'static str,
    usage: &'static str,
    about: &'static str,
}

const SLASH: &[Slash] = &[
    Slash {
        name: "/auditar",
        usage: "<site> [opções]",
        about: "Auditoria completa do site; no fim, oferece o PDF para o cliente",
    },
    Slash {
        name: "/profunda",
        usage: "<site>",
        about: "Auditoria profunda: arquivos expostos, bundles JS, source maps",
    },
    Slash {
        name: "/modo",
        usage: "rápida | profunda | ativa | completa",
        about: "Modo usado quando você cola só o endereço",
    },
    Slash {
        name: "/achados",
        usage: "[alta | api | segredos…]",
        about: "Lista os achados da última auditoria (filtra por severidade ou categoria)",
    },
    Slash {
        name: "/detalhe",
        usage: "<número>",
        about: "Mostra um achado por completo",
    },
    Slash {
        name: "/triagem",
        usage: "<número | ID> <situação>",
        about: "Marca um achado: confirmado, falso-positivo, corrigido ou aberto",
    },
    Slash {
        name: "/inventario",
        usage: "",
        about: "Páginas, formulários, parâmetros e tecnologias da última auditoria",
    },
    Slash {
        name: "/relatorio",
        usage: "html | pdf | json | sarif [arquivo]",
        about: "Salva a última auditoria",
    },
    Slash {
        name: "/cliente",
        usage: "[arquivo.pdf]",
        about: "PDF da última auditoria para enviar ao cliente, em linguagem comum",
    },
    Slash {
        name: "/abrir",
        usage: "",
        about: "Abre o último relatório HTML ou PDF do cliente",
    },
    Slash {
        name: "/prompt",
        usage: "[claude | codex] [números]",
        about: "Copia um prompt de correção para colar no seu assistente de IA",
    },
    Slash {
        name: "/historico",
        usage: "[número | limpar]",
        about: "Auditorias salvas neste computador; /historico 2 abre uma delas",
    },
    Slash {
        name: "/rede",
        usage: "",
        about: "Inventário da rede local: aparelhos, fabricante e riscos (não altera nada)",
    },
    Slash {
        name: "/codigo",
        usage: "<pasta>",
        about: "Gate pré-deploy do código de uma pasta (só leitura)",
    },
    Slash {
        name: "/ver",
        usage: "<relatório.json>",
        about: "Mostra um relatório salvo",
    },
    Slash {
        name: "/comparar",
        usage: "[antes.json depois.json]",
        about: "Sem arquivos: compara a última auditoria com a anterior do mesmo site",
    },
    Slash {
        name: "/atualizar",
        usage: "",
        about: "Baixa e instala a versão nova do qypher",
    },
    Slash {
        name: "/diagnostico",
        usage: "",
        about: "PATH, cores, ícones e Tab",
    },
    Slash {
        name: "/limpar",
        usage: "",
        about: "Limpa a tela",
    },
    Slash {
        name: "/ajuda",
        usage: "",
        about: "Comandos e atalhos",
    },
    Slash {
        name: "/sair",
        usage: "",
        about: "Encerra o Qypher",
    },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Quick,
    Deep,
    Active,
    /// Tudo: profunda, testes ativos, OSV e o maior orçamento.
    Full,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Mode::Quick => "rápida",
            Mode::Deep => "profunda",
            Mode::Active => "profunda + ativos",
            Mode::Full => "completa",
        }
    }
    /// ` rápida ` em selo colorido (verde, dourado, laranja).
    fn pill(self, style: &Style) -> String {
        let label = format!(" {} ", self.label());
        if !style.color_enabled() {
            return format!("[{}]", self.label());
        }
        match self {
            Mode::Quick => style.green(&style.bold(&label)),
            Mode::Deep => style.accent(&style.bold(&label)),
            Mode::Active | Mode::Full => style.yellow(&style.bold(&label)),
        }
    }
}

struct Session {
    mode: Mode,
    history: Vec<String>,
    /// Origens que a pessoa confirmou poder auditar nesta sessão.
    authorized: BTreeSet<String>,
}

/// Linha em edição e o que foi desenhado da caixa.
#[derive(Default)]
struct Editor {
    text: Vec<char>,
    cursor: usize,
    /// Posição no histórico ao navegar com ↑↓ (`None` = linha nova).
    browsing: Option<usize>,
    draft: Vec<char>,
    selected: usize,
    /// Linha da caixa em que o cursor ficou no último desenho.
    row: u16,
    drawn: bool,
    notice: Option<String>,
    last_interrupt: Option<Instant>,
}

enum Action {
    None,
    Submit(String),
    Exit,
}

impl Editor {
    fn line(&self) -> String {
        self.text.iter().collect()
    }
    fn set(&mut self, text: &str) {
        self.text = text.chars().collect();
        self.cursor = self.text.len();
        self.selected = 0;
    }
    fn clear(&mut self) {
        self.set("");
        self.browsing = None;
    }
    /// Comandos `/` que combinam com o que foi digitado (só antes do primeiro espaço).
    fn suggestions(&self) -> Vec<&'static Slash> {
        let line = self.line();
        // Navegando no histórico, as setas são do histórico.
        if self.browsing.is_some() || !line.starts_with('/') || line.contains(' ') {
            return vec![];
        }
        let typed = fold(&line);
        SLASH
            .iter()
            .filter(|s| fold(s.name).starts_with(&typed))
            .collect()
    }
    fn insert(&mut self, c: char) {
        let c = if c == '\n' || c == '\r' || c == '\t' {
            ' '
        } else {
            c
        };
        self.text.insert(self.cursor, c);
        self.cursor += 1;
        self.selected = 0;
        self.browsing = None;
        self.notice = None;
    }

    fn key(&mut self, key: KeyEvent, session: &Session) -> Action {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let suggestions = self.suggestions();
        if !matches!(key.code, KeyCode::Char('c')) || !ctrl {
            self.last_interrupt = None;
        }
        match key.code {
            KeyCode::Char('c') if ctrl && !alt => {
                if !self.text.is_empty() {
                    self.clear();
                } else if self
                    .last_interrupt
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
                {
                    return Action::Exit;
                } else {
                    self.last_interrupt = Some(Instant::now());
                    self.notice = Some("Pressione Ctrl+C de novo para sair".into());
                }
            }
            KeyCode::Char('d') if ctrl && !alt && self.text.is_empty() => return Action::Exit,
            KeyCode::Char('u') if ctrl && !alt => {
                self.text.drain(..self.cursor);
                self.cursor = 0;
            }
            KeyCode::Char('w') if ctrl && !alt => {
                let mut start = self.cursor;
                while start > 0 && self.text[start - 1] == ' ' {
                    start -= 1;
                }
                while start > 0 && self.text[start - 1] != ' ' {
                    start -= 1;
                }
                self.text.drain(start..self.cursor);
                self.cursor = start;
            }
            KeyCode::Char('a') if ctrl && !alt => self.cursor = 0,
            KeyCode::Char('e') if ctrl && !alt => self.cursor = self.text.len(),
            KeyCode::Char('l') if ctrl && !alt => return Action::Submit("/limpar".into()),
            // AltGr chega como Ctrl+Alt no Windows (@, \ e outros no teclado ABNT).
            KeyCode::Char(c) if !ctrl || alt => self.insert(c),
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.text.remove(self.cursor);
                self.selected = 0;
                self.browsing = None;
            }
            KeyCode::Delete if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            KeyCode::Left if self.cursor > 0 => self.cursor -= 1,
            KeyCode::Right if self.cursor < self.text.len() => self.cursor += 1,
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            KeyCode::Esc => self.clear(),
            KeyCode::Up if !suggestions.is_empty() => {
                self.selected = (self.selected + suggestions.len() - 1) % suggestions.len();
            }
            KeyCode::Down if !suggestions.is_empty() => {
                self.selected = (self.selected + 1) % suggestions.len();
            }
            KeyCode::Up => {
                if session.history.is_empty() {
                    return Action::None;
                }
                let next = match self.browsing {
                    None => {
                        self.draft = self.text.clone();
                        session.history.len() - 1
                    }
                    Some(0) => 0,
                    Some(i) => i - 1,
                };
                self.browsing = Some(next);
                let entry = session.history[next].clone();
                self.set(&entry);
            }
            KeyCode::Down => match self.browsing {
                Some(i) if i + 1 < session.history.len() => {
                    self.browsing = Some(i + 1);
                    let entry = session.history[i + 1].clone();
                    self.set(&entry);
                }
                Some(_) => {
                    self.browsing = None;
                    let draft: String = self.draft.iter().collect();
                    self.set(&draft);
                }
                None => {}
            },
            KeyCode::Tab if !suggestions.is_empty() => {
                let pick = suggestions[self.selected.min(suggestions.len() - 1)];
                self.set(&format!("{} ", pick.name));
            }
            KeyCode::Enter => {
                if let Some(pick) = suggestions.get(self.selected) {
                    if pick.usage.is_empty() || pick.usage.starts_with('[') {
                        let line = pick.name.to_string();
                        self.clear();
                        return Action::Submit(line);
                    }
                    self.set(&format!("{} ", pick.name));
                    return Action::None;
                }
                let line = self.line();
                self.clear();
                return Action::Submit(line);
            }
            _ => {}
        }
        Action::None
    }

    /// Volta ao começo da caixa desenhada e apaga dali para baixo.
    fn erase(&mut self, out: &mut impl Write) -> std::io::Result<()> {
        if self.drawn {
            if self.row > 0 {
                queue!(out, cursor::MoveUp(self.row))?;
            }
            queue!(
                out,
                cursor::MoveToColumn(0),
                Clear(ClearType::FromCursorDown)
            )?;
            self.drawn = false;
            self.row = 0;
        }
        Ok(())
    }

    fn draw(
        &mut self,
        out: &mut impl Write,
        style: &Style,
        session: &Session,
    ) -> std::io::Result<()> {
        self.erase(out)?;
        let columns = terminal::size().map_or(80, |(c, _)| c as usize);
        let width = columns.saturating_sub(1).max(24);
        let [tl, tr, bl, br, h, v] = style.icons.frame;
        let room = width - 6; // "│ " + "> " + " │"
        let mut lines: Vec<String> = vec![style.frame(&format!("{tl}{}{tr}", h.repeat(width - 2)))];
        let rows = self.text.len() / room + 1;
        for row in 0..rows {
            let prompt = if row == 0 {
                style.accent(&style.bold(">"))
            } else {
                " ".into()
            };
            let chunk: String = self.text.iter().skip(row * room).take(room).collect();
            let body = if self.text.is_empty() {
                let hint = "Cole o endereço de um site ou digite / para ver os comandos";
                let hint: String = hint.chars().take(room).collect();
                format!(
                    "{}{}",
                    style.dim(&hint),
                    " ".repeat(room - hint.chars().count())
                )
            } else {
                format!("{chunk}{}", " ".repeat(room - chunk.chars().count()))
            };
            lines.push(format!(
                "{} {prompt} {body} {}",
                style.frame(v),
                style.frame(v)
            ));
        }
        lines.push(style.frame(&format!("{bl}{}{br}", h.repeat(width - 2))));
        let suggestions = self.suggestions();
        if suggestions.is_empty() {
            const HINT: &str = "  / comandos · ↑↓ histórico · Esc limpa · Ctrl+C sai";
            let (left, left_len) = match &self.notice {
                Some(n) => (style.yellow(&format!("  {n}")), n.chars().count() + 2),
                None => (style.dim(HINT), HINT.chars().count()),
            };
            let label = session.mode.label();
            let right_len = "modo ".len() + label.chars().count() + 2;
            let right = format!("{} {}", style.dim("modo"), session.mode.pill(style));
            let gap = width.saturating_sub(left_len + right_len);
            lines.push(format!("{left}{}{right}", " ".repeat(gap)));
        } else {
            let selected = self.selected.min(suggestions.len() - 1);
            let marker = style.icons.arrow;
            for (i, s) in suggestions.iter().take(9).enumerate() {
                let name = format!("{:<13}", s.name);
                let about: String = s.about.chars().take(width.saturating_sub(20)).collect();
                if i == selected {
                    lines.push(format!(
                        " {} {} {}",
                        style.accent(marker),
                        style.accent(&style.bold(&name)),
                        about
                    ));
                } else {
                    lines.push(format!("   {} {}", name, style.dim(&about)));
                }
            }
        }
        let text = lines.join("\r\n");
        queue!(out, Print(text))?;
        // Cursor dentro da caixa: linha 1 + posição/room, coluna 4 + resto.
        let total = lines.len() as u16;
        let row = 1 + (self.cursor / room) as u16;
        let up = total - 1 - row;
        if up > 0 {
            queue!(out, cursor::MoveUp(up))?;
        }
        queue!(out, cursor::MoveToColumn((4 + self.cursor % room) as u16))?;
        self.row = row;
        self.drawn = true;
        out.flush()
    }
}

/// Minúsculas e sem acento, para comparar comandos (`/relatório` = `/relatorio`).
fn fold(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .map(|c| match c {
            'á' | 'à' | 'â' | 'ã' => 'a',
            'é' | 'ê' => 'e',
            'í' => 'i',
            'ó' | 'ô' | 'õ' => 'o',
            'ú' => 'u',
            'ç' => 'c',
            other => other,
        })
        .collect()
}

/// Divide como um shell simples: espaços separam, aspas agrupam.
fn split(line: &str) -> Vec<String> {
    let mut out = vec![];
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => current.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started || !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            (None, c) => current.push(c),
        }
    }
    if started || !current.is_empty() {
        out.push(current);
    }
    out
}

fn looks_like_target(text: &str) -> bool {
    !text.contains(char::is_whitespace)
        && (text.contains("://")
            || text.starts_with("localhost")
            || (text.contains('.') && !text.starts_with('.') && !text.contains('\\')))
}

/// Nome de arquivo que ainda não existe: `qypher-site.com-20261210-1940.html`.
pub fn fresh_name(host: &str, extension: &str) -> PathBuf {
    fresh_file("qypher", host, extension)
}

/// O mesmo, com outro começo de nome.
pub fn fresh_file(prefix: &str, host: &str, extension: &str) -> PathBuf {
    let safe: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M");
    let base = format!("{prefix}-{safe}-{stamp}");
    let mut candidate = PathBuf::from(format!("{base}.{extension}"));
    let mut n = 2;
    while std::fs::symlink_metadata(&candidate).is_ok() {
        candidate = PathBuf::from(format!("{base}-{n}.{extension}"));
        n += 1;
    }
    candidate
}

pub fn open(path: &Path) -> bool {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    let result = std::process::Command::new("explorer").arg(&path).spawn();
    #[cfg(target_os = "macos")]
    let result = std::process::Command::new("open").arg(&path).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let result = std::process::Command::new("xdg-open").arg(&path).spawn();
    result.is_ok()
}

/// Caixa da largura do terminal, como a de entrada: (texto puro, texto com cor) por linha.
fn panel(style: &Style, lines: &[(String, String)]) -> String {
    let columns = terminal::size().map_or(80, |(c, _)| c as usize);
    let width = columns.saturating_sub(1).max(24);
    let inner = width - 4;
    let [tl, tr, bl, br, h, v] = style.icons.frame;
    let mut out = format!(
        "{}\n",
        style.frame(&format!("{tl}{}{tr}", h.repeat(width - 2)))
    );
    for (plain, painted) in lines {
        let count = plain.chars().count();
        let body = if count > inner {
            let cut: String = plain.chars().take(inner - 1).collect();
            format!("{cut}{}", style.icons.ellipsis)
        } else {
            format!("{painted}{}", " ".repeat(inner - count))
        };
        out.push_str(&format!("{} {body} {}\n", style.frame(v), style.frame(v)));
    }
    out.push_str(&format!(
        "{}\n",
        style.frame(&format!("{bl}{}{br}", h.repeat(width - 2)))
    ));
    out
}

/// Logo em pixel art, revelado linha a linha como num terminal antigo. Só num terminal
/// com símbolos de bloco; em janelas estreitas, só o "Q".
fn splash(style: &Style) {
    let Some(depth) = style.art_depth() else {
        return;
    };
    let columns = terminal::size().map_or(80, |(c, _)| c as usize);
    let width = if columns >= crate::art::LOGO_WIDTH + 4 {
        crate::art::LOGO_WIDTH
    } else if columns >= crate::art::MARK_WIDTH + 4 {
        crate::art::MARK_WIDTH
    } else {
        return;
    };
    let mut out = std::io::stdout();
    let _ = writeln!(out);
    for line in crate::art::lines(depth, width) {
        let _ = writeln!(out, "  {}", line.trim_end());
        let _ = out.flush();
        std::thread::sleep(Duration::from_millis(28));
    }
}

fn welcome(style: &Style) -> String {
    let folder = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let icons = style.icons;
    let spark = icons.logo;
    let title = format!("{spark} Bem-vindo ao Qypher {ENGINE_VERSION}");
    let line = |text: &str| (text.to_string(), text.to_string());
    let tagline = "Auditoria de segurança de sites · roda no seu computador, sem conta";
    let mut out = panel(
        style,
        &[
            (
                title,
                format!(
                    "{} {} {}",
                    style.accent(spark),
                    style.bold("Bem-vindo ao"),
                    style.accent(&style.bold(&format!("Qypher {ENGINE_VERSION}")))
                ),
            ),
            line(""),
            (format!("  {tagline}"), format!("  {}", style.dim(tagline))),
            (
                format!("  pasta  {folder}"),
                format!("  {}  {folder}", style.dim("pasta")),
            ),
        ],
    );
    out.push('\n');
    out.push_str(&format!(" {}\n", style.bold("Para começar")));
    let tips: [(&str, &str); 4] = [
        (
            "meusite.com.br",
            "cole o endereço para uma auditoria rápida",
        ),
        (
            "/auditar meusite.com.br",
            "auditoria completa: arquivos expostos, chaves vazadas, melhorias",
        ),
        ("/cliente", "gera o PDF para enviar ao cliente"),
        (
            "/achados  /detalhe 1",
            "mostram o resultado · /relatorio html salva",
        ),
    ];
    for (command, about) in tips {
        out.push_str(&format!(
            "  {} {} {}\n",
            style.frame(icons.item),
            style.accent(command),
            style.dim(about)
        ));
    }
    out.push('\n');
    out
}

fn help(style: &Style) -> String {
    let mut out = style.rule("COMANDOS", "1;accent");
    for s in SLASH {
        out.push_str(&format!(
            "  {} {}\n",
            style.accent(&format!("{:<13}", s.name)),
            style.dim(s.usage)
        ));
        out.push_str(&style.wrap(s.about, 16));
    }
    out.push('\n');
    out.push_str(&style.rule("ATALHOS", "1;accent"));
    for (key, what) in [
        ("Enter", "executa · com a lista aberta, escolhe o comando"),
        ("Tab", "completa o comando"),
        ("↑ ↓", "histórico · com a lista aberta, navega"),
        ("Esc", "limpa a linha"),
        ("Ctrl+L", "limpa a tela"),
        (
            "Ctrl+C",
            "limpa a linha; duas vezes sai · durante a auditoria, cancela",
        ),
    ] {
        out.push_str(&format!(
            "  {} {}\n",
            style.accent(&format!("{key:<13}")),
            style.dim(what)
        ));
    }
    out.push_str(&style.dim(&style.wrap(
        "Os comandos do terminal também funcionam aqui sem o `qypher` na frente: scan, source, view, diff, doctor.",
        2,
    )));
    out
}

/// Detalhe completo de um achado.
fn detail(style: &Style, index: usize, f: &Finding) -> String {
    let mut out = format!(
        "{} {} {}\n",
        style.badge(&f.severity),
        style.accent(&style.bold(&format!("#{index}"))),
        style.dim(&f.detector_id)
    );
    out.push_str(&ui::finding(style, f, None));
    for (label, text) in [
        ("O que é", f.description.as_str()),
        ("Por que importa", f.explanation.as_str()),
        ("Impacto", f.impact.as_str()),
        ("Como confirmar", f.verification.as_str()),
    ] {
        if !text.is_empty() && !(label == "Impacto" && text == f.explanation) {
            out.push_str(&format!("  {}\n", style.accent(&style.bold(label))));
            out.push_str(&style.wrap(text, 4));
        }
    }
    if let Some(c) = &f.cvss {
        out.push_str(&format!(
            "  {}\n",
            style.accent(&style.bold(&format!("CVSS {:.1}", c.score)))
        ));
        out.push_str(&style.dim(&style.wrap(&c.vector, 4)));
        if !c.justification.is_empty() {
            out.push_str(&style.wrap(&c.justification, 4));
        }
    }
    if !f.references.is_empty() {
        out.push_str(&format!("  {}\n", style.accent(&style.bold("Referências"))));
        for r in &f.references {
            out.push_str(&style.dim(&style.wrap(&format!("{} {r}", style.icons.item), 4)));
        }
    }
    out.push_str(&style.dim(&style.wrap(
        &format!("Alarme falso? /triagem {index} falso-positivo · já corrigiu? /triagem {index} corrigido"),
        2,
    )));
    out
}

fn sorted(scan: &Scan) -> Vec<Finding> {
    crate::commands::ordered(scan)
}

/// `/prompt [claude|codex] [números]`: copia o prompt de correção da última auditoria.
fn fix_prompt(rest: &[String], style: &Style) {
    let last = LAST.lock().unwrap();
    let Some(last) = last.as_ref() else {
        warn(
            style,
            "Nenhuma auditoria nesta sessão ainda. Audite um site ou abra uma do /historico.",
        );
        return;
    };
    let mut assistant = crate::prompt::Assistant::Generic;
    let mut only = vec![];
    for word in rest {
        if let Some(a) = crate::prompt::Assistant::parse(word) {
            assistant = a;
            continue;
        }
        match crate::args::numbers(word) {
            Ok(n) => only.extend(n),
            Err(e) => return warn(style, &format!("{e} Use: /prompt claude 1 3")),
        }
    }
    let findings = match crate::commands::pick(&last.scan, &only) {
        Ok(f) => f,
        Err(e) => return warn(style, &e),
    };
    let refs: Vec<&Finding> = findings.iter().collect();
    let text = crate::prompt::build(&last.scan.config.url, &refs, assistant);
    let what = ui::plural(findings.len(), "achado", "achados");
    match crate::prompt::copy(&text) {
        Ok(()) => {
            done(
                style,
                &format!("Prompt copiado com {what}. Cole no Claude Code, no Codex ou no seu assistente."),
            );
            println!(
                "{}",
                style.dim("  Nada foi enviado: o texto só foi para a sua área de transferência.")
            );
        }
        Err(e) => {
            let host = url::Url::parse(&last.scan.config.url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "alvo".into());
            let path = fresh_name(&format!("{host}-prompt"), "md");
            match scanner_source::headless::save_new(&path, text.as_bytes()) {
                Ok(()) => done(
                    style,
                    &format!(
                        "Não deu para copiar ({e}); salvei o prompt em {}",
                        path.display()
                    ),
                ),
                Err(err) => warn(style, &err),
            }
        }
    }
}

/// `/historico`, `/historico <n>` (abre como a última auditoria) e `/historico limpar`.
fn history(rest: &[String], style: &Style) {
    let entries = crate::history::entries();
    match rest.first().map(|w| fold(w)).as_deref() {
        None => {
            if entries.is_empty() {
                warn(
                    style,
                    "Nenhuma auditoria salva ainda. Elas aparecem aqui depois de cada auditoria.",
                );
                return;
            }
            println!(
                "{} {}",
                style.bold(&ui::plural(
                    entries.len(),
                    "auditoria salva",
                    "auditorias salvas"
                )),
                style.dim(&format!("{} 1 = a mais recente", style.icons.bullet))
            );
            print!("{}", crate::commands::history_list(style, &entries));
            println!(
                "{}",
                style.dim("  /historico <n> abre uma delas · /historico limpar apaga todas")
            );
        }
        Some("limpar" | "clear") => {
            if entries.is_empty() {
                done(style, "O histórico já está vazio.");
                return;
            }
            if !ui::confirm(&format!(
                "Apagar as {} auditorias salvas neste computador?",
                entries.len()
            )) {
                warn(style, "Nada foi apagado.");
                return;
            }
            match crate::history::clear() {
                Ok(n) => done(
                    style,
                    &ui::plural(n, "auditoria apagada", "auditorias apagadas"),
                ),
                Err(e) => warn(style, &e),
            }
        }
        Some(word) => match word
            .parse::<usize>()
            .ok()
            .and_then(|n| entries.into_iter().nth(n.wrapping_sub(1)))
        {
            Some(entry) => {
                let scope = crate::commands::scope_label(&entry.scan.config);
                let total = entry.scan.findings.len();
                *LAST.lock().unwrap() = Some(Last {
                    project: entry.project,
                    scan: entry.scan,
                    redacted: true,
                });
                done(
                    style,
                    &format!(
                        "Aberta a auditoria de {scope} ({}). Use /achados, /detalhe, /relatorio ou /prompt.",
                        ui::plural(total, "achado", "achados")
                    ),
                );
                println!("{}", style.dim(&format!("  {}", entry.path.display())));
            }
            None => warn(
                style,
                "Use /historico para ver os números, e /historico 2 para abrir uma.",
            ),
        },
    }
}

/// `/comparar` sem arquivos: a última auditoria contra a anterior do mesmo site.
fn compare_last(style: &Style) {
    let current = LAST.lock().unwrap().as_ref().map(|l| l.scan.clone());
    let Some(current) = current else {
        warn(
            style,
            "Audite um site primeiro; depois de corrigir, audite de novo e use /comparar.",
        );
        return;
    };
    let Some(previous) = crate::history::previous(&current) else {
        warn(
            style,
            "Ainda não há uma auditoria anterior deste site no histórico. Audite de novo depois de corrigir.",
        );
        return;
    };
    match crate::commands::comparison(style, previous, current) {
        Ok((_, text)) => print!("{text}"),
        Err(e) => warn(style, &e),
    }
}

fn warn(style: &Style, text: &str) {
    print!(
        "{}",
        style.yellow(&style.wrap(&format!("{} {text}", style.icons.warn), 0))
    );
}

fn done(style: &Style, text: &str) {
    print!(
        "{}",
        style.green(&style.wrap(&format!("{} {text}", style.icons.ok), 0))
    );
}

/// Executa uma linha digitada. Devolve `false` para encerrar a sessão.
async fn execute(line: &str, session: &mut Session, style: &Style) -> bool {
    let mut words = split(line);
    if words.is_empty() {
        return true;
    }
    if words[0] == "qypher" {
        words.remove(0);
        if words.is_empty() {
            return true;
        }
    }
    let first = fold(&words[0]);
    // Comandos da linha de comando sem a barra: `scan site.com --deep`.
    if !first.starts_with('/') {
        if looks_like_target(&words[0]) && words.len() == 1 {
            return audit(words, session, style, session.mode).await;
        }
        if args::parse(words.clone()).is_ok() && first != "help" && first != "ajuda" {
            match first.as_str() {
                "scan" => return audit(words[1..].to_vec(), session, style, Mode::Quick).await,
                "auditar" | "audit" => {
                    return audit(words[1..].to_vec(), session, style, Mode::Full).await
                }
                _ => {}
            }
            if let Ok(command) = args::parse(words) {
                crate::run(command).await;
            }
            return true;
        }
        if first == "help" || first == "ajuda" {
            print!("{}", help(style));
            return true;
        }
        warn(
            style,
            "Não entendi. Cole o endereço de um site ou digite / para ver os comandos.",
        );
        return true;
    }
    let rest = words[1..].to_vec();
    match first.as_str() {
        "/sair" | "/exit" | "/quit" => return false,
        "/ajuda" | "/help" | "/?" => print!("{}", help(style)),
        "/limpar" | "/clear" => {
            let _ = crossterm::execute!(
                std::io::stdout(),
                Clear(ClearType::All),
                Clear(ClearType::Purge),
                cursor::MoveTo(0, 0)
            );
        }
        "/auditar" | "/audit" => return audit(rest, session, style, Mode::Full).await,
        "/scan" => return audit(rest, session, style, session.mode).await,
        "/cliente" | "/client" => client_pdf(rest, style),
        "/profunda" | "/deep" => return audit(rest, session, style, Mode::Deep).await,
        "/modo" | "/mode" => match rest.first().map(|m| fold(m)).as_deref() {
            Some("rapida" | "quick") => session.mode = Mode::Quick,
            Some("profunda" | "deep") => session.mode = Mode::Deep,
            Some("ativa" | "ativo" | "active") => session.mode = Mode::Active,
            Some("completa" | "full") => session.mode = Mode::Full,
            _ => warn(
                style,
                "Use /modo rápida, /modo profunda, /modo ativa ou /modo completa.",
            ),
        },
        "/achados" | "/findings" => findings(style, &rest.join(" ")),
        "/triagem" | "/triage" => triage(style, &rest),
        "/detalhe" | "/detail" => {
            let last = LAST.lock().unwrap();
            match (
                last.as_ref(),
                rest.first()
                    .and_then(|n| n.trim_start_matches('#').parse::<usize>().ok()),
            ) {
                (None, _) => warn(style, "Nenhuma auditoria nesta sessão ainda."),
                (Some(_), None) => warn(
                    style,
                    "Use /detalhe <número> (veja os números em /achados).",
                ),
                (Some(last), Some(n)) => match sorted(&last.scan).get(n.wrapping_sub(1)) {
                    Some(f) => print!("{}", detail(style, n, f)),
                    None => warn(style, &format!("Não há achado #{n}.")),
                },
            }
        }
        "/inventario" | "/inventário" | "/inventory" => {
            let last = LAST.lock().unwrap();
            match last.as_ref() {
                None => warn(style, "Nenhuma auditoria nesta sessão ainda."),
                Some(last) => print!("{}", ui::inventory(style, &last.scan.inventory)),
            }
        }
        "/relatorio" | "/report" => report(rest, style),
        "/abrir" | "/open" => {
            let path = LAST_REPORT.lock().unwrap().clone();
            match path {
                Some(p) if p.is_file() => {
                    if open(&p) {
                        done(style, &format!("Abrindo {}", p.display()));
                    } else {
                        warn(style, &format!("Abra manualmente: {}", p.display()));
                    }
                }
                _ => warn(
                    style,
                    "Nenhum relatório ainda. Salve um com /relatorio html ou /cliente.",
                ),
            }
        }
        "/rede" | "/network" => run_argv([vec!["rede".to_string()], rest].concat()).await,
        "/codigo" | "/source" => {
            let mut argv = vec!["source".to_string()];
            argv.extend(if rest.is_empty() {
                vec![".".to_string()]
            } else {
                rest
            });
            run_argv(argv).await;
        }
        "/ver" | "/view" => run_argv([vec!["view".to_string()], rest].concat()).await,
        "/comparar" | "/diff" if rest.is_empty() => compare_last(style),
        "/comparar" | "/diff" => run_argv([vec!["diff".to_string()], rest].concat()).await,
        "/prompt" => fix_prompt(&rest, style),
        "/historico" | "/histórico" | "/history" => history(&rest, style),
        "/diagnostico" | "/doctor" => run_argv(vec!["doctor".into()]).await,
        "/atualizar" | "/update" => match crate::update::install(false).await {
            Ok(Some(exe)) => {
                // Reabre a sessão já na versão nova; esta só espera e sai com o mesmo código.
                println!("Reabrindo o qypher na versão nova…");
                match std::process::Command::new(&exe).status() {
                    Ok(status) => std::process::exit(status.code().unwrap_or(0)),
                    Err(_) => warn(
                        style,
                        "Atualizado, mas não deu para reabrir sozinho. Feche e abra o qypher.",
                    ),
                }
            }
            Ok(None) => {}
            Err(e) => warn(style, &e),
        },
        other => warn(
            style,
            &format!("Comando desconhecido: {other}. Digite / para ver a lista."),
        ),
    }
    true
}

async fn run_argv(argv: Vec<String>) {
    match args::parse(argv) {
        Ok(command) => {
            crate::run(command).await;
        }
        Err(e) => eprintln!("qypher: {e}"),
    }
}

/// Auditoria a partir da sessão: aplica o modo, pergunta a autorização uma vez por site.
async fn audit(mut rest: Vec<String>, session: &mut Session, style: &Style, mode: Mode) -> bool {
    let Some(target) = rest.iter().find(|w| !w.starts_with('-')).cloned() else {
        warn(style, "Informe o site: /auditar meusite.com.br");
        return true;
    };
    // Endereço local sem esquema: servidores de desenvolvimento quase nunca têm HTTPS.
    let bare_local = !target.contains("://")
        && crate::normalize_target(&target).is_ok_and(|u| {
            scanner_core::presets::is_private_host(u.host_str().unwrap_or_default())
        });
    let target = if bare_local {
        let with_scheme = format!("http://{target}");
        for word in rest.iter_mut() {
            if *word == target {
                *word = with_scheme.clone();
            }
        }
        with_scheme
    } else {
        target
    };
    let url = match crate::normalize_target(&target) {
        Ok(url) => url,
        Err(e) => {
            warn(style, &e);
            return true;
        }
    };
    let has = |rest: &[String], flags: &[&str]| rest.iter().any(|w| flags.contains(&w.as_str()));
    // `auditar` já liga tudo sozinho (`args::parse_audit`).
    let full = mode == Mode::Full;
    if matches!(mode, Mode::Deep | Mode::Active) && !has(&rest, &["--deep", "--profundo"]) {
        rest.push("--deep".into());
    }
    if mode == Mode::Active && !has(&rest, &["--active", "--ativo"]) {
        rest.push("--active".into());
    }
    let host = url.host_str().unwrap_or_default().to_string();
    let origin = url.origin().ascii_serialization();
    if scanner_core::presets::is_private_host(&host) && !has(&rest, &["--private", "--local"]) {
        // Já confirmado nesta sessão (a autorização só é gravada depois desta pergunta).
        if !session.authorized.contains(&origin)
            && !ui::confirm(&format!("{host} é um endereço de rede local. Ele é seu?"))
        {
            warn(style, "Auditoria cancelada.");
            return true;
        }
        rest.push("--private".into());
    }
    if !has(&rest, &["--authorized", "--autorizado"]) {
        if !session.authorized.contains(&origin) {
            if !ui::confirm(&format!("Você tem autorização para auditar {origin}?")) {
                warn(
                    style,
                    "Auditoria não autorizada. Só audite sites que você pode testar.",
                );
                return true;
            }
            session.authorized.insert(origin);
        }
        rest.push("--authorized".into());
    }
    if !has(&rest, &["--fail-on", "--falhar-em"]) {
        rest.extend(["--fail-on".into(), "none".into()]);
    }
    let command = if full { "auditar" } else { "scan" };
    let argv = [vec![command.to_string()], rest].concat();
    match args::parse(argv) {
        Ok(command @ Command::Scan(_)) => {
            crate::run(command).await;
        }
        Ok(_) => {}
        Err(e) => warn(style, &e),
    }
    true
}

/// `/triagem <n|ID> <situação>`: grava a marcação e atualiza a auditoria da sessão.
fn triage(style: &Style, rest: &[String]) {
    let (Some(target), Some(word)) = (rest.first(), rest.get(1)) else {
        warn(
            style,
            "Use /triagem <número ou ID> <confirmado | falso-positivo | corrigido | aberto>.",
        );
        return;
    };
    let Some(status) = crate::triage::parse_status(word) else {
        warn(
            style,
            &format!("Situação desconhecida: {word}. Use confirmado, falso-positivo, corrigido ou aberto."),
        );
        return;
    };
    let mut last = LAST.lock().unwrap();
    let id = match target.trim_start_matches('#').parse::<usize>() {
        Ok(n) => match last.as_ref().map(|l| sorted(&l.scan)) {
            None => {
                warn(
                    style,
                    "Nenhuma auditoria nesta sessão ainda: use o ID mostrado no relatório.",
                );
                return;
            }
            Some(list) => match list.get(n.wrapping_sub(1)) {
                Some(f) => f.id.clone(),
                None => {
                    warn(style, &format!("Não há achado #{n}."));
                    return;
                }
            },
        },
        Err(_) => target.to_ascii_lowercase(),
    };
    match crate::triage::set(&id, status) {
        Ok(_) => {
            if let Some(last) = last.as_mut() {
                crate::triage::apply(&mut last.scan);
            }
            let short: String = id.chars().take(8).collect();
            done(
                style,
                &format!(
                    "Achado {short} marcado como {}.{}",
                    status.label(),
                    if status.counts() {
                        ""
                    } else {
                        " Ele sai das contagens nas próximas auditorias."
                    }
                ),
            );
        }
        Err(e) => warn(style, &e),
    }
}

/// O filtro de `/achados` casa com a severidade (`alta`) ou com a categoria (`api`).
fn matches_filter(f: &Finding, filter: &str) -> bool {
    let filter = fold(filter.trim());
    if filter.is_empty() {
        return true;
    }
    fold(ui::severity_name(&f.severity)) == filter
        || fold(&f.category).contains(&filter)
        || fold(f.status.label()).replace(' ', "-") == filter.replace(' ', "-")
}

fn findings(style: &Style, filter: &str) {
    let last = LAST.lock().unwrap();
    let Some(last) = last.as_ref() else {
        warn(
            style,
            "Nenhuma auditoria nesta sessão ainda. Cole o endereço de um site para começar.",
        );
        return;
    };
    let all = sorted(&last.scan);
    if all.is_empty() {
        done(
            style,
            "A última auditoria não teve achados nesta cobertura.",
        );
        return;
    }
    // Os números continuam os da lista completa, para /detalhe e /triagem.
    let list: Vec<(usize, &Finding)> = all
        .iter()
        .enumerate()
        .map(|(i, f)| (i + 1, f))
        .filter(|(_, f)| matches_filter(f, filter))
        .collect();
    if list.is_empty() {
        warn(
            style,
            &format!("Nenhum achado com \"{filter}\". Filtre por severidade (alta, média…) ou categoria (api, segredos…)."),
        );
        return;
    }
    println!(
        "{} {}",
        style.bold(&if list.len() == all.len() {
            format!("{} achados", list.len())
        } else {
            format!("{} de {} achados", list.len(), all.len())
        }),
        style.dim(&format!(
            "{} {}",
            style.icons.bullet,
            crate::commands::scope_label(&last.scan.config)
        ))
    );
    for (n, f) in &list {
        let status = if f.status == scanner_core::FindingStatus::Open {
            String::new()
        } else {
            format!(" [{}]", f.status.label())
        };
        println!(
            " {} {} {}{} {}",
            style.dim(&format!("{n:>2}")),
            style.severity_icon(&f.severity),
            f.title,
            style.yellow(&status),
            style.dim(&format!("{} {}", style.icons.bullet, f.location))
        );
    }
    println!(
        "{}",
        style.dim("  /detalhe <n> mostra um achado por completo · /triagem <n> falso-positivo marca um alarme falso")
    );
}

/// `/cliente [arquivo]`: o PDF em linguagem comum da última auditoria.
fn client_pdf(rest: Vec<String>, style: &Style) {
    let last = LAST.lock().unwrap();
    let Some(last) = last.as_ref() else {
        warn(
            style,
            "Nenhuma auditoria nesta sessão ainda. Use /auditar ou abra uma do /historico.",
        );
        return;
    };
    let path = rest.first().map(PathBuf::from);
    match crate::client::ask_and_save(&last.project, &last.scan, path, None) {
        Ok(path) => {
            done(
                style,
                &format!("PDF do cliente salvo em {}", crate::client::shown(&path)),
            );
            println!("{}", style.dim("  /abrir mostra o arquivo"));
        }
        Err(e) => warn(style, &e),
    }
}

fn report(rest: Vec<String>, style: &Style) {
    let last = LAST.lock().unwrap();
    let Some(last) = last.as_ref() else {
        warn(style, "Nenhuma auditoria nesta sessão ainda.");
        return;
    };
    let format = rest
        .first()
        .map(|f| fold(f))
        .unwrap_or_else(|| "html".into());
    let extension = match format.as_str() {
        "html" | "pdf" | "json" | "sarif" => format.clone(),
        other => {
            warn(
                style,
                &format!("Formato desconhecido: {other}. Use html, pdf, json ou sarif."),
            );
            return;
        }
    };
    let host = url::Url::parse(&last.scan.config.url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "site".into());
    let path = rest
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| fresh_name(&host, &extension));
    if let Err(e) = crate::ensure_absent(&path) {
        warn(style, &e);
        return;
    }
    let built = scanner_report::build(&last.project, &last.scan, last.redacted);
    let bytes = match extension.as_str() {
        "html" => Ok(scanner_report::html(&built)),
        "pdf" => scanner_report::pdf(&built),
        "json" => scanner_report::json(&built),
        _ => scanner_report::sarif(&built),
    };
    match bytes.and_then(|b| headless::save_new(&path, &b)) {
        Ok(()) => {
            done(style, &format!("Relatório salvo em {}", path.display()));
            if extension == "html" {
                *LAST_REPORT.lock().unwrap() = Some(path);
                println!("{}", style.dim("  /abrir mostra no navegador"));
            }
        }
        Err(e) => warn(style, &e),
    }
}

/// Garante que o terminal volta ao normal mesmo num pânico.
struct RawGuard;

impl RawGuard {
    fn enter() -> std::io::Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

/// Lê teclas até uma linha ser enviada (ou a sessão terminar).
fn read_line(
    editor: &mut Editor,
    session: &Session,
    style: &Style,
) -> std::io::Result<Option<String>> {
    let _raw = RawGuard::enter()?;
    let mut out = std::io::stdout();
    editor.draw(&mut out, style, session)?;
    loop {
        let mut action = Action::None;
        // Junta as teclas que já chegaram (colar texto) antes de redesenhar.
        loop {
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    action = editor.key(key, session);
                }
                _ => {}
            }
            if !matches!(action, Action::None) || !event::poll(Duration::ZERO)? {
                break;
            }
        }
        match action {
            Action::None => editor.draw(&mut out, style, session)?,
            Action::Exit => {
                editor.erase(&mut out)?;
                out.flush()?;
                return Ok(None);
            }
            Action::Submit(line) => {
                editor.erase(&mut out)?;
                let echo = if line.trim().is_empty() {
                    String::new()
                } else {
                    format!("{}\r\n", style.echo(&format!(" > {} ", line.trim())))
                };
                queue!(out, Print(echo))?;
                out.flush()?;
                return Ok(Some(line));
            }
        }
    }
}

pub async fn run() -> i32 {
    crate::INTERACTIVE.store(true, std::sync::atomic::Ordering::SeqCst);
    // Ctrl+C fora do modo de edição (durante um comando) nunca derruba a sessão: a
    // auditoria em andamento trata o sinal e cancela.
    tokio::spawn(async { while tokio::signal::ctrl_c().await.is_ok() {} });
    let style = Style::for_stream(Stream::Out);
    splash(&style);
    print!("{}", welcome(&style));
    // Aviso de versão nova (resultado da última consulta) e consulta diária em segundo plano.
    if let Some(text) = crate::update::notice() {
        warn(&style, &text.replace("qypher atualizar", "/atualizar"));
    }
    let _ = crate::update::refresh_in_background();
    let mut session = Session {
        mode: Mode::Quick,
        history: vec![],
        authorized: BTreeSet::new(),
    };
    let mut editor = Editor::default();
    loop {
        let line = match tokio::task::block_in_place(|| read_line(&mut editor, &session, &style)) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(e) => {
                eprintln!("qypher: falha ao ler o teclado ({e}).");
                return crate::EXIT_ERROR;
            }
        };
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        if session.history.last() != Some(&trimmed) {
            session.history.push(trimmed.clone());
        }
        if !execute(&trimmed, &mut session, &style).await {
            break;
        }
        let _ = std::io::stdout().flush();
        println!();
    }
    println!(
        "{} {}",
        style.accent(style.icons.logo),
        style.dim("Até mais. Boas correções!")
    );
    crate::EXIT_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_filter_matches_severity_category_and_status() {
        let mut f = Finding::at(
            "x.y",
            "https://a.com/",
            "t",
            scanner_core::Severity::High,
            "e",
            "i",
            "f",
            "r",
        );
        f.category = "API".into();
        assert!(matches_filter(&f, ""));
        assert!(matches_filter(&f, "alta"));
        assert!(matches_filter(&f, "api"));
        assert!(!matches_filter(&f, "média"));
        assert!(!matches_filter(&f, "segredos"));
        f.status = scanner_core::FindingStatus::FalsePositive;
        assert!(matches_filter(&f, "falso-positivo"));
        let detail = detail(&Style::plain(Some(100)), 4, &f);
        assert!(detail.contains("/triagem 4 falso-positivo"), "{detail}");
    }

    fn press(editor: &mut Editor, session: &Session, code: KeyCode) -> Action {
        editor.key(KeyEvent::new(code, KeyModifiers::NONE), session)
    }

    fn session() -> Session {
        Session {
            mode: Mode::Quick,
            history: vec!["exemplo.com".into(), "/achados".into()],
            authorized: BTreeSet::new(),
        }
    }

    #[test]
    fn slash_suggestions_complete_and_submit() {
        let s = session();
        let mut e = Editor::default();
        // "/re" agora é ambíguo (/rede e /relatorio); "/rel" ainda identifica um só.
        for c in "/rel".chars() {
            press(&mut e, &s, KeyCode::Char(c));
        }
        assert_eq!(e.suggestions().len(), 1);
        press(&mut e, &s, KeyCode::Tab);
        assert_eq!(e.line(), "/relatorio ");
        e.clear();
        for c in "/aj".chars() {
            press(&mut e, &s, KeyCode::Char(c));
        }
        // Comando sem argumentos: Enter executa direto.
        assert!(matches!(press(&mut e, &s, KeyCode::Enter), Action::Submit(l) if l == "/ajuda"));
        // Com acento também acha.
        e.set("/relatór");
        assert_eq!(e.suggestions()[0].name, "/relatorio");
    }

    #[test]
    fn history_and_editing_keys() {
        let s = session();
        let mut e = Editor::default();
        press(&mut e, &s, KeyCode::Up);
        assert_eq!(e.line(), "/achados");
        press(&mut e, &s, KeyCode::Up);
        assert_eq!(e.line(), "exemplo.com");
        press(&mut e, &s, KeyCode::Down);
        press(&mut e, &s, KeyCode::Down);
        assert_eq!(e.line(), "");
        e.set("abc");
        press(&mut e, &s, KeyCode::Left);
        press(&mut e, &s, KeyCode::Backspace);
        assert_eq!(e.line(), "ac");
        // AltGr (Ctrl+Alt) digita normalmente.
        let altgr = KeyEvent::new(
            KeyCode::Char('@'),
            KeyModifiers::CONTROL | KeyModifiers::ALT,
        );
        e.key(altgr, &s);
        assert_eq!(e.line(), "a@c");
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(matches!(e.key(ctrl_c, &s), Action::None));
        assert_eq!(e.line(), "", "Ctrl+C com texto limpa a linha");
        assert!(matches!(e.key(ctrl_c, &s), Action::None));
        assert!(matches!(e.key(ctrl_c, &s), Action::Exit), "duas vezes sai");
    }

    #[test]
    fn words_and_targets() {
        assert_eq!(
            split(r#"/ver "C:\meus relatorios\a.json""#),
            vec!["/ver", r"C:\meus relatorios\a.json"]
        );
        assert_eq!(
            split("  scan  a.com --deep "),
            vec!["scan", "a.com", "--deep"]
        );
        assert!(looks_like_target("meusite.com.br"));
        assert!(looks_like_target("http://localhost:3000"));
        assert!(!looks_like_target("oi tudo bem"));
        assert!(!looks_like_target("ajuda"));
        assert_eq!(fold("/Relatório"), "/relatorio");
    }
}
