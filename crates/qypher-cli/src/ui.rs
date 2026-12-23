//! Saída no terminal: cabeçalho e progresso no stderr, resumo no stdout.
//!
//! Três conjuntos de símbolos (`term::Glyphs`): completo no Windows Terminal e no VS Code,
//! básico no console clássico do Windows (só símbolos que toda fonte de console desenha) e
//! ASCII fora de um terminal, para logs de CI e arquivos.
use crate::term::{self, Glyphs, Stream};
use scanner_core::{Finding, Scan, ScanStatus, Severity};
use std::io::Write;

pub struct Icons {
    pub logo: &'static str,
    pub ok: &'static str,
    pub fail: &'static str,
    pub warn: &'static str,
    pub bullet: &'static str,
    pub arrow: &'static str,
    pub item: &'static str,
    pub tip: &'static str,
    pub severity: &'static str,
    pub info: &'static str,
    pub new: &'static str,
    pub resolved: &'static str,
    pub same: &'static str,
    pub unknown: &'static str,
    pub bar_on: &'static str,
    pub bar_off: &'static str,
    pub spinner: &'static [&'static str],
    /// Cantos e linhas da caixa: ┌ ┐ └ ┘ ─ │
    pub frame: [&'static str; 6],
    pub ellipsis: &'static str,
}

pub static RICH: Icons = Icons {
    logo: "◆",
    ok: "✔",
    fail: "✖",
    warn: "▲",
    bullet: "•",
    arrow: "→",
    item: "▸",
    tip: "★",
    severity: "●",
    info: "○",
    new: "✚",
    resolved: "✔",
    same: "↻",
    unknown: "?",
    bar_on: "█",
    bar_off: "░",
    spinner: &["·", "✢", "✳", "✶", "✻", "✽", "✻", "✶", "✳", "✢"],
    frame: ["╭", "╮", "╰", "╯", "─", "│"],
    ellipsis: "…",
};

pub static BASIC: Icons = Icons {
    logo: "♦",
    ok: "√",
    fail: "x",
    warn: "▲",
    bullet: "•",
    arrow: "→",
    item: "►",
    tip: "»",
    severity: "■",
    info: "·",
    new: "+",
    resolved: "√",
    same: "=",
    unknown: "?",
    bar_on: "█",
    bar_off: "░",
    spinner: &["|", "/", "-", "\\"],
    frame: ["┌", "┐", "└", "┘", "─", "│"],
    ellipsis: "…",
};

pub static ASCII: Icons = Icons {
    logo: "*",
    ok: "OK",
    fail: "x",
    warn: "!",
    bullet: "*",
    arrow: "->",
    item: "-",
    tip: ">>",
    severity: "*",
    info: "-",
    new: "+",
    resolved: "OK",
    same: "=",
    unknown: "?",
    bar_on: "#",
    bar_off: "-",
    spinner: &["|", "/", "-", "\\"],
    frame: ["+", "+", "+", "+", "-", "|"],
    ellipsis: "...",
};

// Paleta do Qypher (a mesma do app desktop e do site: creme e dourado sobre fundo escuro).
const ACCENT: (u8, u8, u8) = (233, 217, 166);
const LIGHT: (u8, u8, u8) = (255, 248, 226);
const MUTED: (u8, u8, u8) = (138, 130, 115);
const FRAME: (u8, u8, u8) = (92, 84, 66);
const INK: (u8, u8, u8) = (20, 18, 14);
const ECHO_BG: (u8, u8, u8) = (40, 37, 30);
const TEAL: (u8, u8, u8) = (143, 199, 180);
const GREEN: (u8, u8, u8) = (150, 204, 132);
const ORANGE: (u8, u8, u8) = (232, 164, 90);
const RED: (u8, u8, u8) = (239, 107, 91);

/// Vermelho → laranja → verde, para `t` de 0 a 1.
fn gradient(t: f32) -> (u8, u8, u8) {
    let mix = |a: (u8, u8, u8), b: (u8, u8, u8), t: f32| {
        let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
        (f(a.0, b.0), f(a.1, b.1), f(a.2, b.2))
    };
    if t < 0.5 {
        mix(RED, ORANGE, t * 2.0)
    } else {
        mix(ORANGE, GREEN, (t - 0.5) * 2.0)
    }
}

pub fn icons_for(glyphs: Glyphs) -> &'static Icons {
    match glyphs {
        Glyphs::Rich => &RICH,
        Glyphs::Basic => &BASIC,
        Glyphs::Ascii => &ASCII,
    }
}

pub struct Style {
    color: bool,
    /// Cor de 24 bits: paleta da marca (creme/dourado do app) em vez das 16 cores básicas.
    truecolor: bool,
    /// Largura para quebrar linhas; `None` fora de um terminal (pipe, arquivo).
    width: Option<usize>,
    pub icons: &'static Icons,
}

impl Style {
    pub fn for_stream(stream: Stream) -> Self {
        Self {
            color: term::color(stream),
            truecolor: term::truecolor(stream),
            width: term::width(stream),
            icons: icons_for(term::glyphs(stream)),
        }
    }
    #[cfg(test)]
    pub fn plain(width: Option<usize>) -> Self {
        Self {
            color: false,
            truecolor: false,
            width,
            icons: &ASCII,
        }
    }
    pub fn is_terminal(&self) -> bool {
        self.width.is_some()
    }
    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{}m{text}\x1b[0m", self.sgr(code))
        } else {
            text.to_string()
        }
    }
    /// Traduz os códigos básicos (31, 2, 43…) e os nomes da marca (`accent`, `frame`, `echo`)
    /// para a paleta do Qypher em cor de 24 bits; sem ela, para as 16 cores do terminal.
    fn sgr(&self, code: &str) -> String {
        let rgb = |layer: u8, (r, g, b): (u8, u8, u8)| format!("{layer};2;{r};{g};{b}");
        code.split(';')
            .map(|part| match (self.truecolor, part) {
                (true, "2") => rgb(38, MUTED),
                (true, "30") => rgb(38, INK),
                (true, "31") => rgb(38, RED),
                (true, "32") => rgb(38, GREEN),
                (true, "33") => rgb(38, ORANGE),
                (true, "36") => rgb(38, TEAL),
                (true, "97") => rgb(38, LIGHT),
                (true, "41") => rgb(48, RED),
                (true, "42") => rgb(48, GREEN),
                (true, "43") => rgb(48, ORANGE),
                (true, "46") => rgb(48, TEAL),
                (true, "47") => rgb(48, MUTED),
                (true, "accent") => rgb(38, ACCENT),
                (true, "frame") => rgb(38, FRAME),
                (true, "echo") => format!("{};{}", rgb(48, ECHO_BG), rgb(38, LIGHT)),
                (false, "accent") => "33".into(),
                (false, "frame") => "2".into(),
                (false, "echo") => "1".into(),
                (_, other) => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(";")
    }
    pub fn accent(&self, text: &str) -> String {
        self.paint("accent", text)
    }
    /// Bordas de caixas e réguas.
    pub fn frame(&self, text: &str) -> String {
        self.paint("frame", text)
    }
    /// Fundo discreto para o que a pessoa digitou.
    pub fn echo(&self, text: &str) -> String {
        self.paint("echo", text)
    }
    pub fn color_enabled(&self) -> bool {
        self.color
    }
    /// Selo da severidade: ` ALTA ` em fundo vermelho, ` MÉDIA ` laranja…
    pub fn badge(&self, severity: &Severity) -> String {
        let (code, label) = match severity {
            Severity::Critical => ("1;97;45", "CRÍTICA"),
            Severity::High => ("1;30;41", "ALTA"),
            Severity::Medium => ("1;30;43", "MÉDIA"),
            Severity::Low => ("1;30;46", "BAIXA"),
            Severity::Info => ("30;47", "INFO"),
            Severity::Unrated => ("30;47", "MELHORIA"),
        };
        if self.color {
            self.paint(code, &format!(" {label} "))
        } else {
            format!("[{label}]")
        }
    }
    /// Barra do índice (0–100) com degradê do vermelho ao verde.
    pub fn gauge(&self, score: u8) -> String {
        const CELLS: usize = 20;
        let filled = (score.min(100) as usize * CELLS + 50) / 100;
        let (on, off) = (self.icons.bar_on, self.icons.bar_off);
        if !self.color {
            return format!("{}{}", on.repeat(filled), off.repeat(CELLS - filled));
        }
        let mut out = String::new();
        for i in 0..CELLS {
            if i >= filled {
                out.push_str(&format!("\x1b[{}m{off}", self.sgr("frame")));
            } else if self.truecolor {
                let (r, g, b) = gradient(i as f32 / (CELLS - 1) as f32);
                out.push_str(&format!("\x1b[38;2;{r};{g};{b}m{on}"));
            } else {
                let code = match score {
                    80.. => "32",
                    60..=79 => "33",
                    _ => "31",
                };
                out.push_str(&format!("\x1b[{code}m{on}"));
            }
        }
        out.push_str("\x1b[0m");
        out
    }
    /// Profundidade de cor para a pixel art; `None` fora de um terminal.
    pub fn art_depth(&self) -> Option<crate::art::Depth> {
        if !self.is_terminal() || std::ptr::eq(self.icons, &ASCII) {
            return None;
        }
        Some(if self.truecolor {
            crate::art::Depth::True
        } else if self.color {
            crate::art::Depth::Palette256
        } else {
            crate::art::Depth::Mono
        })
    }
    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }
    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }
    pub fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }
    pub fn red(&self, text: &str) -> String {
        self.paint("31", text)
    }
    pub fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }
    pub fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }
    fn severity_color(severity: &Severity) -> &'static str {
        match severity {
            Severity::Critical => "1;35",
            Severity::High => "1;31",
            Severity::Medium => "1;33",
            Severity::Low => "36",
            Severity::Info | Severity::Unrated => "2",
        }
    }
    /// Ícone colorido da severidade.
    pub fn severity_icon(&self, severity: &Severity) -> String {
        let icon = match severity {
            Severity::Info | Severity::Unrated => self.icons.info,
            _ => self.icons.severity,
        };
        self.paint(Self::severity_color(severity), icon)
    }
    /// Nota do índice como selo colorido: verde (A, B), amarelo (C), vermelho (D, F).
    pub fn grade(&self, grade: &str) -> String {
        if !self.color {
            return format!("[{grade}]");
        }
        let code = match grade {
            "A" | "B" => "1;30;42",
            "C" => "1;30;43",
            _ => "1;97;41",
        };
        self.paint(code, &format!(" {grade} "))
    }
    /// Largura útil para réguas e caixas.
    fn rule_width(&self) -> usize {
        self.width.map_or(60, |w| w.saturating_sub(1).clamp(20, 78))
    }
    /// Régua de seção: `── ALTA · 2 ──────`.
    pub fn rule(&self, label: &str, code: &str) -> String {
        self.section(&self.paint(code, label), label.chars().count())
    }
    /// Régua com um rótulo já pintado, de largura visível `visible`.
    pub fn section(&self, painted: &str, visible: usize) -> String {
        let h = self.icons.frame[4];
        let rest = self.rule_width().saturating_sub(visible + 4);
        format!(
            "{} {painted} {}\n",
            self.frame(&h.repeat(2)),
            self.frame(&h.repeat(rest))
        )
    }
    /// Caixa com uma linha de título e linhas de conteúdo (`rótulo`, valor).
    pub fn boxed(&self, title: &str, rows: &[(&str, String)]) -> String {
        let [tl, tr, bl, br, h, v] = self.icons.frame;
        let label = rows
            .iter()
            .map(|(l, _)| l.chars().count())
            .max()
            .unwrap_or(0);
        let mut lines: Vec<(String, String)> =
            vec![(title.to_string(), self.accent(&self.bold(title)))];
        for (name, value) in rows {
            let plain = format!("  {name:<label$}  {value}");
            let painted = format!("  {}  {value}", self.dim(&format!("{name:<label$}")));
            lines.push((plain, painted));
        }
        let inner = lines
            .iter()
            .map(|(p, _)| p.chars().count())
            .max()
            .unwrap_or(0)
            .min(self.rule_width().saturating_sub(4));
        let mut out = format!(
            "{}\n",
            self.frame(&format!("{tl}{}{tr}", h.repeat(inner + 2)))
        );
        for (plain, painted) in lines {
            let count = plain.chars().count();
            let body = if count > inner {
                let cut: String = plain
                    .chars()
                    .take(inner.saturating_sub(self.icons.ellipsis.chars().count()))
                    .collect();
                format!("{cut}{}", self.icons.ellipsis)
            } else {
                format!("{painted}{}", " ".repeat(inner - count))
            };
            out.push_str(&format!("{} {body} {}\n", self.frame(v), self.frame(v)));
        }
        out.push_str(&format!(
            "{}\n",
            self.frame(&format!("{bl}{}{br}", h.repeat(inner + 2)))
        ));
        out
    }
    /// Quebra `text` em linhas que cabem na janela, todas com o recuo `indent`.
    pub fn wrap(&self, text: &str, indent: usize) -> String {
        let pad = " ".repeat(indent);
        let Some(width) = self.width else {
            return format!("{pad}{text}\n");
        };
        let room = width.saturating_sub(indent + 1).max(30);
        let mut out = String::new();
        let mut line = String::new();
        for word in text.split_whitespace() {
            let mut word = word.to_string();
            // Palavra maior que a linha (URL longa): corta em pedaços.
            while word.chars().count() > room {
                if !line.is_empty() {
                    out.push_str(&format!("{pad}{line}\n"));
                    line.clear();
                }
                let head: String = word.chars().take(room).collect();
                out.push_str(&format!("{pad}{head}\n"));
                word = word.chars().skip(room).collect();
            }
            let needed =
                line.chars().count() + usize::from(!line.is_empty()) + word.chars().count();
            if needed > room && !line.is_empty() {
                out.push_str(&format!("{pad}{line}\n"));
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(&word);
        }
        if !line.is_empty() {
            out.push_str(&format!("{pad}{line}\n"));
        }
        out
    }
    /// Contagem de uma severidade, apagada quando é zero.
    pub fn severity_count(&self, n: usize, severity: &Severity) -> String {
        let text = format!("{n} {}", severity_name(severity));
        if n == 0 {
            self.dim(&format!("{} {text}", self.icons.info))
        } else {
            format!(
                "{} {}",
                self.severity_icon(severity),
                self.paint(Self::severity_color(severity), &text)
            )
        }
    }
}

fn ui_count(n: usize) -> String {
    plural(n, "achado", "achados")
}

pub fn severity_name(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "crítica",
        Severity::High => "alta",
        Severity::Medium => "média",
        Severity::Low => "baixa",
        Severity::Info => "info",
        Severity::Unrated => "melhoria",
    }
}

fn severity_title(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRÍTICA",
        Severity::High => "ALTA",
        Severity::Medium => "MÉDIA",
        Severity::Low => "BAIXA",
        Severity::Info => "INFORMATIVO",
        Severity::Unrated => "MELHORIA",
    }
}

pub fn rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Critical => 5,
        Severity::High => 4,
        Severity::Medium => 3,
        Severity::Low => 2,
        Severity::Info => 1,
        Severity::Unrated => 0,
    }
}

pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Segundos com vírgula decimal: `18,4 s`.
pub fn seconds(elapsed: std::time::Duration) -> String {
    format!("{:.1} s", elapsed.as_secs_f64()).replace('.', ",")
}

/// Indicador de progresso no stderr, no estilo do Claude Code: `✻ Auditando… ███░░ 57/200 req
/// · 3 achados · 12s`. Um relógio redesenha a linha (`tick`) para o símbolo girar e o tempo
/// andar mesmo sem resposta nova. Só desenha em terminal; fora dele (CI) fica em silêncio
/// até o resumo. Nunca passa da largura da janela: uma linha quebrada faz o `\r` voltar só
/// até a metade e o progresso vira uma pilha de linhas.
pub struct Progress {
    live: bool,
    columns: usize,
    width: usize,
    frame: usize,
    style: Style,
    started: std::time::Instant,
    snapshot: Option<Snapshot>,
}

struct Snapshot {
    done: usize,
    total: usize,
    /// Achados por severidade, da mais grave para a menos.
    counts: Vec<(Severity, usize)>,
    last: String,
    /// Fase e requisições em tempo real (o relógio lê entre uma atualização e outra).
    live: scanner_core::Live,
    config: scanner_core::ScanConfig,
}

/// Verbos que se revezam a cada 4 segundos.
const VERBS: [&str; 6] = [
    "Auditando",
    "Farejando",
    "Inspecionando",
    "Varrendo",
    "Conferindo",
    "Investigando",
];

impl Progress {
    pub fn new(quiet: bool) -> Self {
        let live = !quiet && Stream::Err.is_terminal();
        Self {
            live,
            columns: term::width(Stream::Err).unwrap_or(80),
            width: 0,
            frame: 0,
            style: Style::for_stream(Stream::Err),
            started: std::time::Instant::now(),
            snapshot: None,
        }
    }
    /// Pedaços da linha: (texto, código de cor).
    fn segments(&self) -> Vec<(String, &'static str)> {
        let icons = self.style.icons;
        let elapsed = self.started.elapsed().as_secs();
        let verb = VERBS[(elapsed / 4) as usize % VERBS.len()];
        let spinner = icons.spinner[self.frame % icons.spinner.len()];
        let b = icons.bullet;
        let mut out = vec![(format!("{spinner} {verb}{} ", icons.ellipsis), "1;accent")];
        let Some(s) = &self.snapshot else {
            out.push(("Preparando".to_string() + icons.ellipsis, "2"));
            return out;
        };
        // A barra mede as fases (a contagem de requisições fica ao lado, como número).
        let phase = s.live.phase();
        let (at, phases) = phase.position(&s.config);
        const BAR: usize = 12;
        let filled = at.saturating_sub(1) * BAR / phases.max(1);
        let done = s.done.max(s.live.requests() as usize);
        out.push((icons.bar_on.repeat(filled), "accent"));
        out.push((icons.bar_off.repeat(BAR - filled), "frame"));
        let step = if at > 0 {
            format!(" {at}/{phases} {}", phase.label())
        } else {
            format!(" {}", phase.label())
        };
        out.push((step, "1"));
        out.push((format!(" {b} {done}/{} req {b} ", s.total), ""));
        let shown: Vec<&(Severity, usize)> = s
            .counts
            .iter()
            .filter(|(sev, n)| *n > 0 && !matches!(sev, Severity::Info | Severity::Unrated))
            .collect();
        if shown.is_empty() {
            let total: usize = s.counts.iter().map(|(_, n)| n).sum();
            out.push((plural(total, "achado", "achados"), ""));
        } else {
            for (i, (sev, n)) in shown.iter().enumerate() {
                let name = severity_name(sev);
                let name = if *n == 1 {
                    name.to_string()
                } else {
                    format!("{name}s")
                };
                let sep = if i + 1 < shown.len() { " " } else { "" };
                out.push((format!("{n} {name}{sep}"), Style::severity_color(sev)));
            }
        }
        out.push((format!(" {b} {elapsed}s"), ""));
        out.push((format!(" {b} {}", s.last), "2"));
        out
    }
    /// A linha sem cor, já cortada na largura (usada nos testes).
    #[cfg(test)]
    pub fn line(&self) -> String {
        self.fit().0
    }
    /// (linha sem cor, linha colorida), cortadas para caber na janela.
    fn fit(&self) -> (String, String) {
        let room = self.columns.saturating_sub(1).max(20);
        let ellipsis = self.style.icons.ellipsis;
        let mut plain = String::new();
        let mut painted = String::new();
        for (text, code) in self.segments() {
            let used = plain.chars().count();
            let mut piece = text;
            let mut cut = false;
            if used + piece.chars().count() > room {
                if used + ellipsis.chars().count() >= room {
                    break;
                }
                let keep = room.saturating_sub(used + ellipsis.chars().count());
                piece = piece.chars().take(keep).collect::<String>() + ellipsis;
                cut = true;
            }
            plain.push_str(&piece);
            painted.push_str(&if code.is_empty() {
                piece
            } else {
                self.style.paint(code, &piece)
            });
            if cut {
                break;
            }
        }
        (plain, painted)
    }
    fn draw(&mut self) {
        let (plain, painted) = self.fit();
        let count = plain.chars().count();
        let pad = self.width.saturating_sub(count);
        self.width = count;
        let mut err = std::io::stderr().lock();
        let _ = write!(err, "\r{painted}{}", " ".repeat(pad));
        let _ = err.flush();
    }
    pub fn update(&mut self, scan: &Scan) {
        let order = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
            Severity::Unrated,
        ];
        let counts = order
            .into_iter()
            .map(|sev| {
                let n = scan.findings.iter().filter(|f| f.severity == sev).count();
                (sev, n)
            })
            .collect();
        self.snapshot = Some(Snapshot {
            done: scan.request_count as usize,
            total: scan.config.max_requests.max(1) as usize,
            counts,
            live: scan.live.clone(),
            config: scan.config.clone(),
            last: scan
                .logs
                .last()
                .map(|l| l.message.clone())
                .unwrap_or_default(),
        });
        if self.live {
            self.frame += 1;
            self.draw();
        }
    }
    /// Chamado pelo relógio: gira o símbolo e atualiza o tempo.
    pub fn tick(&mut self) {
        if self.live && self.snapshot.is_some() {
            self.frame += 1;
            self.draw();
        }
    }
    pub fn clear(&mut self) {
        if self.live && self.width > 0 {
            let mut err = std::io::stderr().lock();
            let _ = write!(err, "\r{}\r", " ".repeat(self.width));
            let _ = err.flush();
            self.width = 0;
        }
    }
}

fn sorted(findings: &[Finding]) -> Vec<&Finding> {
    let mut list: Vec<&Finding> = findings.iter().collect();
    list.sort_by(|a, b| {
        rank(&b.severity)
            .cmp(&rank(&a.severity))
            .then(a.title.cmp(&b.title))
    });
    list
}

/// O que o resumo precisa além da auditoria.
pub struct SummaryContext<'a> {
    pub scope: &'a str,
    pub mode: &'a str,
    pub elapsed: Option<std::time::Duration>,
    pub reports: &'a [String],
    /// Sugestões de próximo passo (só aparecem num terminal).
    pub tips: &'a [String],
    /// Mudanças desde a auditoria anterior do mesmo alvo (do histórico local).
    pub since: Option<&'a Since>,
}

/// Resumo da comparação com a auditoria anterior do mesmo alvo.
pub struct Since {
    pub when: String,
    pub new: usize,
    pub resolved: usize,
    pub score: Option<(u8, u8)>,
}

/// Cabeçalho mostrado antes da auditoria.
pub fn header(style: &Style, version: &str, rows: &[(&str, String)]) -> String {
    style.boxed(&format!("{} qypher {version}", style.icons.logo), rows)
}

fn status_line(style: &Style, scan: &Scan) -> String {
    let icons = style.icons;
    match scan.status {
        ScanStatus::Completed => style.green(&format!("{} Auditoria concluída", icons.ok)),
        ScanStatus::Cancelled => style.yellow(&format!("{} Auditoria cancelada", icons.warn)),
        _ => style.red(&format!("{} Auditoria {}", icons.fail, scan.status.label())),
    }
}

/// Texto vindo do site ou de um relatório aberto: sem caracteres de controle, para que um
/// alvo (ou um JSON adulterado) não mande sequências ANSI para o terminal de quem audita.
pub fn printable(text: &str, limit: usize) -> String {
    text.chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .take(limit)
        .collect()
}

/// Um achado: título, local, evidência, recomendação e classificação.
pub fn finding(style: &Style, f: &Finding, icon: Option<String>) -> String {
    let mut out = format!(
        "{} {}\n",
        icon.unwrap_or_else(|| style.severity_icon(&f.severity)),
        style.bold(&printable(&f.title, 300))
    );
    out.push_str(&style.dim(&style.wrap(&printable(&f.location, 600), 2)));
    let mut facts = vec![
        format!("ID {}", f.id.chars().take(8).collect::<String>()),
        f.category.clone(),
        format!("confiança: {}", f.confidence.label()),
    ];
    if let Some(p) = &f.parameter {
        facts.push(format!("parâmetro: {}", printable(p, 80)));
    }
    if let Some(c) = &f.cvss {
        facts.push(format!("CVSS {:.1}", c.score));
    }
    if f.status != scanner_core::FindingStatus::Open {
        facts.push(f.status.label().into());
    }
    out.push_str(&style.dim(&style.wrap(&facts.join(&format!(" {} ", style.icons.bullet)), 2)));
    let secret_finding = matches!(
        f.detector_id.as_str(),
        "page.bundle-secret" | "exposure.source-map-secret"
    );
    let public_key_finding = f.detector_id == "page.public-key";
    if secret_finding {
        out.push_str(&style.bold("  [SEGREDO POTENCIAL LOCALIZADO — VALOR MASCARADO]\n"));
        out.push_str(&style.wrap(&printable(&f.evidence, 900), 2));
        out.push_str(&style.dim(
            "  A validade não foi testada. Se a credencial for real, revogue/rotacione e remova-a do build público.\n",
        ));
    } else if public_key_finding {
        out.push_str(&style.bold("  [CHAVE PÚBLICA IDENTIFICADA — NÃO É VAZAMENTO POR SI SÓ]\n"));
        out.push_str(&style.wrap(&printable(&f.evidence, 600), 2));
    } else if !f.evidence.is_empty() {
        out.push_str(&style.wrap(&printable(&f.evidence, 300), 2));
    }
    out.push_str(&style.cyan(&style.wrap(
        &format!(
            "{} {}",
            style.icons.arrow,
            printable(&f.recommendation, 300)
        ),
        2,
    )));
    let tags: Vec<&str> = [f.cwe.as_str(), f.owasp.as_str()]
        .into_iter()
        .filter(|t| !t.is_empty())
        .collect();
    if !tags.is_empty() {
        out.push_str(&style.dim(&style.wrap(&tags.join(&format!(" {} ", style.icons.bullet)), 2)));
    }
    out
}

/// Inventário da varredura profunda, para `/inventario`.
pub fn inventory(style: &Style, inv: &scanner_core::Inventory) -> String {
    if inv.is_empty() {
        return format!(
            "{}\n",
            style
                .dim("  Inventário vazio: rode uma /profunda para rastrear páginas e formulários.")
        );
    }
    let mut out = String::new();
    let line = |label: &str, items: Vec<String>| -> String {
        let mut s = format!(
            "  {} {}\n",
            style.bold(label),
            style.dim(&format!("({})", items.len()))
        );
        for item in items.iter().take(15) {
            s.push_str(&format!("    {}\n", printable(item, 160)));
        }
        if items.len() > 15 {
            s.push_str(&style.dim(&format!("    … e mais {}\n", items.len() - 15)));
        }
        s
    };
    out.push_str(&line("Páginas", inv.pages.clone()));
    out.push_str(&line(
        "Endpoints",
        inv.endpoints
            .iter()
            .map(|e| format!("{} {}", e.method, e.url))
            .collect(),
    ));
    out.push_str(&line(
        "Formulários",
        inv.forms
            .iter()
            .map(|f| format!("{} {} [{}]", f.method, f.action, f.fields.join(", ")))
            .collect(),
    ));
    out.push_str(&line(
        "Parâmetros",
        inv.parameters
            .iter()
            .map(|p| format!("{} ({} {}, {})", p.name, p.method, p.endpoint, p.source))
            .collect(),
    ));
    out.push_str(&line(
        "Tecnologias",
        inv.technologies
            .iter()
            .map(|t| match &t.version {
                Some(v) => format!("{} {v} ({})", t.name, t.source),
                None => format!("{} ({})", t.name, t.source),
            })
            .collect(),
    ));
    out
}

pub fn summary_with(style: &Style, scan: &Scan, ctx: &SummaryContext) -> String {
    let icons = style.icons;
    let mut out = String::new();
    let mut facts = vec![plural(
        scan.request_count as usize,
        "requisição",
        "requisições",
    )];
    if let Some(elapsed) = ctx.elapsed {
        facts.push(seconds(elapsed));
    }
    out.push_str(&format!(
        "{} {}\n",
        status_line(style, scan),
        style.dim(&format!(
            "{} {}",
            icons.bullet,
            facts.join(&format!(" {} ", icons.bullet))
        ))
    ));
    out.push_str(&format!(
        "  {} {}  {}\n",
        style.dim("alvo"),
        ctx.scope,
        style.dim(&format!("{} varredura {}", icons.bullet, ctx.mode))
    ));
    match &scan.risk {
        Some(r) => out.push_str(&format!(
            "  {} {} {} {}\n",
            style.dim("índice"),
            style.grade(&r.grade),
            style.bold(&format!("{:>3}/100", r.score)),
            style.gauge(r.score)
        )),
        None => out.push_str(&format!("  {} inconclusivo\n", style.dim("índice"))),
    }
    if let Some(error) = &scan.error {
        out.push_str(&style.yellow(&style.wrap(&format!("{} Limitação: {error}", icons.warn), 2)));
    }
    if let Some(blocked) = &scan.blocked_redirect {
        out.push_str(&style.yellow(&style.wrap(
            &format!(
                "{} Redirecionamento não seguido: {}",
                icons.warn, blocked.reason
            ),
            2,
        )));
    }
    // Numeração igual à de /achados e /detalhe (todos os achados, na mesma ordem).
    let list: Vec<(usize, &Finding)> = sorted(&scan.findings)
        .into_iter()
        .enumerate()
        .map(|(i, f)| (i + 1, f))
        .collect();
    // Marcados como falso positivo ou corrigido saem das contagens e vão para o fim.
    let (open, marked): (Vec<_>, Vec<_>) = list.iter().partition(|(_, f)| f.status.counts());
    // Auditoria que falhou ou foi cancelada não "passou": só a concluída ganha o aviso verde.
    if open.is_empty() && scan.status == ScanStatus::Completed {
        out.push('\n');
        out.push_str(&style.green(&style.wrap(
            &format!(
                "{} Nenhum achado nesta cobertura. Isso não comprova ausência de vulnerabilidades.",
                icons.ok
            ),
            0,
        )));
    }
    let mut current: Option<u8> = None;
    for (n, f) in &open {
        let level = rank(&f.severity);
        let compact = level <= rank(&Severity::Info) && f.detector_id != "page.public-key";
        if current != Some(level) {
            current = Some(level);
            let total = open
                .iter()
                .filter(|(_, x)| rank(&x.severity) == level)
                .count();
            out.push('\n');
            let count = ui_count(total);
            // Largura do selo ("[INFO]" para informativos).
            let label = if f.severity == Severity::Info {
                "INFO"
            } else {
                severity_title(&f.severity)
            };
            let visible = label.chars().count() + 3 + count.chars().count();
            out.push_str(&style.section(
                &format!("{} {}", style.badge(&f.severity), style.dim(&count)),
                visible,
            ));
        } else if !compact {
            out.push('\n');
        }
        if compact {
            // Informativos: uma linha cada, o detalhe fica no /detalhe.
            out.push_str(&style.wrap(
                &format!(
                    "{} {} {}",
                    style.dim(&format!("#{n}")),
                    printable(&f.title, 200),
                    style.dim(&format!("{} {}", icons.bullet, printable(&f.location, 200)))
                ),
                0,
            ));
        } else {
            let icon = format!(
                "{} {}",
                style.dim(&format!("#{n}")),
                style.severity_icon(&f.severity)
            );
            out.push_str(&finding(style, f, Some(icon)));
        }
    }
    if !marked.is_empty() {
        out.push('\n');
        out.push_str(&format!(
            "{} {}\n",
            style.bold("Marcados por você"),
            style.dim(&format!("({}, fora das contagens)", marked.len()))
        ));
        for (n, f) in &marked {
            out.push_str(&style.dim(&style.wrap(
                &format!(
                    "#{n} {} {} {}",
                    printable(&f.title, 200),
                    icons.bullet,
                    f.status.label()
                ),
                2,
            )));
        }
    }
    if !scan.inventory.is_empty() {
        let inv = &scan.inventory;
        let b = icons.bullet;
        let line = format!(
            "{} {} {b} {} {b} {} {b} {}",
            style.dim("Inventário:"),
            plural(inv.pages.len(), "página", "páginas"),
            plural(inv.forms.len(), "formulário", "formulários"),
            plural(inv.parameters.len(), "parâmetro", "parâmetros"),
            plural(inv.endpoints.len(), "endpoint", "endpoints"),
        );
        let techs: Vec<String> = inv
            .technologies
            .iter()
            .take(6)
            .map(|t| match &t.version {
                Some(v) => format!("{} {v}", printable(&t.name, 40)),
                None => printable(&t.name, 40),
            })
            .collect();
        out.push('\n');
        out.push_str(&style.wrap(&line, 0));
        if !techs.is_empty() {
            out.push_str(&style.wrap(
                &format!(
                    "{} {}",
                    style.dim("Tecnologias:"),
                    techs.join(&format!(" {b} "))
                ),
                0,
            ));
        }
    }
    let count = |s: Severity| open.iter().filter(|(_, f)| f.severity == s).count();
    out.push_str(&format!(
        "\nResumo: {}  {}  {}  {}  {}\n",
        style.severity_count(count(Severity::Critical), &Severity::Critical),
        style.severity_count(count(Severity::High), &Severity::High),
        style.severity_count(count(Severity::Medium), &Severity::Medium),
        style.severity_count(count(Severity::Low), &Severity::Low),
        style.severity_count(count(Severity::Info), &Severity::Info),
    ));
    let improvements = count(Severity::Unrated);
    if improvements > 0 {
        out.push_str(&style.dim(&style.wrap(
            &format!(
                "Mais {} de busca, celular e acessibilidade, fora do índice de segurança.",
                plural(improvements, "melhoria", "melhorias")
            ),
            0,
        )));
    }
    if let Some(since) = ctx.since {
        let b = icons.bullet;
        let new = plural(since.new, "novo", "novos");
        let resolved = plural(since.resolved, "resolvido", "resolvidos");
        let mut line = format!(
            "{} {} {} {b} {}",
            style.accent(icons.arrow),
            style.dim(&format!("Desde {}:", since.when)),
            if since.new > 0 {
                style.red(&style.bold(&new))
            } else {
                style.dim(&new)
            },
            if since.resolved > 0 {
                style.green(&style.bold(&resolved))
            } else {
                style.dim(&resolved)
            },
        );
        if let Some((before, after)) = since.score {
            let change = format!("índice {before} {} {after}", icons.arrow);
            line.push_str(&format!(
                " {b} {}",
                match after.cmp(&before) {
                    std::cmp::Ordering::Greater => style.green(&change),
                    std::cmp::Ordering::Less => style.red(&change),
                    std::cmp::Ordering::Equal => style.dim(&change),
                }
            ));
        }
        out.push_str(&line);
        out.push('\n');
    }
    if !ctx.reports.is_empty() {
        out.push_str(&format!("{}\n", style.bold("Relatórios")));
        for report in ctx.reports {
            out.push_str(&format!("  {} {report}\n", style.cyan(icons.item)));
        }
    }
    if style.is_terminal() {
        for tip in ctx.tips.iter().take(2) {
            out.push_str(&style.wrap(&format!("{} {tip}", icons.tip), 0));
        }
    }
    out
}

/// Pergunta de autorização em terminal interativo. Qualquer resposta que não seja um "sim"
/// explícito recusa.
/// Lê uma linha no terminal. `None` fora de um terminal.
pub fn ask(question: &str) -> Option<String> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !Stream::Err.is_terminal() {
        return None;
    }
    eprint!("  {question} ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).ok()?;
    Some(answer.trim().to_string())
}

pub fn confirm(question: &str) -> bool {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !Stream::Err.is_terminal() {
        return false;
    }
    let style = Style::for_stream(Stream::Err);
    eprint!(
        "{} {question} {} ",
        style.yellow(style.icons.warn),
        style.dim("[s/N]")
    );
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_err() {
        return false;
    }
    matches!(
        answer.trim().to_lowercase().as_str(),
        "s" | "sim" | "y" | "yes"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_text_cannot_send_escape_sequences_to_the_terminal() {
        let hostile = "Título\x1b]0;pwned\x07\x1b[2J fim\r\nlinha\u{9b}31m";
        let shown = printable(hostile, 300);
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(shown.starts_with("Título]0;pwned[2J fim"), "{shown:?}");
        assert_eq!(printable("abcdef", 3), "abc");
    }

    #[test]
    fn wrapping_keeps_the_indent_and_the_width() {
        let style = Style::plain(Some(40));
        let text = "Remova ou generalize esses cabeçalhos no servidor https://exemplo.com/um/caminho/muito/longo/que/nao/cabe";
        let wrapped = style.wrap(text, 7);
        for line in wrapped.lines() {
            assert!(line.starts_with("       "), "{line:?}");
            assert!(line.chars().count() <= 39, "{line:?}");
        }
        let joined: String = wrapped.split_whitespace().collect();
        assert_eq!(joined, text.split_whitespace().collect::<String>());
        // Fora do terminal não quebra.
        assert_eq!(Style::plain(None).wrap("a b", 2), "  a b\n");
    }

    #[test]
    fn boxes_are_rectangular_even_when_text_is_cut() {
        let style = Style::plain(Some(40));
        let text = style.boxed(
            "* qypher 0.1.7",
            &[
                (
                    "alvo",
                    "https://um-site-com-nome-bem-comprido.com.br (site inteiro)".into(),
                ),
                ("modo", "rápida".into()),
            ],
        );
        let widths: Vec<usize> = text.lines().map(|l| l.chars().count()).collect();
        assert!(widths.iter().all(|w| *w == widths[0]), "{text}");
        assert!(widths[0] <= 39, "{text}");
        assert!(text.contains("..."));
    }

    #[test]
    fn every_icon_set_has_the_same_shape() {
        for icons in [&RICH, &BASIC, &ASCII] {
            assert!(!icons.spinner.is_empty());
            assert!(icons.frame.iter().all(|f| f.chars().count() == 1));
            assert_eq!(icons.bar_on.chars().count(), 1);
        }
        assert!(ASCII
            .frame
            .iter()
            .chain([&ASCII.bar_on])
            .all(|s| s.is_ascii()));
    }

    #[test]
    fn summary_numbers_findings_counts_critical_and_sets_triaged_apart() {
        let mut scan = Scan::new(scanner_core::ScanConfig {
            project_id: "p".into(),
            url: "https://a.com/".into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/".into(),
            max_requests: 200,
            max_redirects: 0,
            timeout_seconds: 5,
            discovery: true,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        });
        scan.status = ScanStatus::Completed;
        let f = |id: &str, title: &str, sev: Severity| {
            scanner_core::Finding::at(id, "https://a.com/x", title, sev, "e", "i", "corrija", "r")
        };
        scan.findings = vec![
            f("a.info", "Nota informativa", Severity::Info),
            f("a.crit", "Chave privada exposta", Severity::Critical),
            f("a.high", "Arquivo .env exposto", Severity::High),
        ];
        scan.findings[2].status = scanner_core::FindingStatus::FalsePositive;
        scan.inventory.pages.push("https://a.com/".into());
        let ctx = SummaryContext {
            scope: "a.com",
            mode: "profunda",
            elapsed: None,
            reports: &[],
            tips: &[],
            since: None,
        };
        let out = summary_with(&Style::plain(Some(120)), &scan, &ctx);
        // Ordem de /achados: crítica (#1), alta (#2), informativo (#3).
        assert!(
            out.contains("#1 ") && out.contains("Chave privada exposta"),
            "{out}"
        );
        assert!(out.contains("#3 Nota informativa"), "{out}");
        assert!(out.contains("Marcados por você"), "{out}");
        assert!(
            out.contains("#2 Arquivo .env exposto * falso positivo"),
            "{out}"
        );
        let resumo = out.lines().find(|l| l.starts_with("Resumo:")).unwrap();
        assert!(resumo.contains("1 crítica"), "{resumo}");
        assert!(
            resumo.contains("0 altas") || resumo.contains("0 alta"),
            "{resumo}"
        );
        assert!(out.contains("Inventário: 1 página"), "{out}");
    }

    #[test]
    fn progress_never_exceeds_the_window() {
        let mut scan = Scan::new(scanner_core::ScanConfig {
            project_id: "p".into(),
            url: "https://a.com/".into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/".into(),
            max_requests: 200,
            max_redirects: 0,
            timeout_seconds: 5,
            discovery: true,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        });
        scan.request_count = 57;
        scan.log(
            "x",
            "Uma mensagem de log bem comprida que passaria do fim de uma janela estreita do PowerShell",
            scanner_core::LogLevel::Info,
        );
        let mut progress = Progress {
            live: false,
            columns: 60,
            width: 0,
            frame: 0,
            style: Style::plain(Some(60)),
            started: std::time::Instant::now(),
            snapshot: None,
        };
        progress.update(&scan);
        let line = progress.line();
        assert!(line.chars().count() <= 59, "{line}");
        // Fase 2 de 6 (rastreamento): 1/6 da barra preenchida.
        scan.set_phase(scanner_core::Phase::Crawl);
        scan.findings.push(scanner_core::Finding::at(
            "x.y",
            "https://a.com/",
            "t",
            Severity::High,
            "e",
            "i",
            "f",
            "r",
        ));
        progress.columns = 200;
        progress.update(&scan);
        let line = progress.line();
        let bar = format!(
            "Auditando... {}{} 2/6 Rastreando páginas * 57/200 req * 1 alta",
            "#".repeat(2),
            "-".repeat(10)
        );
        assert!(line.contains(&bar), "{line}");
    }
}
