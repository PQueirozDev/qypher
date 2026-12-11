//! Console: cores ANSI (ligando o modo VT no Windows), largura da janela e JSON em ASCII.
//!
//! No PowerShell em português o console usa a página de código 850, e é com ela que o
//! PowerShell decodifica a saída de um programa num pipe. Texto UTF-8 com acento chega
//! trocado (`opções` vira `opþ§es`). Para o JSON, que é o que se encadeia
//! (`| ConvertFrom-Json`), todo caractere fora do ASCII sai como `\uXXXX`: chega intacto em
//! qualquer shell e página de código. No console interativo o Rust já escreve em UTF-16.
use std::io::IsTerminal;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Out,
    Err,
}

impl Stream {
    pub fn is_terminal(self) -> bool {
        match self {
            Stream::Out => std::io::stdout().is_terminal(),
            Stream::Err => std::io::stderr().is_terminal(),
        }
    }
}

fn env_flag(name: &str) -> Option<bool> {
    std::env::var_os(name).map(|v| !v.is_empty() && v != "0")
}

/// Pode usar cores ANSI neste fluxo? Respeita `NO_COLOR`; `CLICOLOR_FORCE`/`FORCE_COLOR`
/// forçam (logs de CI que entendem ANSI).
pub fn color(stream: Stream) -> bool {
    if env_flag("NO_COLOR") == Some(true) {
        return false;
    }
    if env_flag("CLICOLOR_FORCE") == Some(true) || env_flag("FORCE_COLOR") == Some(true) {
        return true;
    }
    stream.is_terminal() && ansi_ready(stream)
}

#[cfg(windows)]
fn ansi_ready(stream: Stream) -> bool {
    win::enable_vt(stream)
}

#[cfg(not(windows))]
fn ansi_ready(_: Stream) -> bool {
    std::env::var("TERM").map_or(true, |t| t != "dumb")
}

/// O terminal aceita cor de 24 bits? No Windows 10+ com o modo VT ligado, sim (console
/// clássico e Windows Terminal); em Unix, quando `COLORTERM` diz. `QYPHER_COLORS=16` força
/// a paleta básica.
pub fn truecolor(stream: Stream) -> bool {
    if !color(stream) {
        return false;
    }
    match std::env::var("QYPHER_COLORS").unwrap_or_default().as_str() {
        "16" | "basic" => return false,
        "24bit" | "truecolor" => return true,
        _ => {}
    }
    if cfg!(windows) {
        return true;
    }
    std::env::var("COLORTERM").is_ok_and(|c| c == "truecolor" || c == "24bit")
        || std::env::var_os("WT_SESSION").is_some()
        || std::env::var("TERM_PROGRAM")
            .is_ok_and(|t| matches!(t.as_str(), "vscode" | "iTerm.app" | "WezTerm"))
}

/// Conjunto de símbolos que o terminal desenha bem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Glyphs {
    /// Fora de um terminal (pipe, arquivo, CI): só ASCII.
    Ascii,
    /// Console clássico do Windows: só símbolos que toda fonte de console tem.
    Basic,
    /// Windows Terminal, VS Code e terminais Unix com UTF-8.
    Rich,
}

/// Escolhe os símbolos. `QYPHER_ICONS=ascii|basic|rich` (ou `0`) força um conjunto.
pub fn glyphs(stream: Stream) -> Glyphs {
    match std::env::var("QYPHER_ICONS")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "0" | "ascii" | "off" => return Glyphs::Ascii,
        "basic" | "basico" => return Glyphs::Basic,
        "1" | "rich" | "on" => return Glyphs::Rich,
        _ => {}
    }
    if !stream.is_terminal() {
        return Glyphs::Ascii;
    }
    let modern = std::env::var_os("WT_SESSION").is_some()
        || std::env::var_os("TERM_PROGRAM").is_some()
        || std::env::var_os("WEZTERM_EXECUTABLE").is_some();
    if cfg!(windows) && !modern {
        Glyphs::Basic
    } else if !cfg!(windows) && !utf8_locale() {
        Glyphs::Ascii
    } else {
        Glyphs::Rich
    }
}

#[cfg(not(windows))]
fn utf8_locale() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .find(|v| !v.is_empty())
        .is_some_and(|v| v.to_ascii_lowercase().contains("utf"))
}

#[cfg(windows)]
fn utf8_locale() -> bool {
    true
}

/// Onde o programa está rodando, para o `doctor`.
pub fn terminal_name() -> &'static str {
    if std::env::var_os("WT_SESSION").is_some() {
        "Windows Terminal"
    } else if std::env::var("TERM_PROGRAM").is_ok_and(|t| t == "vscode") {
        "terminal do VS Code"
    } else if std::env::var_os("TERM_PROGRAM").is_some() {
        "terminal moderno"
    } else if cfg!(windows) {
        "console clássico do Windows (conhost)"
    } else {
        "terminal"
    }
}

/// Página de código de saída do console (Windows); `None` fora do Windows ou sem console.
pub fn output_code_page() -> Option<u32> {
    #[cfg(windows)]
    {
        win::output_code_page()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Colunas visíveis do terminal (`COLUMNS` tem prioridade); `None` fora de um terminal.
pub fn width(stream: Stream) -> Option<usize> {
    if let Some(columns) = std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.trim().parse::<usize>().ok())
        .filter(|c| *c >= 20)
    {
        return Some(columns);
    }
    if !stream.is_terminal() {
        return None;
    }
    #[cfg(windows)]
    {
        win::width(stream)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// JSON com todo caractere não ASCII escapado como `\uXXXX` (pares substitutos fora do BMP).
/// Válido porque, num JSON bem formado, só strings contêm caracteres não ASCII.
pub fn ascii_json(json: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(json);
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out.into_bytes()
}

#[cfg(windows)]
mod win {
    use super::Stream;
    use std::ffi::c_void;

    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    #[repr(C)]
    #[derive(Default)]
    struct Coord {
        x: i16,
        y: i16,
    }
    #[repr(C)]
    #[derive(Default)]
    struct SmallRect {
        left: i16,
        top: i16,
        right: i16,
        bottom: i16,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ScreenBufferInfo {
        size: Coord,
        cursor: Coord,
        attributes: u16,
        window: SmallRect,
        maximum: Coord,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn GetConsoleMode(handle: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut c_void, mode: u32) -> i32;
        fn GetConsoleScreenBufferInfo(handle: *mut c_void, info: *mut ScreenBufferInfo) -> i32;
        fn GetConsoleOutputCP() -> u32;
    }

    pub fn output_code_page() -> Option<u32> {
        // SAFETY: sem argumentos; devolve 0 quando o processo não tem console.
        let cp = unsafe { GetConsoleOutputCP() };
        (cp != 0).then_some(cp)
    }

    fn handle(stream: Stream) -> Option<*mut c_void> {
        // SAFETY: GetStdHandle só lê a tabela de handles do processo.
        let h = unsafe {
            GetStdHandle(match stream {
                Stream::Out => STD_OUTPUT_HANDLE,
                Stream::Err => STD_ERROR_HANDLE,
            })
        };
        (!h.is_null() && h as isize != -1).then_some(h)
    }

    /// Liga o processamento de sequências ANSI no console (Windows 10+). Falha em consoles
    /// antigos ou quando o fluxo não é um console: aí a saída fica sem cor.
    pub fn enable_vt(stream: Stream) -> bool {
        let Some(h) = handle(stream) else {
            return false;
        };
        let mut mode = 0u32;
        // SAFETY: handle válido e ponteiro para um u32 local.
        if unsafe { GetConsoleMode(h, &mut mode) } == 0 {
            return false;
        }
        if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
            return true;
        }
        // SAFETY: mesmo handle de console; só acrescenta uma flag ao modo atual.
        unsafe { SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 }
    }

    pub fn width(stream: Stream) -> Option<usize> {
        let h = handle(stream)?;
        let mut info = ScreenBufferInfo::default();
        // SAFETY: estrutura com o layout de CONSOLE_SCREEN_BUFFER_INFO, escrita pela API.
        if unsafe { GetConsoleScreenBufferInfo(h, &mut info) } == 0 {
            return None;
        }
        let columns = i32::from(info.window.right) - i32::from(info.window.left) + 1;
        (columns >= 20).then_some(columns as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_keeps_its_meaning_in_pure_ascii() {
        let original = r#"{"título":"Configuração ✓ 😀","n":1}"#;
        let escaped = ascii_json(original.as_bytes());
        assert!(escaped.is_ascii());
        let back: serde_json::Value = serde_json::from_slice(&escaped).unwrap();
        let expected: serde_json::Value = serde_json::from_str(original).unwrap();
        assert_eq!(back, expected);
        // Emoji fora do BMP vira par substituto (barra invertida = char 92).
        let slash = char::from(92);
        let pair = format!("{slash}ud83d{slash}ude00");
        assert!(String::from_utf8(escaped).unwrap().contains(&pair));
    }
}
