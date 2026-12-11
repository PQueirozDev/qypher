//! Pixel art do logo do Qypher (o mesmo de `site/public/assets/qypher-logo.svg`), desenhada
//! no terminal com meios-blocos: cada caractere mostra dois pixels, um em cima (cor do texto)
//! e um embaixo (cor de fundo). Em cor de 24 bits fica idêntica ao SVG; sem cor, só a forma.

/// Grade 56×19 do logo. `0` = transparente; `1..` = índice em [`PALETTE`] + 1.
const LOGO: [&str; 19] = [
    "00000011110000000000000000000000000000000000000000000000",
    "00001111111100000000000000000000000000000000000000000000",
    "00111111111122000000000000000000000000000000000000000000",
    "01111333333122200000000000000000000000000000000000000000",
    "11133333333332220000000000000000000000000000000000000000",
    "11333333333333220000000000000000000000000000000000000000",
    "11334333333333220000000000000000000000100000000000000000",
    "11333433333333220000000000000000000000100000000000000000",
    "11333343333333220000011110100010111100111100011100101100",
    "11333433333333220000100010100010100010100010100010110010",
    "11334333444433220000100010100010100010100010111110100000",
    "11333333333333220000100010100010100010100010100000100000",
    "11133333333332220000011110011110111100100010011110100000",
    "01113333333322200000000010000010100000000000000000000000",
    "00111133331122000000000010111100100000000000000000000000",
    "00002222222222000000000000000000000000000000000000000000",
    "00000022220222000000000000000000000000000000000000000000",
    "00000000000022200000000000000000000000000000000000000000",
    "00000000000002220000000000000000000000000000000000000000",
];

/// Creme, sombra, interior escuro e o `>_` aceso.
const PALETTE: [(u8, u8, u8); 4] = [
    (236, 227, 192),
    (191, 179, 140),
    (20, 18, 14),
    (255, 248, 226),
];

/// Pixels "acesos" quando não há cor: a forma sem o interior escuro.
const LIT: [bool; 4] = [true, true, false, true];

/// Largura do logo completo e só do símbolo (o "Q" de terminal).
pub const LOGO_WIDTH: usize = 56;
pub const MARK_WIDTH: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// Sem cor: blocos só onde a forma é clara.
    Mono,
    /// Paleta de 256 cores (terminais Unix sem cor de 24 bits).
    Palette256,
    /// Cor de 24 bits.
    True,
}

fn pixel(x: usize, y: usize) -> Option<usize> {
    let row = LOGO.get(y)?.as_bytes();
    match row.get(x)? {
        b'0' => None,
        d => Some((d - b'1') as usize),
    }
}

/// Cor RGB → índice do cubo 6×6×6 da paleta de 256 cores.
fn cube(c: (u8, u8, u8)) -> u8 {
    let level = |v: u8| ((v as u16 * 5 + 127) / 255) as u8;
    16 + 36 * level(c.0) + 6 * level(c.1) + level(c.2)
}

fn color(depth: Depth, background: bool, c: (u8, u8, u8)) -> String {
    let base = if background { 48 } else { 38 };
    match depth {
        Depth::True => format!("{base};2;{};{};{}", c.0, c.1, c.2),
        _ => format!("{base};5;{}", cube(c)),
    }
}

/// Desenha as colunas `0..width` do logo, cada linha com o recuo `indent`.
#[cfg(test)]
pub fn render(depth: Depth, width: usize, indent: usize) -> String {
    let pad = " ".repeat(indent);
    lines(depth, width)
        .iter()
        .map(|l| format!("{pad}{}\n", l.trim_end()))
        .collect()
}

/// As linhas do logo, cada uma com exatamente `width` colunas visíveis.
pub fn lines(depth: Depth, width: usize) -> Vec<String> {
    let mut out = vec![];
    for y in (0..LOGO.len()).step_by(2) {
        let mut line = String::new();
        for x in 0..width {
            let top = pixel(x, y);
            let bottom = pixel(x, y + 1);
            if depth == Depth::Mono {
                let lit = |p: Option<usize>| p.is_some_and(|i| LIT[i]);
                line.push(match (lit(top), lit(bottom)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                });
                continue;
            }
            let fg = |i: usize| color(depth, false, PALETTE[i]);
            match (top, bottom) {
                (None, None) => line.push(' '),
                (Some(t), None) => line.push_str(&format!("\x1b[{}m▀\x1b[0m", fg(t))),
                (None, Some(b)) => line.push_str(&format!("\x1b[{}m▄\x1b[0m", fg(b))),
                (Some(t), Some(b)) if t == b => line.push_str(&format!("\x1b[{}m█\x1b[0m", fg(t))),
                (Some(t), Some(b)) => line.push_str(&format!(
                    "\x1b[{};{}m▀\x1b[0m",
                    fg(t),
                    color(depth, true, PALETTE[b])
                )),
            }
        }
        out.push(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_grid_is_rectangular_and_uses_the_palette() {
        for row in LOGO {
            assert_eq!(row.len(), LOGO_WIDTH);
            assert!(row
                .bytes()
                .all(|b| b == b'0' || (b'1'..=b'0' + PALETTE.len() as u8).contains(&b)));
        }
    }

    #[test]
    fn mono_render_is_plain_text_with_the_shape() {
        let art = render(Depth::Mono, LOGO_WIDTH, 2);
        assert_eq!(art.lines().count(), 10);
        assert!(!art.contains('\x1b'));
        assert!(art.lines().all(|l| l.chars().count() <= LOGO_WIDTH + 2));
        assert!(art.contains('█'));
        let color = render(Depth::True, MARK_WIDTH, 0);
        assert!(color.contains("38;2;236;227;192"), "creme do logo");
    }
}
