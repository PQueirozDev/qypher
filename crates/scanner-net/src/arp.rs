//! Lê a tabela ARP/vizinhos do próprio sistema operacional (nunca monta pacotes crus, que
//! exigiriam privilégio). Depois da varredura TCP o SO já resolveu o MAC de quem respondeu,
//! então a tabela vira a lista de quem está na rede. Cada SO tem um comando e um formato:
//! Windows `arp -a`, Linux `ip neigh` (com `arp -n` de reserva), macOS `arp -an`.
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::process::Command;

/// `IP → MAC normalizado (aa:bb:cc:dd:ee:ff)` para os vizinhos conhecidos pelo SO.
pub fn table() -> HashMap<Ipv4Addr, String> {
    let text = raw_table();
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some((ip, mac)) = parse_line(line) {
            map.entry(ip).or_insert(mac);
        }
    }
    map
}

/// Roda o comando certo do SO e devolve a saída de texto (vazia se o comando falhar).
fn raw_table() -> String {
    #[cfg(target_os = "windows")]
    let candidates: &[(&str, &[&str])] = &[("arp", &["-a"])];
    #[cfg(target_os = "linux")]
    let candidates: &[(&str, &[&str])] = &[("ip", &["neigh", "show"]), ("arp", &["-n"])];
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("arp", &["-an"])];
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    let candidates: &[(&str, &[&str])] = &[("arp", &["-an"])];

    for (bin, args) in candidates {
        if let Ok(out) = Command::new(bin).args(*args).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).into_owned();
                if !text.trim().is_empty() {
                    return text;
                }
            }
        }
    }
    String::new()
}

/// Extrai (IPv4, MAC) de uma linha, qualquer que seja o formato. Procura o primeiro token que
/// pareça IPv4 e o primeiro que pareça MAC; ignora entradas incompletas (`incomplete`, `<incomplete>`).
fn parse_line(line: &str) -> Option<(Ipv4Addr, String)> {
    let ip = line
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find_map(|tok| tok.parse::<Ipv4Addr>().ok())?;
    let mac = line.split_whitespace().find_map(normalize_mac)?;
    Some((ip, mac))
}

/// `aa-bb-cc-dd-ee-ff` ou `aa:bb:cc:dd:ee:ff` → `aa:bb:cc:dd:ee:ff`; qualquer outra coisa é `None`.
/// Recusa o MAC de difusão/zerado, que não representa um aparelho.
fn normalize_mac(token: &str) -> Option<String> {
    let parts: Vec<&str> = token.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    if parts
        .iter()
        .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let mac = parts.join(":").to_ascii_lowercase();
    if mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" {
        return None;
    }
    Some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_arp_a() {
        let line = "  192.168.0.1          a4-83-e7-11-22-33     dinâmico";
        let (ip, mac) = parse_line(line).unwrap();
        assert_eq!(ip, Ipv4Addr::new(192, 168, 0, 1));
        assert_eq!(mac, "a4:83:e7:11:22:33");
    }

    #[test]
    fn parses_linux_ip_neigh() {
        let line = "192.168.0.23 dev wlan0 lladdr b8:27:eb:ab:cd:ef REACHABLE";
        let (ip, mac) = parse_line(line).unwrap();
        assert_eq!(ip, Ipv4Addr::new(192, 168, 0, 23));
        assert_eq!(mac, "b8:27:eb:ab:cd:ef");
    }

    #[test]
    fn parses_macos_arp_an() {
        let line = "? (192.168.1.5) at 3c:07:54:aa:bb:cc on en0 ifscope [ethernet]";
        let (ip, mac) = parse_line(line).unwrap();
        assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 5));
        assert_eq!(mac, "3c:07:54:aa:bb:cc");
    }

    #[test]
    fn skips_incomplete_and_broadcast() {
        assert!(parse_line("192.168.0.9 dev eth0  INCOMPLETE").is_none());
        assert!(parse_line("? (192.168.0.255) at ff:ff:ff:ff:ff:ff on en0").is_none());
        assert!(parse_line("sem ip nem mac aqui").is_none());
    }
}
