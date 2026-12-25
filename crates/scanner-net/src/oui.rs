//! Fabricante a partir do prefixo OUI (os 3 primeiros octetos do MAC). Não embarcamos a base
//! completa da IEEE (são vários MB): esta é uma lista curada dos fabricantes mais comuns numa
//! rede doméstica. Um prefixo fora dela devolve `None` — e o aparelho é mostrado como
//! "fabricante não identificado", nunca com um palpite inventado.

/// `(prefixo em maiúsculas "AA:BB:CC", fabricante)`. Ordenada só para facilitar a leitura.
const OUI: &[(&str, &str)] = &[
    // Apple
    ("00:03:93", "Apple"),
    ("00:1B:63", "Apple"),
    ("00:1E:C2", "Apple"),
    ("00:25:00", "Apple"),
    ("3C:07:54", "Apple"),
    ("40:CB:C0", "Apple"),
    ("A4:83:E7", "Apple"),
    ("AC:BC:32", "Apple"),
    ("F0:18:98", "Apple"),
    ("F4:0F:24", "Apple"),
    // Samsung
    ("00:12:FB", "Samsung"),
    ("00:15:99", "Samsung"),
    ("08:08:C2", "Samsung"),
    ("1C:62:B8", "Samsung"),
    ("5C:0A:5B", "Samsung"),
    ("78:1F:DB", "Samsung"),
    ("E8:50:8B", "Samsung"),
    // Google / Nest
    ("00:1A:11", "Google"),
    ("3C:5A:B4", "Google"),
    ("54:60:09", "Google"),
    ("A4:77:33", "Google"),
    ("DA:A1:19", "Google"),
    // Amazon (Echo, Fire, Kindle)
    ("44:65:0D", "Amazon"),
    ("68:37:E9", "Amazon"),
    ("74:C2:46", "Amazon"),
    ("F0:27:2D", "Amazon"),
    ("FC:65:DE", "Amazon"),
    // Raspberry Pi
    ("B8:27:EB", "Raspberry Pi"),
    ("DC:A6:32", "Raspberry Pi"),
    ("E4:5F:01", "Raspberry Pi"),
    ("28:CD:C1", "Raspberry Pi"),
    // Espressif (ESP32/ESP8266 — base de muitos IoT caseiros)
    ("24:0A:C4", "Espressif (IoT)"),
    ("30:AE:A4", "Espressif (IoT)"),
    ("A0:20:A6", "Espressif (IoT)"),
    ("CC:50:E3", "Espressif (IoT)"),
    ("EC:FA:BC", "Espressif (IoT)"),
    // Tuya (lâmpadas/tomadas inteligentes)
    ("10:D5:61", "Tuya (IoT)"),
    ("50:8A:06", "Tuya (IoT)"),
    ("68:57:2D", "Tuya (IoT)"),
    // Intel
    ("00:1B:21", "Intel"),
    ("3C:A9:F4", "Intel"),
    ("7C:7A:91", "Intel"),
    ("94:65:9C", "Intel"),
    ("A0:A8:CD", "Intel"),
    // TP-Link
    ("00:31:92", "TP-Link"),
    ("50:C7:BF", "TP-Link"),
    ("98:DA:C4", "TP-Link"),
    ("AC:84:C6", "TP-Link"),
    ("EC:08:6B", "TP-Link"),
    // Xiaomi
    ("28:6C:07", "Xiaomi"),
    ("64:09:80", "Xiaomi"),
    ("78:11:DC", "Xiaomi"),
    ("F0:B4:29", "Xiaomi"),
    // Huawei
    ("00:E0:FC", "Huawei"),
    ("48:46:FB", "Huawei"),
    ("E0:24:7F", "Huawei"),
    // Roteadores / rede
    ("00:05:5D", "D-Link"),
    ("1C:BD:B9", "D-Link"),
    ("00:18:E7", "Cameo/Netgear"),
    ("A0:63:91", "Netgear"),
    ("C0:3F:0E", "Netgear"),
    ("00:0C:29", "VMware (máquina virtual)"),
    ("00:50:56", "VMware (máquina virtual)"),
    ("08:00:27", "VirtualBox (máquina virtual)"),
    ("52:54:00", "QEMU/KVM (máquina virtual)"),
    // Sonos / mídia
    ("00:0E:58", "Sonos"),
    ("94:9F:3E", "Sonos"),
    ("B8:E9:37", "Sonos"),
    // Impressoras
    ("00:00:48", "Epson"),
    ("00:26:AB", "Epson"),
    ("00:1B:A9", "Brother"),
    ("30:05:5C", "Brother"),
    ("3C:2A:F4", "Brother"),
    ("00:1E:0B", "HP"),
    ("9C:B6:54", "HP"),
    ("A0:48:1C", "HP"),
    // Câmeras
    ("00:12:12", "Hikvision"),
    ("44:19:B6", "Hikvision"),
    ("BC:AD:28", "Hikvision"),
    ("00:0F:7C", "Dahua"),
    ("3C:EF:8C", "Dahua"),
];

/// Fabricante do dono do MAC, ou `None` se o prefixo não está na lista curada.
/// Aceita MAC separado por `:` ou `-`, em qualquer caixa.
pub fn vendor(mac: &str) -> Option<&'static str> {
    let prefix = normalize_prefix(mac)?;
    OUI.iter()
        .find(|(oui, _)| *oui == prefix)
        .map(|(_, name)| *name)
}

/// `aa-bb-cc-...` ou `aa:bb:cc:...` → `AA:BB:CC` (só os 3 primeiros octetos).
fn normalize_prefix(mac: &str) -> Option<String> {
    let bytes: Vec<&str> = mac.split([':', '-']).take(3).collect();
    if bytes.len() != 3 || bytes.iter().any(|b| b.len() != 2) {
        return None;
    }
    Some(bytes.join(":").to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_separators_and_any_case() {
        assert_eq!(vendor("b8:27:eb:12:34:56"), Some("Raspberry Pi"));
        assert_eq!(vendor("B8-27-EB-AB-CD-EF"), Some("Raspberry Pi"));
        assert_eq!(vendor("a4:83:e7:00:00:01"), Some("Apple"));
    }

    #[test]
    fn unknown_prefix_is_none_never_a_guess() {
        assert_eq!(vendor("12:34:56:78:9a:bc"), None);
        assert_eq!(vendor("not-a-mac"), None);
        assert_eq!(vendor(""), None);
    }
}
