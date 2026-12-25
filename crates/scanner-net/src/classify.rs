//! Dá sentido aos sinais coletados: nome do serviço de cada porta, tipo provável do aparelho e
//! a leitura de risco (o lado "auditoria" do Qypher). Nada aqui age sobre a rede — só interpreta.
use crate::{DeviceKind, PortService, Risk, RiskLevel};

/// As portas que a varredura testa. São conexões TCP comuns e não destrutivas — a mesma linha
/// das sondas do `qypher scan`. Cada uma serve para saber se o aparelho está vivo e dar pista
/// do que ele é.
pub const PROBE_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (23, "Telnet"),
    (53, "DNS"),
    (80, "HTTP"),
    (139, "NetBIOS"),
    (443, "HTTPS"),
    (445, "SMB"),
    (554, "RTSP (câmera)"),
    (631, "IPP (impressora)"),
    (1883, "MQTT (IoT)"),
    (3389, "RDP"),
    (5000, "UPnP/serviço"),
    (8080, "HTTP alternativo"),
    (8443, "HTTPS alternativo"),
    (9100, "impressão (JetDirect)"),
    (32400, "Plex"),
];

/// Nome legível de uma porta conhecida (ou `porta N`).
pub fn service(port: u16) -> PortService {
    let name = PROBE_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, n)| (*n).to_string())
        .unwrap_or_else(|| format!("porta {port}"));
    PortService { port, name }
}

/// Tipo provável do aparelho a partir das portas abertas e de ser ou não o gateway.
pub fn kind(is_gateway: bool, ports: &[u16]) -> DeviceKind {
    let has = |p: u16| ports.contains(&p);
    if is_gateway {
        return DeviceKind::Router;
    }
    if has(9100) || has(631) {
        DeviceKind::Printer
    } else if has(554) {
        DeviceKind::Camera
    } else if has(32400) || has(445) && has(5000) {
        DeviceKind::Nas
    } else if has(1883) {
        DeviceKind::IoT
    } else if has(3389) || has(445) || has(139) || has(22) {
        DeviceKind::Computer
    } else {
        DeviceKind::Unknown
    }
}

/// Leitura de risco de um aparelho. Conservadora: só aponta o que é um sinal real e explica em
/// português o que fazer — e a ação de bloquear sempre aponta para o roteador, nunca para um
/// ataque à rede. `suspect` liga o aviso de aparelho desconhecido; fica desligado para o
/// próprio computador e o roteador, que são papéis esperados.
pub fn risks(vendor: Option<&str>, ports: &[u16], suspect: bool) -> Vec<Risk> {
    let has = |p: u16| ports.contains(&p);
    let mut out = Vec::new();
    if has(23) {
        out.push(Risk {
            level: RiskLevel::High,
            label: "Telnet aberto".into(),
            detail: "A porta 23 (Telnet) manda senha em texto puro e é alvo clássico de botnets de IoT. Desligue o Telnet no aparelho e prefira SSH.".into(),
        });
    }
    if has(3389) {
        out.push(Risk {
            level: RiskLevel::Medium,
            label: "Área de trabalho remota (RDP) exposta".into(),
            detail: "A porta 3389 permite controle remoto do computador. Confirme que o acesso é seu e restrinja por firewall ou VPN.".into(),
        });
    }
    if has(445) || has(139) {
        out.push(Risk {
            level: RiskLevel::Medium,
            label: "Compartilhamento SMB/NetBIOS visível".into(),
            detail: "Portas 445/139 expõem compartilhamento de arquivos do Windows. Verifique se as pastas compartilhadas e as senhas são intencionais.".into(),
        });
    }
    if suspect && vendor.is_none() && !ports.is_empty() {
        out.push(Risk {
            level: RiskLevel::Info,
            label: "Aparelho não identificado".into(),
            detail: "O fabricante não foi reconhecido pelo MAC. Se você não reconhece este aparelho, bloqueie o MAC dele no painel do seu roteador.".into(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_by_signature_ports() {
        assert_eq!(kind(true, &[53, 80]), DeviceKind::Router);
        assert_eq!(kind(false, &[9100]), DeviceKind::Printer);
        assert_eq!(kind(false, &[554]), DeviceKind::Camera);
        assert_eq!(kind(false, &[445, 139]), DeviceKind::Computer);
        assert_eq!(kind(false, &[1883]), DeviceKind::IoT);
        assert_eq!(kind(false, &[]), DeviceKind::Unknown);
    }

    #[test]
    fn telnet_is_high_and_blocking_points_at_the_router() {
        let r = risks(Some("Tuya (IoT)"), &[23, 80], true);
        assert_eq!(r[0].level, RiskLevel::High);
        let unknown = risks(None, &[80], true);
        assert!(unknown.iter().any(|x| x.detail.contains("roteador")));
    }

    #[test]
    fn a_quiet_known_device_has_no_risk() {
        assert!(risks(Some("Apple"), &[], true).is_empty());
    }

    #[test]
    fn expected_roles_do_not_raise_the_unknown_warning() {
        // Roteador/próprio computador (suspect = false): sem aviso de desconhecido.
        assert!(risks(None, &[80], false).is_empty());
        assert!(risks(None, &[80], true)
            .iter()
            .any(|x| x.label.contains("não identificado")));
    }
}
