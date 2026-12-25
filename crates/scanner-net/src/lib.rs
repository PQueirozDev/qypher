//! Inventário da rede local do Qypher. Descobre os aparelhos conectados, identifica cada um
//! (fabricante pelo MAC, tipo pelas portas) e lê os riscos — tudo sem privilégio de
//! administrador e **sem nenhuma técnica de ataque**: só uma varredura TCP comum (igual às
//! sondas do `qypher scan`) e a leitura da tabela ARP do próprio sistema. O Qypher nunca
//! derruba, bloqueia ou falsifica nada na rede; a ação de remover um aparelho acontece no
//! lugar certo, o painel do roteador, e este relatório explica como.
//!
//! Suposição: rede IPv4 /24 (o padrão doméstico, 254 endereços). Redes com outra máscara têm
//! o inventário limitado ao /24 do computador.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};

mod arp;
mod classify;
mod oui;

pub use classify::PROBE_PORTS;

/// Opções da varredura. Os padrões cobrem uma rede doméstica em poucos segundos.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Tempo limite de cada tentativa de conexão TCP.
    pub port_timeout: Duration,
    /// Máximo de conexões simultâneas (uma trava limita o total aberto de uma vez).
    pub concurrency: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            port_timeout: Duration::from_millis(350),
            concurrency: 512,
        }
    }
}

/// Tipo provável de um aparelho.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Router,
    Computer,
    Phone,
    Printer,
    Camera,
    Nas,
    IoT,
    Unknown,
}

impl DeviceKind {
    /// Rótulo em português para a tela.
    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::Router => "roteador",
            DeviceKind::Computer => "computador",
            DeviceKind::Phone => "celular",
            DeviceKind::Printer => "impressora",
            DeviceKind::Camera => "câmera",
            DeviceKind::Nas => "armazenamento (NAS)",
            DeviceKind::IoT => "dispositivo inteligente (IoT)",
            DeviceKind::Unknown => "não identificado",
        }
    }
}

/// Gravidade de um sinal de risco.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    High,
    Medium,
    Info,
}

/// Uma porta aberta e o nome do serviço mais provável.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortService {
    pub port: u16,
    pub name: String,
}

/// Um sinal de risco lido de um aparelho, com explicação e o que fazer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Risk {
    pub level: RiskLevel,
    pub label: String,
    pub detail: String,
}

/// Um aparelho encontrado na rede.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub kind: DeviceKind,
    pub ports: Vec<PortService>,
    pub risks: Vec<Risk>,
    /// É o próprio computador que roda o Qypher.
    pub is_self: bool,
    /// É (provavelmente) o roteador da rede.
    pub is_gateway: bool,
}

/// O resultado completo do inventário.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkScan {
    /// Ex.: `192.168.0.0/24`.
    pub subnet: String,
    pub local_ip: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub devices: Vec<Device>,
    pub elapsed: Duration,
}

/// Erros que impedem o inventário de começar.
#[derive(Debug)]
pub enum NetError {
    /// Não deu para descobrir o endereço local (sem rede, ou sem rota padrão).
    NoLocalAddress,
    /// O computador está numa faixa pública — o inventário só roda em rede local (RFC 1918).
    NotPrivate(Ipv4Addr),
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetError::NoLocalAddress => write!(
                f,
                "não foi possível descobrir o endereço desta máquina na rede (você está conectado a uma rede?)"
            ),
            NetError::NotPrivate(ip) => write!(
                f,
                "{ip} não é um endereço de rede local; o inventário só roda na sua rede privada"
            ),
        }
    }
}

impl std::error::Error for NetError {}

/// `true` para as faixas privadas RFC 1918 e link-local — as únicas onde o inventário roda.
pub fn is_private(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

/// `true` se o MAC é administrado localmente (bit 0x02 do primeiro octeto) — sinal de endereço
/// aleatório de privacidade, comum em celulares, que explica por que o fabricante não aparece.
pub fn is_random_mac(mac: &str) -> bool {
    mac.split([':', '-'])
        .next()
        .and_then(|b| u8::from_str_radix(b, 16).ok())
        .is_some_and(|first| first & 0x02 != 0)
}

/// Descobre o IPv4 desta máquina abrindo um socket UDP "conectado" a um endereço público.
/// Não envia nenhum pacote; só faz o SO escolher a interface de saída e revelar o IP local.
fn local_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// Executa o inventário. Devolve erro só quando nem dá para começar (sem rede, ou rede pública).
pub async fn scan(options: &ScanOptions) -> Result<NetworkScan, NetError> {
    let started = Instant::now();
    let local_ip = local_ipv4().ok_or(NetError::NoLocalAddress)?;
    if !is_private(local_ip) {
        return Err(NetError::NotPrivate(local_ip));
    }
    let octets = local_ip.octets();
    let base = [octets[0], octets[1], octets[2]];
    let gateway = Ipv4Addr::new(base[0], base[1], base[2], 1);

    let open = sweep(base, options).await;
    let arp = arp::table();

    // Quem está na rede: todo IP com porta aberta, mais todo vizinho que o SO já resolveu
    // (mesmo calado), menos difusão e rede. Sempre incluímos esta própria máquina.
    let mut hosts: BTreeMap<Ipv4Addr, Vec<u16>> = BTreeMap::new();
    for (ip, ports) in open {
        hosts.insert(ip, ports);
    }
    for ip in arp.keys() {
        if ip.octets()[..3] == base[..] {
            hosts.entry(*ip).or_default();
        }
    }
    hosts.entry(local_ip).or_default();

    let gateway_present = hosts.contains_key(&gateway);
    let devices = hosts
        .into_iter()
        .filter(|(ip, _)| {
            let last = ip.octets()[3];
            last != 0 && last != 255
        })
        .map(|(ip, mut ports)| {
            ports.sort_unstable();
            let is_self = ip == local_ip;
            let is_gateway = ip == gateway && gateway_present;
            let mac = arp.get(&ip).cloned();
            let vendor = mac.as_deref().and_then(oui::vendor).map(str::to_string);
            let kind = classify::kind(is_gateway, &ports);
            let risks = classify::risks(vendor.as_deref(), &ports, !is_gateway && !is_self);
            Device {
                ip,
                mac,
                vendor,
                kind,
                ports: ports.into_iter().map(classify::service).collect(),
                risks,
                is_self,
                is_gateway,
            }
        })
        .collect();

    Ok(NetworkScan {
        subnet: format!("{}.{}.{}.0/24", base[0], base[1], base[2]),
        local_ip,
        gateway: gateway_present.then_some(gateway),
        devices,
        elapsed: started.elapsed(),
    })
}

/// Varredura TCP de todo o /24. Uma tarefa por (endereço, porta), com uma trava limitando o
/// total aberto de uma vez. Só registramos portas que aceitaram a conexão; a tentativa em si
/// já faz o SO resolver o MAC de quem está presente, o que a tabela ARP depois aproveita.
async fn sweep(base: [u8; 3], options: &ScanOptions) -> BTreeMap<Ipv4Addr, Vec<u16>> {
    let permits = Arc::new(Semaphore::new(options.concurrency.max(1)));
    let (tx, mut rx) = mpsc::unbounded_channel::<(Ipv4Addr, u16)>();
    let mut tasks = Vec::new();
    for last in 1u8..=254 {
        let ip = Ipv4Addr::new(base[0], base[1], base[2], last);
        for (port, _) in PROBE_PORTS {
            let permits = permits.clone();
            let tx = tx.clone();
            let timeout = options.port_timeout;
            let port = *port;
            tasks.push(tokio::spawn(async move {
                let Ok(_permit) = permits.acquire().await else {
                    return;
                };
                let addr = SocketAddr::from((ip, port));
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(timeout, TcpStream::connect(addr)).await
                {
                    drop(stream);
                    let _ = tx.send((ip, port));
                }
            }));
        }
    }
    drop(tx);

    let mut open: BTreeMap<Ipv4Addr, Vec<u16>> = BTreeMap::new();
    while let Some((ip, port)) = rx.recv().await {
        open.entry(ip).or_default().push(port);
    }
    for task in tasks {
        let _ = task.await;
    }
    open
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges_are_accepted_public_rejected() {
        assert!(is_private(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(is_private(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_private(Ipv4Addr::new(172, 16, 3, 9)));
        assert!(!is_private(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn locally_administered_macs_are_flagged_random() {
        assert!(is_random_mac("02:29:8f:69:ec:2b"));
        assert!(is_random_mac("86:1b:e0:f6:ca:c8"));
        assert!(!is_random_mac("a0:de:0f:f5:0f:ef"));
        assert!(!is_random_mac("b8:27:eb:00:00:01"));
    }

    #[test]
    fn device_kind_labels_are_portuguese() {
        assert_eq!(DeviceKind::Router.label(), "roteador");
        assert_eq!(DeviceKind::Unknown.label(), "não identificado");
    }
}
