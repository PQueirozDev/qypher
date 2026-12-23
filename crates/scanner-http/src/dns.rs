//! Verificações por DNS, sem nenhuma requisição HTTP ao site:
//! - proteção do domínio contra e-mails falsos (SPF e DMARC);
//! - scripts carregados de domínios que não existem mais (qualquer um pode registrá-los e
//!   passar a rodar código em todos os visitantes).
//!
//! Só rodam para domínios públicos; endereços IP, `localhost` e redes internas ficam de fora.
//! Uma resposta incerta do DNS (tempo esgotado, servidor fora) nunca vira achado.
use crate::page::{registrable, shared_hosting};
use hickory_resolver::{proto::rr::RData, TokioResolver};
use scanner_core::{CheckResult, CheckStatus, Finding, LogLevel, Scan, Severity};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

const DMARC_REF: &str = "Google — Diretrizes para remetentes de e-mail (SPF, DKIM e DMARC) — https://support.google.com/a/answer/81126";
const SCRIPT_REF: &str = "OWASP Top 10 A08 Falhas de integridade — https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/";

/// Resposta do DNS para um nome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Found(Vec<String>),
    /// O nome não existe ou não tem registros desse tipo (resposta definitiva).
    Missing,
    /// Tempo esgotado ou erro do servidor: não dá para concluir nada.
    Unknown,
}

/// Domínio público de verdade (não IP, não rede interna, não nomes reservados para teste).
pub fn public_domain(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && !host.starts_with('[')
        && !scanner_core::presets::is_private_host(&host)
        && ![
            ".local",
            ".localhost",
            ".test",
            ".example",
            ".invalid",
            ".internal",
            ".lan",
            ".home.arpa",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
}

fn resolver() -> Option<TokioResolver> {
    let mut builder = TokioResolver::builder_tokio().ok()?;
    let options = builder.options_mut();
    options.timeout = Duration::from_secs(3);
    options.attempts = 2;
    builder.build().ok()
}

async fn txt(resolver: &TokioResolver, name: &str) -> Answer {
    match resolver.txt_lookup(name).await {
        Ok(lookup) => Answer::Found(
            lookup
                .answers()
                .iter()
                .filter_map(|answer| match &answer.data {
                    // Um apelido (CNAME) no caminho vem junto na resposta e não é texto.
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .map(|part| String::from_utf8_lossy(part).into_owned())
                            .collect::<String>(),
                    ),
                    _ => None,
                })
                .collect(),
        ),
        Err(e) if e.is_nx_domain() || e.is_no_records_found() => Answer::Missing,
        Err(_) => Answer::Unknown,
    }
}

#[allow(clippy::too_many_arguments)]
fn finding(
    id: &str,
    location: &str,
    title: &str,
    severity: Severity,
    evidence: &str,
    impact: &str,
    fix: &str,
    reference: &str,
) -> Finding {
    Finding::at(
        id, location, title, severity, evidence, impact, fix, reference,
    )
}

/// Achados de SPF e DMARC a partir das respostas do DNS. `sends_mail`: o domínio tem MX.
pub fn email_findings(
    domain: &str,
    spf: &Answer,
    dmarc: &Answer,
    sends_mail: bool,
) -> Vec<Finding> {
    let mut out = vec![];
    let spoof_impact = format!(
        "Golpistas podem mandar e-mails como contato@{domain} e boa parte dos provedores entrega sem aviso. É a base de golpes de phishing, boleto falso e troca de PIX em nome da sua marca."
    );
    match dmarc {
        Answer::Unknown => {}
        Answer::Missing => out.push(finding(
            "email.dmarc",
            &format!("_dmarc.{domain}"),
            "Domínio sem DMARC: e-mails falsos em nome do site passam",
            if sends_mail { Severity::Medium } else { Severity::Low },
            &format!("Nenhum registro DMARC em _dmarc.{domain}."),
            &spoof_impact,
            &format!(
                "Publique um TXT em _dmarc.{domain}: \"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}\". Depois de conferir os relatórios, passe para p=reject. Se o domínio não envia e-mail, use p=reject direto."
            ),
            DMARC_REF,
        )),
        Answer::Found(records) => {
            let record = records
                .iter()
                .find(|r| r.trim_start().to_ascii_lowercase().starts_with("v=dmarc1"));
            match record {
                None => out.push(finding(
                    "email.dmarc",
                    &format!("_dmarc.{domain}"),
                    "Domínio sem DMARC: e-mails falsos em nome do site passam",
                    if sends_mail { Severity::Medium } else { Severity::Low },
                    &format!("_dmarc.{domain} existe, mas nenhum registro começa com v=DMARC1."),
                    &spoof_impact,
                    "Corrija o registro para começar com \"v=DMARC1;\" e defina p=quarantine ou p=reject.",
                    DMARC_REF,
                )),
                Some(record) => {
                    let policy = record
                        .split(';')
                        .filter_map(|tag| tag.split_once('='))
                        .find(|(k, _)| k.trim().eq_ignore_ascii_case("p"))
                        .map(|(_, v)| v.trim().to_ascii_lowercase());
                    if policy.as_deref() != Some("quarantine") && policy.as_deref() != Some("reject") {
                        out.push(finding(
                            "email.dmarc",
                            &format!("_dmarc.{domain}"),
                            "DMARC só monitora: e-mails falsos ainda são entregues",
                            Severity::Low,
                            &format!(
                                "Política DMARC: p={}.",
                                policy.unwrap_or_else(|| "ausente".into())
                            ),
                            "Com p=none, os provedores apenas relatam a falsificação; a mensagem falsa continua chegando à caixa de entrada.",
                            "Quando os relatórios mostrarem que seus e-mails legítimos passam, troque para p=quarantine e depois p=reject.",
                            DMARC_REF,
                        ));
                    }
                }
            }
        }
    }
    match spf {
        Answer::Unknown => {}
        Answer::Missing => out.push(finding(
            "email.spf",
            domain,
            "Domínio sem SPF",
            Severity::Low,
            &format!("Nenhum registro v=spf1 em {domain}."),
            "Sem SPF, os provedores não sabem quais servidores podem mandar e-mail pelo domínio, e o DMARC perde metade da proteção.",
            "Publique um TXT \"v=spf1 include:<seu provedor> -all\". Se o domínio não envia e-mail, \"v=spf1 -all\".",
            DMARC_REF,
        )),
        Answer::Found(records) => {
            let spf: Vec<&String> = records
                .iter()
                .filter(|r| r.trim_start().to_ascii_lowercase().starts_with("v=spf1"))
                .collect();
            if spf.is_empty() {
                out.push(finding(
                    "email.spf",
                    domain,
                    "Domínio sem SPF",
                    Severity::Low,
                    &format!("Nenhum registro v=spf1 em {domain}."),
                    "Sem SPF, os provedores não sabem quais servidores podem mandar e-mail pelo domínio, e o DMARC perde metade da proteção.",
                    "Publique um TXT \"v=spf1 include:<seu provedor> -all\". Se o domínio não envia e-mail, \"v=spf1 -all\".",
                    DMARC_REF,
                ));
            } else if spf.len() > 1 {
                out.push(finding(
                    "email.spf",
                    domain,
                    "Mais de um registro SPF: nenhum vale",
                    Severity::Medium,
                    &format!("{} registros v=spf1 em {domain}.", spf.len()),
                    "Com dois registros SPF, os provedores tratam o SPF como erro permanente; na prática o domínio fica sem SPF.",
                    "Junte tudo em um único registro v=spf1, com todos os include: necessários, terminando em -all ou ~all.",
                    DMARC_REF,
                ));
            } else {
                let terms: Vec<String> = spf[0]
                    .split_whitespace()
                    .map(str::to_ascii_lowercase)
                    .collect();
                let all = terms
                    .iter()
                    .find(|t| t.trim_start_matches(['+', '-', '~', '?']) == "all");
                // `redirect=` entrega a decisão a outro registro (comum em provedores): sem
                // `all` aqui, a regra final é a do destino.
                let delegated = all.is_none() && terms.iter().any(|t| t.starts_with("redirect="));
                let (severity, title, evidence) = match all.map(String::as_str) {
                    None if delegated => (None, "", ""),
                    Some("all" | "+all") => (
                        Some(Severity::High),
                        "SPF autoriza qualquer servidor a mandar e-mail pelo domínio",
                        "O registro SPF termina em +all.",
                    ),
                    Some("?all") => (
                        Some(Severity::Low),
                        "SPF neutro (?all) não protege o domínio",
                        "O registro SPF termina em ?all.",
                    ),
                    None => (
                        Some(Severity::Low),
                        "SPF sem regra final (-all ou ~all)",
                        "O registro SPF não tem o mecanismo all no fim.",
                    ),
                    _ => (None, "", ""),
                };
                if let Some(severity) = severity {
                    out.push(finding(
                        "email.spf",
                        domain,
                        title,
                        severity,
                        evidence,
                        "Servidores que não são seus continuam podendo mandar e-mail como o seu domínio sem falhar no SPF.",
                        "Termine o registro com -all (ou ~all durante a migração), listando só os servidores e provedores que você usa.",
                        DMARC_REF,
                    ));
                }
            }
        }
    }
    out
}

fn record(
    scan: &mut Scan,
    id: &str,
    resource: &str,
    findings: Vec<Finding>,
    reason: &str,
    inconclusive: bool,
) {
    scan.checks.push(CheckResult {
        detector_id: id.into(),
        detector_version: "1.0.0".into(),
        resource: resource.into(),
        status: if !findings.is_empty() {
            CheckStatus::Finding
        } else if inconclusive {
            CheckStatus::Error
        } else {
            CheckStatus::Passed
        },
        reason: reason.into(),
        findings: findings.clone(),
        not_applicable: false,
    });
    scan.findings.extend(findings);
}

/// SPF e DMARC do domínio do site. Consultas de DNS não contam no orçamento de requisições
/// (não tocam o servidor do site).
pub async fn email(scan: &mut Scan, url: &Url, cancel: &CancellationToken) -> Result<(), String> {
    let Some(host) = url.host_str().filter(|h| public_domain(h)) else {
        return Ok(());
    };
    if shared_hosting(host) {
        // `meu-site.vercel.app`: o DNS de `vercel.app` é da plataforma, não do dono do site.
        scan.log(
            "email.dns",
            "Site em plataforma de hospedagem compartilhada; SPF e DMARC são da plataforma e não foram avaliados.",
            LogLevel::Info,
        );
        return Ok(());
    }
    let Some(resolver) = resolver() else {
        scan.log(
            "email.dns",
            "DNS do sistema indisponível; SPF e DMARC não verificados.",
            LogLevel::Warn,
        );
        return Ok(());
    };
    let domain = registrable(host);
    let (spf_name, dmarc_name, mx_name) = (
        format!("{domain}."),
        format!("_dmarc.{domain}."),
        format!("{domain}."),
    );
    let lookups = async {
        tokio::join!(
            txt(&resolver, &spf_name),
            txt(&resolver, &dmarc_name),
            resolver.mx_lookup(mx_name.as_str()),
        )
    };
    let (spf, dmarc, mx) = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("cancelled".into()),
        r = lookups => r,
    };
    let sends_mail = mx.as_ref().is_ok_and(|m| {
        m.answers()
            .iter()
            .any(|answer| matches!(answer.data, RData::MX(_)))
    });
    let inconclusive = spf == Answer::Unknown || dmarc == Answer::Unknown;
    let findings = email_findings(&domain, &spf, &dmarc, sends_mail);
    scan.log(
        "email.dns",
        &format!(
            "SPF e DMARC de {domain} consultados no DNS{}.",
            if inconclusive {
                " (resposta incompleta; parte inconclusiva)"
            } else {
                ""
            }
        ),
        LogLevel::Info,
    );
    record(
        scan,
        "email.auth",
        &domain,
        findings,
        "Registros SPF e DMARC do domínio (proteção contra e-mails falsos).",
        inconclusive,
    );
    Ok(())
}

/// Scripts de domínios que não existem mais no DNS.
pub async fn dangling_scripts(
    scan: &mut Scan,
    page: &Url,
    hosts: &[String],
    cancel: &CancellationToken,
) -> Result<(), String> {
    let site_is_public = page.host_str().is_some_and(public_domain);
    let hosts: Vec<&String> = hosts.iter().filter(|h| public_domain(h)).collect();
    if !site_is_public || hosts.is_empty() {
        return Ok(());
    }
    let Some(resolver) = resolver() else {
        return Ok(());
    };
    let mut registrable_missing = vec![];
    let mut subdomain_missing = vec![];
    let mut unreliable = false;
    for host in hosts {
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        let Err(e) = resolver.lookup_ip(format!("{host}.")).await else {
            continue;
        };
        if e.is_no_records_found() && !e.is_nx_domain() {
            // O nome existe (só não tem endereço IP): não está abandonado.
            continue;
        }
        if !e.is_nx_domain() {
            // Tempo esgotado ou servidor fora: o resto também seria inconclusivo.
            unreliable = true;
            break;
        }
        let parent = registrable(host);
        let parent_missing = if parent == **host {
            true
        } else {
            match resolver.lookup_ip(format!("{parent}.")).await {
                Ok(_) => false,
                Err(e) if e.is_nx_domain() => true,
                Err(e) if e.is_no_records_found() => false,
                Err(_) => {
                    unreliable = true;
                    break;
                }
            }
        };
        if parent_missing {
            registrable_missing.push(parent);
        } else {
            subdomain_missing.push(host.clone());
        }
    }
    let mut findings = vec![];
    if !registrable_missing.is_empty() {
        registrable_missing.sort();
        registrable_missing.dedup();
        let mut f = Finding::at(
            "page.dangling-script",
            page.as_str(),
            "Script de um domínio que não existe mais",
            Severity::High,
            &format!("Scripts carregados de domínio sem registro no DNS (NXDOMAIN): {}.", registrable_missing.join(", ")),
            "Se esse domínio (ou o nome na plataforma de hospedagem) estiver livre, qualquer pessoa pode registrá-lo e passar a rodar o código que quiser no navegador de todos os seus visitantes.",
            "Remova a tag <script> ou troque pela versão hospedada no seu site. Se o domínio era seu, registre-o de novo antes de qualquer outra coisa.",
            SCRIPT_REF,
        );
        f.classification = "vulnerability".into();
        findings.push(f);
    }
    if !subdomain_missing.is_empty() {
        let f = Finding::at(
            "page.dangling-script",
            &format!("{}#subdominio", page.as_str()),
            "Script de um endereço que não existe mais",
            Severity::Low,
            &format!("Scripts carregados de endereço que não resolve no DNS: {}.", subdomain_missing.join(", ")),
            "O script não carrega (algo da página pode estar quebrado). Se esse nome apontar (por CNAME) para um serviço de nuvem que outra pessoa possa reivindicar, o código dela passa a rodar no seu site.",
            "Remova a referência ou corrija o endereço. Se o nome tiver um CNAME para um serviço que você não usa mais, apague o registro.",
            SCRIPT_REF,
        );
        findings.push(f);
    }
    scan.log(
        "page.dangling-script",
        if unreliable {
            "DNS não respondeu ao conferir os domínios dos scripts externos; resultado inconclusivo."
        } else {
            "Domínios dos scripts externos conferidos no DNS (nenhuma requisição a eles)."
        },
        LogLevel::Info,
    );
    record(
        scan,
        "page.dangling-script",
        page.as_str(),
        findings,
        "Domínios de scripts externos existem no DNS.",
        unreliable,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(f: &[Finding]) -> Vec<(&str, Severity, &str)> {
        f.iter()
            .map(|f| (f.detector_id.as_str(), f.severity.clone(), f.title.as_str()))
            .collect()
    }
    fn found(v: &str) -> Answer {
        Answer::Found(vec![v.into()])
    }

    #[test]
    fn email_protection_is_judged_from_spf_and_dmarc() {
        let good = email_findings(
            "a.com",
            &found("v=spf1 include:_spf.google.com -all"),
            &found("v=DMARC1; p=reject"),
            true,
        );
        assert!(good.is_empty(), "{:?}", ids(&good));
        // `redirect=` delega a regra final a outro registro: não falta nada.
        let delegated = email_findings(
            "a.com",
            &found("v=spf1 redirect=_spf.provedor.com"),
            &found("v=DMARC1; p=reject"),
            true,
        );
        assert!(delegated.is_empty(), "{:?}", ids(&delegated));

        let none = email_findings("a.com", &Answer::Missing, &Answer::Missing, true);
        let got = ids(&none);
        assert!(got
            .iter()
            .any(|(id, s, _)| *id == "email.dmarc" && *s == Severity::Medium));
        assert!(got
            .iter()
            .any(|(id, s, _)| *id == "email.spf" && *s == Severity::Low));
        // Sem MX, a falta de DMARC é menos grave (o domínio não envia e-mail).
        let no_mail = email_findings("a.com", &found("v=spf1 -all"), &Answer::Missing, false);
        assert_eq!(no_mail[0].severity, Severity::Low);

        let open = email_findings(
            "a.com",
            &found("v=spf1 +all"),
            &found("v=DMARC1; p=none; rua=mailto:x@a.com"),
            true,
        );
        let got = ids(&open);
        assert!(got
            .iter()
            .any(|(id, s, _)| *id == "email.spf" && *s == Severity::High));
        assert!(got
            .iter()
            .any(|(id, _, t)| *id == "email.dmarc" && t.contains("só monitora")));

        let twice = email_findings(
            "a.com",
            &Answer::Found(vec!["v=spf1 -all".into(), "v=spf1 ~all".into()]),
            &found("v=DMARC1; p=quarantine"),
            true,
        );
        assert_eq!(
            ids(&twice),
            vec![(
                "email.spf",
                Severity::Medium,
                "Mais de um registro SPF: nenhum vale"
            )]
        );

        // DNS incerto nunca vira achado.
        assert!(email_findings("a.com", &Answer::Unknown, &Answer::Unknown, true).is_empty());
    }

    #[test]
    fn only_public_domains_are_looked_up() {
        assert!(public_domain("loja.exemplo.com.br"));
        for host in [
            "localhost",
            "127.0.0.1",
            "app.local",
            "x.test",
            "cdn.example",
            "intranet",
            "192.168.0.10",
            "[::1]",
        ] {
            assert!(!public_domain(host), "{host}");
        }
        assert_eq!(registrable("www.loja.exemplo.com.br"), "exemplo.com.br");
        assert_eq!(registrable("cdn.polyfill.io"), "polyfill.io");
        assert_eq!(registrable("a.com"), "a.com");
        assert_eq!(registrable("x.dev.io"), "dev.io");
        assert_eq!(registrable("www.loja.app.br"), "loja.app.br");
        // Em plataformas compartilhadas, o "domínio" do cliente é o subdomínio.
        assert_eq!(
            registrable("site-drab-kappa-36.vercel.app"),
            "site-drab-kappa-36.vercel.app"
        );
        assert_eq!(registrable("a.b.up.railway.app"), "b.up.railway.app");
        assert!(shared_hosting("meu-site.netlify.app"));
        assert!(!shared_hosting("meusite.com.br"));
    }

    /// DNS mínimo em loopback: repete a pergunta e responde conforme o começo do nome.
    async fn dns_server() -> u16 {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((_, from)) = socket.recv_from(&mut buf).await {
                let mut end = 12;
                while buf[end] != 0 {
                    end += 1 + buf[end] as usize;
                }
                end += 5; // zero final, tipo e classe
                let name = String::from_utf8_lossy(&buf[13..end]).into_owned();
                let (code, records): (u8, Vec<(u8, &[u8])>) = if name.starts_with("texto") {
                    // TXT em dois pedaços, que precisam ser juntados.
                    (0, vec![(16, b"\x07v=spf1 \x04-all")])
                } else if name.starts_with("apelido") {
                    (0, vec![(5, b"\x05texto\0"), (16, b"\x04-all")])
                } else if name.starts_with("vazio") {
                    (0, vec![])
                } else if name.starts_with("falha") {
                    (2, vec![])
                } else {
                    (3, vec![])
                };
                let mut out = buf[..2].to_vec();
                out.extend([0x81, 0x80 | code, 0, 1, 0, records.len() as u8, 0, 0, 0, 0]);
                out.extend(&buf[12..end]);
                for (kind, data) in records {
                    if kind == 16 && name.starts_with("apelido") {
                        out.extend(b"\x05texto\0");
                    } else {
                        out.extend([0xc0, 12]);
                    }
                    out.extend([0, kind, 0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
                    out.extend(data);
                }
                let _ = socket.send_to(&out, from).await;
            }
        });
        port
    }

    #[tokio::test]
    async fn dns_answers_keep_missing_apart_from_unknown() {
        use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
        let mut udp = ConnectionConfig::udp();
        udp.port = dns_server().await;
        let server = NameServerConfig::new("127.0.0.1".parse().unwrap(), true, vec![udp]);
        let mut builder = TokioResolver::builder_with_config(
            ResolverConfig::from_parts(None, vec![], vec![server]),
            Default::default(),
        );
        builder.options_mut().timeout = Duration::from_secs(1);
        builder.options_mut().attempts = 1;
        let resolver = builder.build().unwrap();
        assert_eq!(txt(&resolver, "texto.").await, found("v=spf1 -all"));
        assert_eq!(txt(&resolver, "apelido.").await, found("-all"));
        assert_eq!(txt(&resolver, "vazio.").await, Answer::Missing);
        assert_eq!(txt(&resolver, "sumiu.").await, Answer::Missing);
        // Erro do servidor não prova que o registro falta.
        assert_eq!(txt(&resolver, "falha.").await, Answer::Unknown);
        // A base do achado de script abandonado: só NXDOMAIN conta como domínio inexistente.
        let gone = resolver.lookup_ip("sumiu.").await.unwrap_err();
        assert!(gone.is_nx_domain());
        let empty = resolver.lookup_ip("vazio.").await.unwrap_err();
        assert!(empty.is_no_records_found() && !empty.is_nx_domain());
        assert!(!resolver
            .lookup_ip("falha.")
            .await
            .unwrap_err()
            .is_nx_domain());
    }
}
