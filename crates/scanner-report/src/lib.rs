mod client;
mod pdf;
mod sarif;
use scanner_core::*;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub product: String,
    pub project: Project,
    pub scan: Scan,
    pub limitations: Vec<String>,
    pub redacted: bool,
}

pub fn build(project: &Project, scan: &Scan, redact: bool) -> Report {
    let mut project = project.clone();
    let mut scan = scan.clone();
    for finding in scan.findings.iter_mut().chain(
        scan.checks
            .iter_mut()
            .flat_map(|check| check.findings.iter_mut()),
    ) {
        finding.sample = None;
    }
    // Raw response bodies, cookie values and authorization headers never enter the model.
    if redact {
        // O nome padrão do projeto é o hostname do alvo.
        project.name = "[projeto ocultado]".into();
        // Logs, erro e redirecionamento bloqueado podem citar origens (ex.: redirecionamento
        // canônico seguido para https://www.<alvo>).
        for entry in &mut scan.logs {
            entry.message = scrub_urls(&entry.message);
        }
        scan.error = scan.error.as_deref().map(scrub_urls);
        if let Some(blocked) = &mut scan.blocked_redirect {
            blocked.to = blocked.to.as_ref().map(|_| "[URL ocultada]".into());
            blocked.reason = scrub_urls(&blocked.reason);
        }
        project.url = "[URL ocultada]".into();
        scan.config.url = "[URL ocultada]".into();
        if let Some(a) = &mut scan.config.authorization {
            a.scope = "[escopo ocultado]".into();
            a.external_hosts = a
                .external_hosts
                .iter()
                .map(|_| "[host ocultado]".into())
                .collect();
        }
        scan.config.external_hosts = scan
            .config
            .external_hosts
            .iter()
            .map(|_| "[host ocultado]".into())
            .collect();
        scan.config.path_prefix = "[caminho ocultado]".into();
        for o in &mut scan.observations {
            o.url = "[URL ocultada]".into();
            if let Some(t) = &mut o.tls {
                t.issuer = "[emissor ocultado]".into();
            }
        }
        for c in &mut scan.checks {
            c.resource = "[URL ocultada]".into();
            // Motivos citam destinos de redirecionamento.
            c.reason = scrub_urls(&c.reason);
            for f in &mut c.findings {
                redact_finding(f);
            }
        }
        for f in &mut scan.findings {
            redact_finding(f);
        }
        for o in &mut scan.observations {
            for c in &mut o.cookies {
                c.name = "[cookie]".into();
            }
        }
        // O inventário guarda a estrutura (quantos e quais nomes), não os endereços.
        let hidden = || "[URL ocultada]".to_string();
        let inv = &mut scan.inventory;
        inv.pages.iter_mut().for_each(|p| *p = hidden());
        inv.endpoints.iter_mut().for_each(|e| e.url = hidden());
        for f in &mut inv.forms {
            f.page = hidden();
            f.action = hidden();
        }
        inv.parameters
            .iter_mut()
            .for_each(|p| p.endpoint = hidden());
    }
    let mut limitations = vec![
        "Auditoria automatizada dentro da origem autorizada, com poucos pedidos simultâneos e orçamento limitado. Corpos de resposta são analisados em memória e nunca armazenados.".to_string(),
    ];
    limitations.push(if scan.config.discovery {
        "Exposição: lista fixa de arquivos e painéis conhecidos, validada por assinatura de conteúdo e comparada com a resposta a um caminho inexistente (soft-404). Bundles JavaScript: os das páginas e os chunks citados neles (até 15). Rastreamento limitado a links da própria origem (profundidade 2, até 20 páginas), sem enviar formulários e sem força bruta de caminhos.".into()
    } else {
        "A busca por arquivos expostos e a análise do HTML não foram executadas nesta auditoria.".into()
    });
    limitations.push(if scan.config.active_checks {
        "Testes ativos limitados a CORS, métodos HTTP anunciados, TRACE, introspecção GraphQL e sondas de sinal para SQLi/XSS: uma aspa isolada e um marcador HTML inerte, somente em até dois parâmetros GET não sensíveis já descobertos. Não há execução de JavaScript, escrita ou leitura de dados; os sinais não confirmam exploração.".into()
    } else {
        "Nenhum teste ativo foi executado nesta auditoria.".into()
    });
    limitations.extend([
        "As sondas de SQLi/XSS são apenas indicadores inertes e não confirmam explorabilidade. Autenticação, autorização e lógica de negócio não são testadas pela varredura web comum; use contas e dados sintéticos em um cenário de laboratório dedicado.".to_string(),
        "O índice de postura é um resumo interno dos achados; não é CVSS. Versões de software vêm de cabeçalhos, nomes de arquivo e banners de licença dos bundles e precisam de confirmação.".to_string(),
        "Verificações automatizadas não substituem um teste de invasão manual.".to_string(),
    ]);
    if redact {
        for f in scan
            .findings
            .iter_mut()
            .chain(scan.checks.iter_mut().flat_map(|c| c.findings.iter_mut()))
        {
            if matches!(
                f.detector_id.as_str(),
                "disclosure.robots" | "page.private-ip" | "active.http-redirect"
            ) {
                f.evidence = "Detalhes ocultados na exportação.".into();
            }
        }
    }
    Report {
        product: format!("Qypher {}", ENGINE_VERSION),
        project,
        scan,
        redacted: redact,
        limitations,
    }
}

/// Troca toda URL http(s) de um texto livre por um marcador (o restante é preservado).
fn scrub_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = ["http://", "https://"]
        .iter()
        .filter_map(|scheme| rest.find(scheme))
        .min()
    {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | '"' | '\''))
            .unwrap_or(tail.len());
        // Ponto final de frase não faz parte da URL.
        let end = if tail[..end].ends_with('.') {
            end - 1
        } else {
            end
        };
        out.push_str("[URL ocultada]");
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

fn is_key_or_secret_finding(f: &Finding) -> bool {
    matches!(
        f.detector_id.as_str(),
        "page.bundle-secret" | "exposure.source-map-secret" | "page.public-key"
    )
}

fn redact_finding(f: &mut Finding) {
    // Em achados de chave/segredo, preserve apenas o caminho do arquivo (nunca query,
    // hostname ou credenciais). Isso permite ao responsável localizar o bundle no build.
    if is_key_or_secret_finding(f) {
        let without_scheme = f
            .location
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(&f.location);
        let path = without_scheme
            .find('/')
            .map(|start| &without_scheme[start..])
            .unwrap_or("/");
        let path = path.split(['?', '#']).next().unwrap_or("/");
        f.location = format!("[origem ocultada]{path}");
    } else {
        f.location = "[URL ocultada]".into();
    }
    f.sample = None;
    if f.detector_id == "cookies.attributes" {
        f.evidence = "Cookies com atributos a revisar. Nomes ocultados para exportação.".into();
    }
}
pub fn json(report: &Report) -> Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(report).map_err(|e| e.to_string())
}
pub fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Critical => 5,
        Severity::High => 4,
        Severity::Medium => 3,
        Severity::Low => 2,
        Severity::Info => 1,
        Severity::Unrated => 0,
    }
}

/// Seção "Escopo e autorização": o que foi declarado, por quem rodou, e quando.
pub fn authorization_text(scan: &Scan) -> String {
    match &scan.config.authorization {
        Some(a) => format!(
            "Quem executou declarou ter autorização para auditar {} ({}, em {} UTC). O Qypher não verifica a propriedade do domínio; a responsabilidade pela autorização é de quem executa.{}",
            a.scope,
            if a.method == "flag" { "opção --authorized" } else { "confirmação no terminal" },
            a.declared_at,
            if a.external_hosts.is_empty() {
                String::new()
            } else {
                format!(" Back-ends externos incluídos: {}.", a.external_hosts.join(", "))
            }
        ),
        None if scan.config.authorized => "Autorização declarada por quem executou (relatório anterior ao registro detalhado da declaração).".into(),
        None => "Sem autorização declarada.".into(),
    }
}

/// Seção "Metodologia": o que esta execução fez, com orçamento e opções.
pub fn methodology(scan: &Scan) -> Vec<String> {
    let c = &scan.config;
    let mut out = vec![format!(
        "Requisições HTTP à origem autorizada, com orçamento de {} requisição(ões) ({} usadas), timeout de {} s, até {} redirecionamento(s) dentro do mesmo site e pausa automática quando o site responde 429.",
        c.max_requests, scan.request_count, c.timeout_seconds, c.max_redirects
    )];
    out.push("Análise passiva da resposta: HTTPS e HSTS, cabeçalhos de segurança (CSP, nosniff, framing, Referrer-Policy, Permissions-Policy), cookies (Secure, HttpOnly, SameSite, prefixos), CORS, certificado TLS e divulgação de software.".into());
    if c.discovery {
        out.push("Varredura profunda: análise do HTML, rastreamento de links da própria origem (sem enviar formulários), catálogo fixo de arquivos expostos validado por assinatura, bundles JavaScript e source maps (segredos mascarados), especificação OpenAPI e rotas de API protegidas testadas só com GET sem credenciais, DNS de e-mail e identificação de tecnologias.".into());
    }
    if c.active_checks {
        out.push("Testes ativos não destrutivos: CORS, métodos HTTP anunciados, TRACE, introspecção GraphQL mínima, redirecionamento aberto com domínio reservado, sondas de versão/cifra TLS (só ClientHello) e sinais inertes de SQLi/XSS (aspa isolada e marcador HTML sem JavaScript), limitados a parâmetros GET não sensíveis descobertos. Esses sinais não provam exploração.".into());
    }
    if c.allow_osv {
        out.push("Correlação de versões com a base pública OSV (api.osv.dev), enviando só nome e versão das bibliotecas.".into());
    }
    if !c.external_hosts.is_empty() {
        out.push("Back-ends externos autorizados verificados só com leitura.".into());
    }
    out
}

/// Achados que contam (não descartados nem corrigidos), na ordem de correção sugerida:
/// severidade, depois confiança (confirmado primeiro), depois triagem confirmada.
pub fn remediation_plan(scan: &Scan) -> Vec<&Finding> {
    let mut plan: Vec<&Finding> = scan.findings.iter().filter(|f| f.status.counts()).collect();
    plan.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then(a.confidence.cmp(&b.confidence))
            .then(
                (b.status == scanner_core::FindingStatus::Confirmed)
                    .cmp(&(a.status == scanner_core::FindingStatus::Confirmed)),
            )
    });
    plan
}

/// Prazo sugerido por severidade, para o plano de remediação.
pub fn deadline(s: &Severity) -> &'static str {
    match s {
        Severity::Critical => "imediato",
        Severity::High => "até 7 dias",
        Severity::Medium => "até 30 dias",
        Severity::Low => "próximo ciclo",
        Severity::Info | Severity::Unrated => "avaliar",
    }
}

/// Contagem por categoria e severidade (linhas com algum achado que conta).
pub fn risk_table(scan: &Scan) -> Vec<(String, [usize; 5])> {
    let mut table: BTreeMap<String, [usize; 5]> = BTreeMap::new();
    for f in scan.findings.iter().filter(|f| f.status.counts()) {
        let col = match f.severity {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info | Severity::Unrated => 4,
        };
        table.entry(f.category.clone()).or_default()[col] += 1;
    }
    table.into_iter().collect()
}

pub fn html(report: &Report) -> Vec<u8> {
    let s = &report.scan;
    let e = |t: &str| escape(t);
    let counts = |sev: Severity| {
        s.findings
            .iter()
            .filter(|f| f.severity == sev && f.status.counts())
            .count()
    };
    let mut c = format!("<!doctype html><html lang=\"pt-BR\"><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'\"><title>Qypher · relatório</title><style>body{{font:15px/1.6 system-ui,sans-serif;color:#161b26;max-width:980px;margin:48px auto;padding:24px}}h1{{font-size:36px;border-bottom:4px solid #3f5fc0;padding-bottom:20px}}small{{color:#5b6472}}article{{border:1px solid #cdd3df;border-radius:12px;padding:24px;margin:20px 0;break-inside:avoid}}code,pre{{white-space:pre-wrap;overflow-wrap:anywhere}}table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:10px;border-bottom:1px solid #d9dee8}}.pill{{color:#3f5fc0}}.secret-callout{{border:2px solid #b54708;background:#fff7ed}}.public-key-callout{{border:2px solid #2563eb;background:#eff6ff}}.secret-callout h3{{color:#9a3412}}.public-key-callout h3{{color:#1d4ed8}}@media print{{body{{margin:0;max-width:none}}}}</style><header><small>SEGURANÇA DE APLICAÇÕES / RELATÓRIO LOCAL</small><h1>Qypher<span class=\"pill\">.</span></h1><h2>{}</h2></header>", e(&report.project.name));
    // 1. Resumo executivo
    c.push_str(&format!("<h2>1. Resumo executivo</h2><p>{} achado(s) em {} requisição(ões). Estado: {}. {}</p><table><tr><th>Crítica</th><th>Alta</th><th>Média</th><th>Baixa</th><th>Informativa</th></tr><tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr></table>",
        s.findings.len(), s.request_count, s.status.label(),
        s.risk.as_ref().map(|r| format!("Índice de postura: {} ({}/100) — resumo interno, não é CVSS.", r.grade, r.score)).unwrap_or_default(),
        counts(Severity::Critical), counts(Severity::High), counts(Severity::Medium), counts(Severity::Low), counts(Severity::Info)));
    if let Some(error) = &s.error {
        c.push_str(&format!("<p>Limitação da execução: {}</p>", e(error)));
    }
    // 2. Ativo
    let inv = &s.inventory;
    c.push_str(&format!("<h2>2. Ativo analisado</h2><p>Alvo: <code>{}</code><br>Prefixo: <code>{}</code><br>Início (UTC): {}<br>Fim (UTC): {}<br>Motor: {}<br>Redação de dados: {}</p>",
        e(&s.config.url), e(&s.config.path_prefix), e(&s.started_at), e(s.finished_at.as_deref().unwrap_or("em andamento")), e(&s.engine_version), if report.redacted { "sim" } else { "não" }));
    if !inv.is_empty() {
        c.push_str(&format!(
            "<p>Inventário: {} página(s), {} endpoint(s), {} formulário(s), {} parâmetro(s).</p>",
            inv.pages.len(),
            inv.endpoints.len(),
            inv.forms.len(),
            inv.parameters.len()
        ));
        if !inv.technologies.is_empty() {
            let techs: Vec<String> = inv
                .technologies
                .iter()
                .map(|t| match &t.version {
                    Some(v) => format!("{} {v}", t.name),
                    None => t.name.clone(),
                })
                .collect();
            c.push_str(&format!(
                "<p>Tecnologias identificadas: {}.</p>",
                e(&techs.join(", "))
            ));
        }
    }
    // 3. Escopo e autorização
    c.push_str(&format!("<h2>3. Escopo e autorização</h2><p>{}</p><p>Requisições restritas à origem e ao prefixo autorizados; redirecionamentos para fora do escopo não são seguidos; nenhuma credencial encontrada é usada.</p>", e(&authorization_text(s))));
    // 4. Metodologia
    c.push_str("<h2>4. Metodologia</h2><ul>");
    for m in methodology(s) {
        c.push_str(&format!("<li>{}</li>", e(&m)));
    }
    c.push_str("</ul>");
    // 5. Vulnerabilidades encontradas
    c.push_str("<h2>5. Achados</h2>");
    let key_findings: Vec<&Finding> = s
        .findings
        .iter()
        .filter(|f| is_key_or_secret_finding(f))
        .collect();
    if !key_findings.is_empty() {
        c.push_str("<h3>Chaves e segredos identificados</h3><p>Os valores abaixo aparecem sempre mascarados. A validade das credenciais não foi testada. Chaves públicas são separadas de segredos privados e não representam vazamento por si só.</p>");
        for f in key_findings {
            let (class, heading) = if f.detector_id == "page.public-key" {
                ("public-key-callout", "Chave pública identificada")
            } else {
                ("secret-callout", "Possível segredo em código público")
            };
            c.push_str(&format!(
                "<article class=\"{}\"><h3>{}</h3><p><b>Arquivo/recurso:</b> <code>{}</code></p><p><b>Tipo e prévia mascarada:</b> {}</p><p><b>Orientação:</b> {}</p></article>",
                class,
                e(heading),
                e(&f.location),
                e(&f.evidence),
                e(&f.recommendation)
            ));
        }
    }
    if s.findings.is_empty() {
        c.push_str("<p>Nenhum achado observado nesta cobertura. Isso não comprova ausência de vulnerabilidades.</p>");
    }
    for f in &s.findings {
        let cvss = f
            .cvss
            .as_ref()
            .map(|v| {
                format!(
                    "<br><b>CVSS 3.1:</b> {:.1} <code>{}</code> — {}",
                    v.score,
                    e(&v.vector),
                    e(&v.justification)
                )
            })
            .unwrap_or_default();
        let param = f
            .parameter
            .as_ref()
            .map(|p| format!("<br><b>Parâmetro:</b> <code>{}</code>", e(p)))
            .unwrap_or_default();
        let explanation = if f.explanation.is_empty() {
            String::new()
        } else {
            format!("<p><b>Explicação:</b> {}</p>", e(&f.explanation))
        };
        c.push_str(&format!("<article><small>ID {} · {} · {} · {} {} · confiança: {} · situação: {}</small><h3>{}</h3><p><b>URL:</b> <code>{}</code>{}{}</p><p><b>Evidência:</b> {}</p><p><b>Impacto:</b> {}</p>{}<p><b>Recomendação:</b> {}</p><p><b>Detector:</b> {} v{}<br><b>Referências:</b> {}</p></article>",
            e(&f.id.chars().take(12).collect::<String>()), e(&f.category), f.severity.label(), e(&f.cwe), e(&f.owasp), e(f.confidence.label()), e(f.status.label()),
            e(&f.title), e(&f.location), param, cvss, e(&f.evidence), e(&f.impact), explanation, e(&f.recommendation), e(&f.detector_id), e(&f.detector_version), e(&f.references.join("; "))));
    }
    // 6. Classificação de riscos
    c.push_str("<h2>6. Classificação de riscos</h2><table><tr><th>Categoria</th><th>Crítica</th><th>Alta</th><th>Média</th><th>Baixa</th><th>Info</th></tr>");
    for (cat, n) in risk_table(s) {
        c.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            e(&cat),
            n[0],
            n[1],
            n[2],
            n[3],
            n[4]
        ));
    }
    c.push_str("</table><p>Severidade pela natureza do achado; CVSS só onde o vetor é justificável. Falsos positivos e itens corrigidos não entram na contagem.</p>");
    // 7. Evidências de execução
    c.push_str("<h2>7. Evidências de execução</h2><p>Evidências dos achados estão sanitizadas: segredos aparecem mascarados e corpos de resposta não são guardados.</p><table><tr><th>Detector / versão</th><th>Recurso</th><th>Estado</th></tr>");
    for ch in &s.checks {
        c.push_str(&format!(
            "<tr><td>{} / {}</td><td>{}</td><td>{}</td></tr>",
            e(&ch.detector_id),
            e(&ch.detector_version),
            e(&ch.resource),
            ch.status.label()
        ));
    }
    c.push_str("</table>");
    // 8 e 9. Recomendações e plano priorizado
    let plan = remediation_plan(s);
    c.push_str("<h2>8. Recomendações</h2><ul>");
    let mut seen = std::collections::BTreeSet::new();
    for f in &plan {
        if seen.insert(&f.recommendation) {
            c.push_str(&format!("<li>{}</li>", e(&f.recommendation)));
        }
    }
    c.push_str("</ul><h2>9. Plano de remediação priorizado</h2><table><tr><th>#</th><th>Achado</th><th>Severidade</th><th>Confiança</th><th>Prazo sugerido</th></tr>");
    for (i, f) in plan.iter().enumerate() {
        c.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            i + 1,
            e(&f.title),
            f.severity.label(),
            f.confidence.label(),
            deadline(&f.severity)
        ));
    }
    c.push_str("</table>");
    // 10. Limitações
    c.push_str("<h2>10. Limitações da avaliação</h2><ul>");
    for l in &report.limitations {
        c.push_str(&format!("<li>{}</li>", e(l)));
    }
    c.push_str("</ul><p>Para comparar com auditorias anteriores, use <code>qypher diff</code> ou <code>/comparar</code> no terminal.</p><footer><small>Documento local · Qypher · Trate o relatório como dado sensível.</small></footer></html>");
    c.into_bytes()
}
pub fn pdf(report: &Report) -> Result<Vec<u8>, String> {
    pdf::render(report)
}
/// SARIF 2.1.0 (CI e GitHub code scanning). Use com `build(.., redact = true)` para compartilhar.
/// PDF curto para o cliente final, em linguagem comum. Mostra o endereço do site (é do próprio
/// cliente), mas nunca amostras, valores de segredos ou query strings.
pub fn client_pdf(
    project: &Project,
    scan: &Scan,
    prepared_by: Option<&str>,
) -> Result<Vec<u8>, String> {
    client::render(project, scan, prepared_by)
}

pub fn sarif(report: &Report) -> Result<Vec<u8>, String> {
    sarif::render(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn report() -> Report {
        let p = Project {
            id: "p".into(),
            name: "<script>alert(1)</script>".into(),
            url: "https://sensitive.example/app".into(),
            created_at: "now".into(),
        };
        let s = Scan::new(ScanConfig {
            project_id: p.id.clone(),
            url: p.url.clone(),
            authorized: true,
            allow_private: false,
            path_prefix: "/app".into(),
            max_requests: 1,
            max_redirects: 0,
            timeout_seconds: 2,
            discovery: false,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        });
        build(&p, &s, true)
    }
    fn fixture() -> (Project, Scan) {
        let r = report();
        let mut p = r.project;
        p.name = "<script>alert(1)</script>".into();
        p.url = "https://sensitive.example/app".into();
        let mut s = r.scan;
        s.config.url = p.url.clone();
        s.log(
            "redirect.canonical",
            "Redirecionamento canônico seguido para https://www.sensitive.example (mesmo site).",
            LogLevel::Info,
        );
        s.error = Some("O site redireciona para https://login.sensitive.example/sso, fora do endereço autorizado.".into());
        s.blocked_redirect = Some(BlockedRedirect {
            to: Some("https://login.sensitive.example/sso".into()),
            kind: RedirectBlock::OtherOrigin,
            reason: "O site redireciona para https://login.sensitive.example.".into(),
        });
        s.inventory.pages = vec!["https://sensitive.example/app/conta".into()];
        s.inventory.endpoints = vec![scanner_core::Endpoint {
            method: "GET".into(),
            url: "https://sensitive.example/app/busca".into(),
        }];
        s.inventory.forms = vec![scanner_core::FormInfo {
            page: "https://sensitive.example/app/conta".into(),
            method: "POST".into(),
            action: "https://sensitive.example/app/login".into(),
            fields: vec!["email".into()],
            password: true,
        }];
        s.inventory.parameters = vec![scanner_core::Parameter {
            name: "q".into(),
            method: "GET".into(),
            endpoint: "https://sensitive.example/app/busca".into(),
            source: "query".into(),
            sample: "valor-que-nunca-sai".into(),
        }];
        (p, s)
    }
    #[test]
    fn reports_escape_and_redact() {
        let (p, s) = fixture();
        let plain = String::from_utf8(html(&build(&p, &s, false))).unwrap();
        assert!(!plain.contains("<script>"));
        assert!(plain.contains("&lt;script&gt;"));
        let redacted = build(&p, &s, true);
        let json = String::from_utf8(json(&redacted).unwrap()).unwrap();
        let html = String::from_utf8(html(&redacted)).unwrap();
        for text in [&json, &html] {
            assert!(!text.contains("sensitive.example"), "{text}");
            assert!(
                !text.contains("alert(1)"),
                "o nome do projeto é o hostname por padrão"
            );
        }
        assert!(
            json.contains("redirect.canonical"),
            "o evento continua no log"
        );
        assert!(json.contains("[URL ocultada]"));
        assert!(
            json.contains("\"parameters\""),
            "o inventário continua, sem endereços"
        );
        let plain_json = String::from_utf8(super::json(&build(&p, &s, false)).unwrap()).unwrap();
        assert!(!plain_json.contains("valor-que-nunca-sai"));
    }
    #[test]
    fn reports_have_the_ten_sections_and_prioritized_plan() {
        let (p, mut s) = fixture();
        s.config.authorization = Some(Authorization {
            declared_at: "2026-12-11T10:00:00Z".into(),
            method: "prompt".into(),
            scope: "https://sensitive.example/app".into(),
            external_hosts: vec!["abc.supabase.co".into()],
        });
        let low = Finding::at(
            "headers.csp",
            "https://sensitive.example/app",
            "CSP ausente",
            Severity::Low,
            "e",
            "i",
            "Defina CSP",
            "r",
        );
        let high = Finding::at(
            "exposure.env",
            "https://sensitive.example/app/.env",
            ".env exposto",
            Severity::High,
            "e",
            "i",
            "Bloqueie o .env",
            "r",
        );
        let mut fp = Finding::at(
            "exposure.git-head",
            "https://sensitive.example/app/.git/HEAD",
            "Git exposto",
            Severity::High,
            "e",
            "i",
            "r",
            "r",
        );
        fp.status = FindingStatus::FalsePositive;
        s.findings = vec![low, high, fp];
        let plain = String::from_utf8(html(&build(&p, &s, false))).unwrap();
        for (n, title) in [
            (1, "Resumo executivo"),
            (2, "Ativo analisado"),
            (3, "Escopo e autorização"),
            (4, "Metodologia"),
            (5, "Achados"),
            (6, "Classificação de riscos"),
            (7, "Evidências de execução"),
            (8, "Recomendações"),
            (9, "Plano de remediação priorizado"),
            (10, "Limitações da avaliação"),
        ] {
            assert!(plain.contains(&format!("<h2>{n}. {title}</h2>")), "{title}");
        }
        assert!(plain.contains("confirmação no terminal"));
        assert!(plain.contains("CVSS 3.1:</b> 7.5"));
        let plan = remediation_plan(&s);
        assert_eq!(plan.len(), 2, "falso positivo fica fora do plano");
        assert_eq!(plan[0].detector_id, "exposure.env");
        let redacted = build(&p, &s, true);
        let text = String::from_utf8(html(&redacted)).unwrap();
        let json_text = String::from_utf8(json(&redacted).unwrap()).unwrap();
        for out in [&text, &json_text] {
            assert!(!out.contains("sensitive.example"), "escopo vazou");
            assert!(!out.contains("abc.supabase.co"), "host externo vazou");
        }
        let pdf_bytes = pdf(&redacted).unwrap();
        assert!(pdf_bytes.starts_with(b"%PDF"));
    }

    #[test]
    fn urls_are_scrubbed_from_free_text() {
        assert_eq!(
            scrub_urls("Seguido para https://www.a.com/x. Fim; http://b.io, ok"),
            "Seguido para [URL ocultada]. Fim; [URL ocultada], ok"
        );
        assert_eq!(scrub_urls("Timeout HTTP/TLS."), "Timeout HTTP/TLS.");
    }
    #[test]
    fn pdf_text_keeps_common_punctuation() {
        assert_eq!(
            pdf::ansi("…“x”—≥ é"),
            vec![0x85, 0x93, b'x', 0x94, 0x97, b'>', b'=', b' ', 0xE9]
        );
    }
    #[test]
    fn sarif_lists_rules_and_results_without_samples_or_urls_when_redacted() {
        let (p, mut s) = fixture();
        let mut finding = Finding::at(
            "exposure.env",
            "https://sensitive.example/app/.env",
            "Arquivo .env exposto",
            Severity::High,
            "2 chaves",
            "Vaza segredos",
            "Bloqueie o arquivo",
            "https://owasp.org/x",
        );
        finding.sample = Some("DB_PASSWORD=su••••".into());
        s.findings = vec![finding.clone(), finding];
        s.status = ScanStatus::Completed;
        let plain: serde_json::Value =
            serde_json::from_slice(&sarif(&build(&p, &s, false)).unwrap()).unwrap();
        let run = &plain["runs"][0];
        assert_eq!(plain["version"], "2.1.0");
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 1);
        assert_eq!(run["results"].as_array().unwrap().len(), 2);
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "https://sensitive.example/app/.env"
        );
        let redacted = String::from_utf8(sarif(&build(&p, &s, true)).unwrap()).unwrap();
        assert!(!redacted.contains("sensitive.example"), "{redacted}");
        assert!(!redacted.contains("su••••"));
        assert!(redacted.contains("logicalLocations"));
    }
    #[test]
    fn pdf_is_parseable_and_has_pages() {
        let data = pdf(&report()).unwrap();
        let parsed = lopdf::Document::load_mem(&data).unwrap();
        assert!(!parsed.get_pages().is_empty());
    }
}

#[cfg(test)]
mod key_redaction_tests {
    use super::*;

    #[test]
    fn redacted_secret_callout_keeps_file_path_but_hides_origin() {
        let mut finding = Finding::at(
            "page.bundle-secret",
            "https://private.example/assets/chunks/app.js?cache=secret",
            "Possible secret",
            Severity::High,
            "token pessoal GitHub [ghp_…(40 caracteres)]",
            "Possível credencial publicada",
            "Revogue e rotacione a credencial real.",
            "ref",
        );
        redact_finding(&mut finding);
        assert_eq!(finding.location, "[origem ocultada]/assets/chunks/app.js");
        assert!(finding.evidence.contains("ghp_…"));
        assert!(!finding.location.contains("private.example"));
        assert!(!finding.location.contains("cache="));
    }
}
