use crate::{analysis, software};
use scanner_core::*;

fn csp_issue_label(code: &str) -> &'static str {
    match code {
        "script-src-missing" => "sem script-src nem default-src (qualquer script é permitido)",
        "script-unsafe-inline" => "'unsafe-inline' em scripts sem nonce/hash",
        "script-unsafe-eval" => "'unsafe-eval' em scripts",
        "script-wildcard-source" => "fonte curinga em scripts (*, http:, https:, data: ou blob:)",
        "object-src-not-none" => "object-src diferente de 'none'",
        "base-uri-missing" => "base-uri ausente",
        "frame-ancestors-missing" => "frame-ancestors ausente",
        _ => "diagnóstico desconhecido",
    }
}

const HEADERS_REF: &str =
    "OWASP Secure Headers Project — https://owasp.org/www-project-secure-headers/";
const ASVS_REF: &str = "OWASP ASVS 5.0.0, V3/V12 — https://github.com/OWASP/ASVS/tree/v5.0.0";

/// Heurística de cookie de sessão/autenticação pelo nome. Conservadora para evitar
/// classificar cookies de preferência ou CSRF (lidos por JS de propósito) como sessão.
fn is_session_cookie(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("session")
        || n.contains("sessid")
        || matches!(
            n.as_str(),
            "sid"
                | "auth"
                | "connect.sid"
                | "phpsessid"
                | "jsessionid"
                | "asp.net_sessionid"
                | "laravel_session"
        )
}

/// Verificações que dizem respeito à página entregue, não a um salto de redirecionamento.
const PAGE_LEVEL: [&str; 11] = [
    "transport.https",
    "headers.csp",
    "headers.csp-strength",
    "headers.csp-report-only",
    "headers.nosniff",
    "headers.referrer",
    "headers.permissions",
    "headers.framing",
    "cors.policy",
    "cors.credentials",
    "infra.edge",
];

/// Provedores de borda/CDN/WAF reconhecíveis por um cabeçalho característico — presença,
/// nunca o valor (nome do provedor, cabeçalho).
const EDGE_SIGNATURES: [(&str, &str); 9] = [
    ("Cloudflare", "cf-ray"),
    ("Amazon CloudFront", "x-amz-cf-id"),
    ("Fastly", "x-fastly-request-id"),
    ("Sucuri", "x-sucuri-id"),
    ("Imperva Incapsula", "x-iinfo"),
    ("Azure Front Door", "x-azure-ref"),
    ("Vercel", "x-vercel-id"),
    ("Netlify", "x-nf-request-id"),
    ("Akamai", "x-akamai-transformed"),
];

/// Cabeçalhos específicos de limite de requisições (rate limiting). `Retry-After` fica de
/// fora de propósito: sozinho também aparece em 503/manutenção, sem provar rate limiting.
const RATE_LIMIT_HEADERS: [&str; 3] =
    ["ratelimit-limit", "x-ratelimit-limit", "x-rate-limit-limit"];

/// Identifica a borda/CDN/WAF na frente do site e o rate limiting pelos cabeçalhos de
/// resposta. É detecção informativa: não testa a proteção nem tenta alcançar a origem direto.
fn infra_edge(o: &HttpObservation) -> Option<Finding> {
    let mut providers: Vec<&str> = vec![];
    let mut add = |name: &'static str| {
        if !providers.contains(&name) {
            providers.push(name);
        }
    };
    for (name, header) in EDGE_SIGNATURES {
        if o.headers.contains_key(header) {
            add(name);
        }
    }
    // Só o token de produto do `Server` é guardado; basta para Cloudflare, Akamai etc.
    if let Some(server) = o.headers.get("server").map(|s| s.to_ascii_lowercase()) {
        for (name, token) in [
            ("Cloudflare", "cloudflare"),
            ("Akamai", "akamai"),
            ("Sucuri", "sucuri"),
            ("Vercel", "vercel"),
            ("Netlify", "netlify"),
        ] {
            if server.contains(token) {
                add(name);
            }
        }
    }
    let rate_limited = RATE_LIMIT_HEADERS
        .iter()
        .any(|h| o.headers.contains_key(*h));
    // Sem borda nem rate limiting não há o que relatar.
    if providers.is_empty() && !rate_limited {
        return None;
    }
    let (title, evidence) = if providers.is_empty() {
        (
            "Limite de requisições (rate limiting) configurado",
            "Cabeçalhos de limite de requisições (rate limiting) observados na resposta."
                .to_string(),
        )
    } else {
        (
            "Borda/CDN/WAF na frente do site",
            format!(
                "Cabeçalhos de resposta indicam {}.{}",
                providers.join(", "),
                if rate_limited {
                    " Cabeçalhos de limite de requisições (rate limiting) também observados."
                } else {
                    ""
                }
            ),
        )
    };
    let mut f = Finding::new(
        "infra.edge",
        o,
        title,
        Severity::Info,
        &evidence,
        "Uma borda (CDN/WAF) e o rate limiting protegem a aplicação enquanto o tráfego passa por eles. É informativo: o Qypher não testou se o servidor de origem pode ser alcançado direto nem tentou contornar a proteção.",
        "Garanta que a origem só aceite tráfego vindo da borda (allowlist dos IPs do provedor) e que nenhum registro DNS ou endereço antigo aponte direto para o servidor de origem, o que anularia a proteção.",
        "OWASP WSTG-INFO-02 Fingerprint Web Server — https://owasp.org/www-project-web-security-testing-guide/",
    );
    f.confidence = Confidence::Firm;
    f.classification = "informational".into();
    Some(f)
}

/// Motivo específico de uma verificação que não se aplica à resposta observada.
fn not_applicable_reason(id: &str, https: bool) -> &'static str {
    match id {
        "tls.expiry" | "tls.certificate" => "Resposta sem TLS (HTTP): não há certificado para avaliar.",
        "tls.legacy-version" | "tls.weak-cipher" => {
            "As sondas de versão e cifra TLS só rodam em HTTPS na varredura profunda com testes ativos."
        }
        "headers.hsts" => "HSTS só se aplica a respostas HTTPS.",
        "headers.hsts-strength" if !https => "HSTS só se aplica a respostas HTTPS.",
        "headers.hsts-strength" => {
            "HSTS ausente ou sem max-age: a força só é avaliada quando o cabeçalho existe."
        }
        "headers.csp-strength" => {
            "CSP ausente ou sem diretivas avaliáveis: a força só é medida quando a política existe."
        }
        _ => "Não se aplica a esta resposta.",
    }
}

pub struct NativeDetector {
    pub id: &'static str,
    pub run: fn(&HttpObservation) -> Option<Finding>,
}
impl Detector for NativeDetector {
    fn id(&self) -> &'static str {
        self.id
    }
    fn analyze(&self, o: &HttpObservation) -> CheckResult {
        let https = o.url.starts_with("https://");
        // Transporte e cabeçalhos de página (CSP, framing, CORS…) só valem na resposta final:
        // num redirecionamento não têm efeito e geravam achados falsos ou duplicados (ex.:
        // "Transporte sem HTTPS" no salto http→https, que é justamente o comportamento certo).
        let redirect_hop = (300..400).contains(&o.status) && PAGE_LEVEL.contains(&self.id);
        let not_run = redirect_hop
            || match self.id {
                "tls.expiry" | "tls.certificate" => o.tls.is_none(),
                "tls.legacy-version" | "tls.weak-cipher" => o.tls_probe.is_none(),
                "headers.hsts" => !https,
                // Só avaliam a qualidade quando o cabeçalho existe e foi analisado nesta versão.
                "headers.hsts-strength" => {
                    !https
                        || o.headers
                            .get("strict-transport-security")
                            .is_none_or(|v| !v.starts_with("max-age="))
                }
                "headers.csp-strength" => o
                    .headers
                    .get("content-security-policy")
                    .is_none_or(|v| analysis::csp_summary_issues(v).is_none()),
                _ => false,
            };
        let finding = if not_run { None } else { (self.run)(o) };
        CheckResult {
            detector_id: self.id.into(),
            detector_version: self.version().into(),
            resource: o.url.clone(),
            status: if not_run {
                CheckStatus::NotRun
            } else if finding.is_some() {
                CheckStatus::Finding
            } else {
                CheckStatus::Passed
            },
            reason: if redirect_hop {
                "Resposta de redirecionamento: este item é avaliado na página final.".into()
            } else if not_run {
                not_applicable_reason(self.id, https).into()
            } else {
                "Verificação limitada aos cabeçalhos e ao certificado desta resposta.".into()
            },
            findings: finding.into_iter().collect(),
            // Todos os casos acima são por desenho: a verificação não se aplica a esta resposta.
            not_applicable: not_run,
        }
    }
}

pub fn registry() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(NativeDetector {
            id: "infra.edge",
            run: infra_edge,
        }),
        Box::new(NativeDetector {
            id: "transport.https",
            run: |o| {
                (!o.url.starts_with("https://")).then(|| Finding::new("transport.https",o,"Transporte sem HTTPS",Severity::Medium,
            "A resposta foi obtida por HTTP sem criptografia.","O tráfego pode ser lido ou alterado na rede.",
            "Disponibilize HTTPS com certificado válido e use a URL HTTPS como alvo. Redirecione HTTP para HTTPS no servidor.",ASVS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.hsts",
            run: |o| {
                (o.url.starts_with("https://") && o.headers.get("strict-transport-security").is_none_or(|v| v == "invalid")).then(||
            Finding::new("headers.hsts",o,"HSTS ausente ou sem max-age válido",Severity::Low,
            "Strict-Transport-Security não contém max-age positivo observado.","O navegador pode aceitar acessos futuros por HTTP; o impacto depende do contexto.",
            "Após validar HTTPS em todos os subdomínios, configure Strict-Transport-Security: max-age=31536000. Avalie includeSubDomains antes de habilitar.",HEADERS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.csp",
            run: |o| {
                (!o.headers.contains_key("content-security-policy")).then(|| Finding::new("headers.csp",o,"Política CSP não observada",Severity::Low,
            "Content-Security-Policy ausente ou vazia na resposta.","Falta uma camada de defesa adicional contra injeção de conteúdo. Isso não comprova XSS.",
            "Defina uma CSP adequada à aplicação. Comece em Report-Only, remova fontes desnecessárias e use nonces por resposta para scripts.",HEADERS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.nosniff",
            run: |o| {
                (o.headers.get("x-content-type-options").is_none_or(|v| v != "nosniff")).then(|| Finding::new("headers.nosniff",o,"Proteção contra MIME sniffing ausente",Severity::Low,
            "X-Content-Type-Options: nosniff não observado.","Navegadores podem interpretar alguns recursos com tipo diferente do declarado.",
            "Envie X-Content-Type-Options: nosniff e Content-Type correto em todos os recursos.",HEADERS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.referrer",
            run: |o| {
                (!o.headers.contains_key("referrer-policy")).then(|| Finding::new("headers.referrer",o,"Referrer-Policy não observada",Severity::Info,
            "O servidor não declarou Referrer-Policy nesta resposta.","O comportamento depende do padrão do navegador; URLs podem revelar contexto em navegações.",
            "Declare Referrer-Policy: strict-origin-when-cross-origin ou uma política mais restritiva compatível com a aplicação.",HEADERS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.permissions",
            run: |o| {
                (!o.headers.contains_key("permissions-policy")).then(|| Finding::new("headers.permissions",o,"Permissions-Policy não observada",Severity::Info,
            "Nenhuma Permissions-Policy declarada.","Recursos do navegador seguem permissões padrão; não há evidência de vulnerabilidade explorável.",
            "Desative recursos desnecessários, por exemplo Permissions-Policy: camera=(), microphone=(), geolocation=().",HEADERS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "cookies.attributes",
            run: |o| {
                let insecure: Vec<_> = o
                    .cookies
                    .iter()
                    .filter(|c| !c.secure || !c.http_only || !c.same_site)
                    .map(|c| {
                        let tag = if is_session_cookie(&c.name) {
                            " ⚠ provável cookie de sessão"
                        } else {
                            ""
                        };
                        format!(
                            "{} [Secure={}, HttpOnly={}, SameSite válido={}]{tag}",
                            c.name, c.secure, c.http_only, c.same_site
                        )
                    })
                    .collect();
                // Sessão sem HttpOnly (roubo via XSS) ou sem Secure (vaza em HTTP) pesa mais.
                let session_at_risk = o
                    .cookies
                    .iter()
                    .any(|c| is_session_cookie(&c.name) && (!c.http_only || !c.secure));
                let severity = if session_at_risk {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let impact = if session_at_risk {
                    "Um provável cookie de sessão sem HttpOnly pode ser lido por JavaScript (roubo de sessão via XSS); sem Secure pode vazar em texto claro por HTTP. Cookies lidos por JavaScript podem intencionalmente não ter HttpOnly; a finalidade não foi confirmada."
                } else {
                    "Cookies podem ter proteção insuficiente. Cookies usados por JavaScript podem intencionalmente não ter HttpOnly; a finalidade não foi inferida."
                };
                (!insecure.is_empty()).then(|| Finding::new("cookies.attributes",o,"Revisar atributos dos cookies",severity,
            &insecure.join("; "),impact,
            "Para cookies de sessão use Secure, HttpOnly e SameSite=Lax/Strict. SameSite=None exige Secure. Revise cada cookie segundo sua finalidade.",ASVS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "cors.policy",
            run: |o| {
                // Página pública sem cookies com `*` é o padrão de CDNs e sites estáticos: só
                // vale avisar quando a resposta cria sessão (há o que proteger).
                (o.headers.get("access-control-allow-origin").is_some_and(|v|v == "wildcard") && !o.cookies.is_empty()).then(|| Finding::new("cors.policy",o,"CORS permite origem universal",Severity::Info,
            "Access-Control-Allow-Origin: * foi observado; não foram enviados Origin nem credenciais.",
            "Pode ser intencional para recursos públicos. Esta resposta não prova leitura autenticada ou reflexão de origem.",
            "Use uma allowlist de origens para dados restritos, Vary: Origin quando dinâmico e evite combinar origem universal com credenciais.",ASVS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.disclosure",
            run: |o| {
                let present: Vec<&str> = [
                    "server",
                    "x-powered-by",
                    "x-aspnet-version",
                    "x-aspnetmvc-version",
                    "x-generator",
                    "x-runtime",
                    "x-backend-server",
                ]
                .into_iter()
                .filter(|n| o.headers.contains_key(*n))
                .collect();
                if present.is_empty() {
                    return None;
                }
                let versions: Vec<String> = present
                    .iter()
                    .flat_map(|n| software::summary_tokens(&o.headers[*n]))
                    .map(|(product, version)| format!("{product}/{version}"))
                    .collect();
                // `Server: Vercel`, `cloudflare`, `nginx` sem versão não ajudam um atacante.
                if versions.is_empty() && present == ["server"] {
                    return None;
                }
                let (severity, evidence) = if versions.is_empty() {
                    (
                        Severity::Info,
                        format!(
                            "Cabeçalhos presentes: {}. Nenhuma versão anunciada.",
                            present.join(", ")
                        ),
                    )
                } else {
                    (
                        Severity::Low,
                        format!(
                            "Versões anunciadas nos cabeçalhos: {}.",
                            versions.join(", ")
                        ),
                    )
                };
                Some(Finding::new("headers.disclosure",o,"Identificação técnica nos cabeçalhos",severity,&evidence,
                    "Informar produto e versão facilita procurar falhas públicas específicas. A presença sozinha não comprova vulnerabilidade.",
                    "Remova ou generalize esses cabeçalhos no servidor/reverse proxy (Apache: ServerTokens Prod; nginx: server_tokens off; PHP: expose_php = Off).",HEADERS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.debug-token",
            run: |o| {
                (o.headers.contains_key("x-debug-token") || o.headers.contains_key("x-debug-token-link")).then(|| {
                    let mut f = Finding::new("headers.debug-token",o,"Profiler de depuração ativo em produção",Severity::Medium,
                        "A resposta traz X-Debug-Token/X-Debug-Token-Link (Symfony Profiler). O valor não foi guardado nem acessado.",
                        "O profiler registra cada pedido com cabeçalhos, sessão, variáveis de ambiente e consultas ao banco; o link do token costuma abrir esses detalhes para qualquer visitante.",
                        "Desligue o modo de depuração e o WebProfilerBundle em produção (APP_ENV=prod, APP_DEBUG=0).",HEADERS_REF);
                    f.confidence = scanner_core::Confidence::Confirmed;
                    f
                })
            },
        }),
        Box::new(NativeDetector {
            id: "headers.internal-host",
            run: |o| {
                let leaking: Vec<&str> = ["location", "via", "x-backend-server"]
                    .into_iter()
                    .filter(|n| o.headers.get(*n).is_some_and(|v| v == "internal"))
                    .collect();
                (!leaking.is_empty()).then(|| Finding::new("headers.internal-host",o,"Cabeçalho revela endereço da rede interna",Severity::Low,
                    &format!("Cabeçalho(s) {} citam host ou IP interno (valor não guardado).", leaking.join(", ")),
                    "Nomes e IPs internos revelam a topologia da rede e servem de alvo em ataques de SSRF ou pivotamento.",
                    "Configure o proxy reverso para reescrever Location e remover Via/X-Backend-Server nas respostas públicas (nginx: proxy_redirect, proxy_hide_header).",HEADERS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.outdated-software",
            run: |o| {
                let mut problems = vec![];
                let mut critical = false;
                for name in ["server", "x-powered-by"] {
                    let Some(summary) = o.headers.get(name) else {
                        continue;
                    };
                    for (product, version) in software::summary_tokens(summary) {
                        if let Some((reason, is_critical)) = software::outdated(product, version) {
                            critical |= is_critical;
                            problems.push(format!("{product}/{version}: {reason}"));
                        }
                        if let Some(server) = software::development_server(product) {
                            problems.push(format!("{server} atendendo requisições, o que não é adequado para produção"));
                        }
                    }
                }
                if problems.is_empty() {
                    return None;
                }
                Some(Finding::new("headers.outdated-software",o,"Software de servidor sem suporte ou vulnerável",
                    if critical { Severity::High } else { Severity::Medium },&problems.join("; "),
                    "Versões sem suporte acumulam falhas públicas sem correção, e servidores de desenvolvimento não têm as proteções de produção. A versão vem do cabeçalho: pode estar mascarada ou ter correções aplicadas pela distribuição; confirme no servidor.",
                    "Atualize para uma versão com suporte ativo, aplique as correções de segurança da distribuição e use um servidor de aplicação de produção.",
                    "OWASP Top 10 A06 Componentes vulneráveis e desatualizados — https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"))
            },
        }),
        Box::new(NativeDetector {
            id: "tls.expiry",
            run: |o| {
                // Vencido: alta (o navegador bloqueia); até 7 dias: média; até 30: baixa.
                o.tls.as_ref().filter(|t|t.days_remaining <= 30).map(|t|Finding::new("tls.expiry",o,
                    if t.days_remaining < 0 { "Certificado vencido" } else { "Certificado próximo do vencimento" },
                    if t.days_remaining < 0 { Severity::High } else if t.days_remaining <= 7 { Severity::Medium } else { Severity::Low },
            &format!("Certificado leaf expira em {} ({} dias).",t.expires_at,t.days_remaining),"Expiração pode causar indisponibilidade e falhas de conexão segura.",
            "Renove o certificado e automatize a renovação com monitoramento. Não desabilite validação de TLS.",ASVS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.csp-strength",
            run: |o| {
                let issues =
                    analysis::csp_summary_issues(o.headers.get("content-security-policy")?)?;
                if issues.is_empty() {
                    return None;
                }
                // Fraquezas em scripts anulam a proteção contra XSS; as demais são hardening.
                let severity = if issues.iter().any(|i| i.starts_with("script-")) {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let evidence = issues
                    .iter()
                    .map(|i| csp_issue_label(i))
                    .collect::<Vec<_>>()
                    .join("; ");
                Some(Finding::new("headers.csp-strength",o,"CSP presente, mas fraca",severity,
                    &format!("Diagnóstico da política (valor não armazenado): {evidence}."),
                    "Uma CSP permissiva em scripts não impede a execução de código injetado; a proteção contra XSS fica reduzida ou nula. Isso não comprova XSS.",
                    "Use script-src com 'nonce-…' por resposta e 'strict-dynamic', remova 'unsafe-inline'/'unsafe-eval' e curingas, e defina object-src 'none', base-uri 'none' e frame-ancestors. Valide com Content-Security-Policy-Report-Only antes.",
                    "OWASP CSP Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.hsts-strength",
            run: |o| {
                let h = analysis::hsts_parse(o.headers.get("strict-transport-security")?)?;
                let mut gaps = vec![];
                if h.max_age < analysis::HSTS_MIN_MAX_AGE {
                    gaps.push(format!(
                        "max-age de {} dias (recomendado ≥ 180)",
                        h.max_age / 86_400
                    ));
                }
                if !h.include_subdomains {
                    gaps.push("sem includeSubDomains".into());
                }
                (!gaps.is_empty()).then(|| Finding::new("headers.hsts-strength",o,"HSTS com proteção limitada",Severity::Info,
                    &gaps.join("; "),
                    "Com max-age curto o navegador esquece a política rapidamente; sem includeSubDomains, subdomínios ainda aceitam HTTP e cookies podem ser expostos.",
                    "Depois de confirmar HTTPS em todos os subdomínios, use Strict-Transport-Security: max-age=31536000; includeSubDomains e avalie o preload (hstspreload.org).",HEADERS_REF))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.framing",
            run: |o| {
                let frame_ancestors = o
                    .headers
                    .get("content-security-policy")
                    .and_then(|v| analysis::csp_summary_issues(v))
                    .is_some_and(|i| !i.contains(&"frame-ancestors-missing"));
                let xfo = o
                    .headers
                    .get("x-frame-options")
                    .is_some_and(|v| v != "invalid");
                (!frame_ancestors && !xfo).then(|| Finding::new("headers.framing",o,"Página pode ser incorporada em iframe de terceiros",Severity::Low,
                    "Nem CSP frame-ancestors nem X-Frame-Options válido foram observados.",
                    "Outros sites podem incorporar a página e induzir cliques (clickjacking). O impacto depende de haver ações sensíveis na página.",
                    "Envie Content-Security-Policy: frame-ancestors 'self' (ou 'none') e, para navegadores antigos, X-Frame-Options: DENY ou SAMEORIGIN.",
                    "OWASP Clickjacking Defense Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"))
            },
        }),
        Box::new(NativeDetector {
            id: "cors.credentials",
            run: |o| {
                let acao = o.headers.get("access-control-allow-origin")?;
                let creds = o
                    .headers
                    .get("access-control-allow-credentials")
                    .is_some_and(|v| v == "true");
                let vary_origin = o.headers.get("vary").is_some_and(|v| v == "origin");
                let mut problems = vec![];
                if acao == "null" {
                    problems.push("Access-Control-Allow-Origin: null (alcançável a partir de iframes sandbox e arquivos locais)");
                }
                if acao == "wildcard" && creds {
                    problems.push("origem universal combinada com Allow-Credentials: true (o navegador rejeita a combinação, mas indica configuração incorreta)");
                }
                if acao == "specific origin (redacted)" && !vary_origin {
                    problems.push("origem específica sem Vary: Origin (risco de cache servir a política de outra origem)");
                }
                if problems.is_empty() {
                    return None;
                }
                // `null` com credenciais é explorável a partir de iframes sandbox (origem null);
                // `*` com credenciais é bloqueado pelo navegador, então é apenas configuração incorreta.
                let severity = if acao == "null" && creds {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                Some(Finding::new("cors.credentials",o,"Configuração de CORS arriscada",severity,
                    &problems.join("; "),
                    "Dependendo dos dados servidos, outra origem pode ler respostas em nome do usuário, ou um cache pode servir a política errada. Nenhuma origem foi refletida nem testada ativamente.",
                    "Use uma allowlist fixa de origens, nunca aceite 'null', envie Vary: Origin quando o cabeçalho for dinâmico e só habilite credenciais para origens confiáveis.",
                    "PortSwigger — CORS — https://portswigger.net/web-security/cors"))
            },
        }),
        Box::new(NativeDetector {
            id: "cookies.prefix",
            run: |o| {
                let bad: Vec<_> = o
                    .cookies
                    .iter()
                    .filter(|c| c.prefix_violation || (c.same_site_none && !c.secure))
                    .map(|c| {
                        if c.prefix_violation {
                            format!(
                                "{} [prefixo __Host-/__Secure- sem os atributos exigidos]",
                                c.name
                            )
                        } else {
                            format!("{} [SameSite=None sem Secure]", c.name)
                        }
                    })
                    .collect();
                (!bad.is_empty()).then(|| Finding::new("cookies.prefix",o,"Cookies rejeitados ou mal declarados",Severity::Low,
                    &bad.join("; "),
                    "Navegadores modernos descartam esses cookies, o que pode quebrar sessões ou levar a contornos menos seguros. Indica configuração inconsistente.",
                    "Cookies __Host- exigem Secure, Path=/ e nenhum Domain; __Secure- exige Secure; SameSite=None exige Secure.",
                    "MDN Set-Cookie — https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie"))
            },
        }),
        Box::new(NativeDetector {
            id: "tls.certificate",
            run: |o| {
                let t = o.tls.as_ref()?;
                let mut problems = vec![];
                if t.weak_signature {
                    problems.push(format!("assinatura fraca ({})", t.signature_algorithm));
                }
                if t.key_algorithm == "RSA" && t.key_bits > 0 && t.key_bits < 2048 {
                    problems.push(format!("chave RSA de {} bits (mínimo 2048)", t.key_bits));
                }
                if t.key_algorithm == "EC" && t.key_bits > 0 && t.key_bits < 256 {
                    problems.push(format!("chave EC de {} bits (mínimo 256)", t.key_bits));
                }
                if problems.is_empty() {
                    return None;
                }
                Some(Finding::new("tls.certificate",o,"Certificado com criptografia fraca",Severity::Medium,
                    &problems.join("; "),
                    "Algoritmos de assinatura ou chaves abaixo do recomendado reduzem a garantia de autenticidade e podem ser recusados por navegadores.",
                    "Emita um certificado com assinatura SHA-256 ou superior e chave RSA ≥ 2048 bits ou curva elíptica ≥ 256 bits.",
                    "Mozilla TLS Guidelines — https://wiki.mozilla.org/Security/Server_Side_TLS"))
            },
        }),
        Box::new(NativeDetector {
            id: "tls.legacy-version",
            run: |o| {
                let p = o.tls_probe.as_ref()?;
                let mut versions = vec![];
                if p.tls10 == Some(true) {
                    versions.push("TLS 1.0");
                }
                if p.tls11 == Some(true) {
                    versions.push("TLS 1.1");
                }
                (!versions.is_empty()).then(|| Finding::new("tls.legacy-version",o,"Versões de TLS obsoletas aceitas",Severity::Medium,
                    &format!("O servidor completou o handshake com: {}.", versions.join(", ")),
                    "TLS 1.0 e 1.1 estão descontinuados (depreciados pela IETF em 2021) e têm fraquezas conhecidas de cifra e integridade.",
                    "Desabilite TLS 1.0 e 1.1 no servidor/reverse proxy e aceite apenas TLS 1.2 e 1.3.",
                    "RFC 8996 — https://www.rfc-editor.org/rfc/rfc8996"))
            },
        }),
        Box::new(NativeDetector {
            id: "tls.weak-cipher",
            run: |o| {
                (o.tls_probe.as_ref()?.weak_ciphers == Some(true)).then(|| Finding::new("tls.weak-cipher",o,"Cifras TLS fracas aceitas",Severity::Medium,
                    "O servidor aceitou um handshake oferecendo apenas cifras fracas (RC4, 3DES, EXPORT, NULL ou anônimas).",
                    "Cifras obsoletas podem permitir recuperação de texto claro ou ausência de confidencialidade.",
                    "Configure a lista de cifras para suítes modernas com AEAD (AES-GCM, ChaCha20-Poly1305) e forward secrecy (ECDHE).",
                    "Mozilla TLS Guidelines — https://wiki.mozilla.org/Security/Server_Side_TLS"))
            },
        }),
        Box::new(NativeDetector {
            id: "headers.csp-report-only",
            run: |o| {
                (o.headers.contains_key("content-security-policy-report-only") && !o.headers.contains_key("content-security-policy")).then(||
                    Finding::new("headers.csp-report-only",o,"CSP apenas em modo de relatório",Severity::Info,
                    "Content-Security-Policy-Report-Only presente sem Content-Security-Policy aplicada.",
                    "A política só gera relatórios; nenhuma restrição é aplicada pelo navegador.",
                    "Depois de revisar os relatórios, publique a mesma política em Content-Security-Policy.",HEADERS_REF))
            },
        }),
    ]
}

pub fn analyze(observation: &HttpObservation) -> Vec<CheckResult> {
    registry().iter().map(|d| d.analyze(observation)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observe(url: &str, status: u16, headers: &[(&str, &str)]) -> HttpObservation {
        let (facts, cookies) = crate::facts_from(
            |name| {
                headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| *v)
            },
            std::iter::empty(),
        );
        HttpObservation {
            url: url.into(),
            status,
            elapsed_ms: 1,
            headers: facts,
            cookies,
            tls: None,
            tls_probe: None,
        }
    }
    #[test]
    fn certificate_expiry_severity_grows_as_the_date_approaches() {
        for (days, expected) in [
            (-1, Some(Severity::High)),
            (5, Some(Severity::Medium)),
            (20, Some(Severity::Low)),
            (90, None),
        ] {
            let mut o = observe("https://site.example/", 200, &[]);
            o.tls = Some(scanner_core::TlsObservation {
                certificate_sha256: String::new(),
                expires_at: "2027-01-01T00:00:00Z".into(),
                days_remaining: days,
                issuer: String::new(),
                key_algorithm: String::new(),
                key_bits: 2048,
                signature_algorithm: String::new(),
                weak_signature: false,
                validity_days: 90,
                wildcard: false,
            });
            let found = analyze(&o)
                .into_iter()
                .flat_map(|c| c.findings)
                .find(|f| f.detector_id == "tls.expiry")
                .map(|f| f.severity);
            assert_eq!(found, expected, "{days} dias");
        }
    }

    #[test]
    fn edge_detection_names_the_provider_from_headers_only() {
        // Sem cabeçalhos de borda: nada.
        assert!(infra_edge(&observe("https://site.example/", 200, &[])).is_none());
        // Retry-After sozinho não conta como rate limiting (aparece em 503/manutenção).
        assert!(infra_edge(&observe(
            "https://site.example/",
            200,
            &[("retry-after", "30")]
        ))
        .is_none());
        // Cloudflare pelo cf-ray + rate limiting pelo ratelimit-limit; o valor não é guardado.
        let o = observe(
            "https://site.example/",
            200,
            &[
                ("cf-ray", "8abc123-GRU"),
                ("ratelimit-limit", "100"),
                ("server", "cloudflare"),
            ],
        );
        let f = infra_edge(&o).expect("borda detectada");
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.category, "Infraestrutura");
        assert_eq!(
            f.evidence.matches("Cloudflare").count(),
            1,
            "{}",
            f.evidence
        );
        assert!(f.evidence.contains("rate limiting"), "{}", f.evidence);
        assert!(
            !f.evidence.contains("8abc123"),
            "valor vazou: {}",
            f.evidence
        );
        assert!(!f.explanation.is_empty());
        // Rate limiting sem provedor de borda ainda gera achado, com outro título.
        let o = observe("https://site.example/", 200, &[("x-ratelimit-limit", "60")]);
        let f = infra_edge(&o).expect("rate limiting");
        assert!(f.title.contains("rate limiting"), "{}", f.title);
        // Dois provedores aparecem uma vez cada (ex.: CloudFront na frente da Vercel).
        let o = observe(
            "https://site.example/",
            200,
            &[("x-amz-cf-id", "z"), ("x-vercel-id", "y")],
        );
        let f = infra_edge(&o).unwrap();
        assert!(f.evidence.contains("Amazon CloudFront") && f.evidence.contains("Vercel"));
        // Só na página final: um salto de redirecionamento não gera o achado.
        let checks = analyze(&observe("https://site.example/", 301, &[("cf-ray", "r")]));
        assert!(check(&checks, "infra.edge").not_applicable);
    }

    fn check<'a>(checks: &'a [CheckResult], id: &str) -> &'a CheckResult {
        checks
            .iter()
            .find(|c| c.detector_id == id)
            .unwrap_or_else(|| panic!("{id} ausente"))
    }

    #[test]
    fn redirect_hops_skip_page_level_checks() {
        let checks = analyze(&observe("http://exemplo.com/", 301, &[]));
        for id in [
            "transport.https",
            "headers.csp",
            "headers.framing",
            "cors.policy",
        ] {
            let c = check(&checks, id);
            assert_eq!(c.status, CheckStatus::NotRun, "{id}");
            assert!(c.not_applicable && c.findings.is_empty(), "{id}");
        }
        // A página final em HTTP continua sendo apontada.
        let final_page = analyze(&observe("http://exemplo.com/home", 200, &[]));
        assert_eq!(
            check(&final_page, "transport.https").status,
            CheckStatus::Finding
        );
    }

    #[test]
    fn not_applicable_reasons_are_specific() {
        let checks = analyze(&observe("https://exemplo.com/", 200, &[]));
        let csp = check(&checks, "headers.csp-strength");
        assert!(csp.not_applicable && csp.reason.contains("CSP ausente"));
        assert!(!csp.reason.contains("certificado"));
        let tls = check(&checks, "tls.legacy-version");
        assert!(tls.not_applicable && tls.reason.contains("varredura profunda"));
        // Ausência de CSP e HSTS é achado; a força deles é que não se aplica.
        assert_eq!(check(&checks, "headers.csp").status, CheckStatus::Finding);
        assert_eq!(check(&checks, "headers.hsts").status, CheckStatus::Finding);
    }
}
