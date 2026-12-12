//! Sondas complementares da fase de exposição e dos testes ativos: página de erro,
//! listagem de diretórios, source maps e redirecionamento HTTP → HTTPS.
//!
//! Como no restante do motor, nenhum corpo de resposta é armazenado: cada função lê um
//! trecho limitado, compara com assinaturas fixas e guarda apenas o veredito.

use crate::discovery::{
    check, omitted, read_for_check, redirects_away, scoped, send, text, unmatched,
    NotFoundBaseline, BODY_LIMIT,
};

/// Bundles JavaScript de SPAs passam fácil de 1 MiB; segredos podem estar em qualquer ponto.
const BUNDLE_LIMIT: usize = 4 * 1024 * 1024;
/// Source maps reais têm centenas de KB; a assinatura está no início e os segredos no
/// `sourcesContent`, que é varrido no trecho lido.
const SOURCE_MAP_LIMIT: usize = 2 * 1024 * 1024;
use reqwest::{Client, Method};
use scanner_core::*;
use tokio_util::sync::CancellationToken;
use url::Url;

const A05_REF: &str =
    "OWASP Top 10 A05 Configuração insegura — https://owasp.org/Top10/A05_2021-Security_Misconfiguration/";
const ERROR_REF: &str =
    "OWASP WSTG-ERRH-01 Tratamento de erros — https://owasp.org/www-project-web-security-testing-guide/";

/// Reconhece páginas de depuração e rastros de pilha. Retorna a descrição e a severidade.
pub fn debug_signature(body: &str) -> Option<(&'static str, Severity)> {
    let t = body.to_ascii_lowercase();
    let has = |s: &str| t.contains(s);
    if has("werkzeug debugger") {
        return Some((
            "depurador interativo do Werkzeug/Flask, que permite executar código no servidor",
            Severity::High,
        ));
    }
    if has("you're seeing this error because you have") && has("debug = true") {
        return Some((
            "página de depuração do Django (DEBUG = True)",
            Severity::Medium,
        ));
    }
    if (has("whoops") && (has("illuminate\\") || has("stack trace")))
        || (has("ignition") && has("stack trace"))
    {
        return Some((
            "página de depuração do Laravel (APP_DEBUG = true)",
            Severity::Medium,
        ));
    }
    if has("symfony exception") || has("symfony\\component") {
        return Some((
            "página de exceção do Symfony em modo de depuração",
            Severity::Medium,
        ));
    }
    if has("action controller: exception caught") || has("rails.root:") {
        return Some((
            "página de erro de desenvolvimento do Rails",
            Severity::Medium,
        ));
    }
    if has("server error in '/' application")
        && (has("stack trace:") || has("version information:"))
    {
        return Some((
            "erro detalhado do ASP.NET (customErrors desligado), com rastro de pilha e versão",
            Severity::Medium,
        ));
    }
    if has("traceback (most recent call last)") {
        return Some(("rastro de pilha do Python", Severity::Medium));
    }
    if (has("at org.springframework") || has("java.lang.")) && has("exception") && has("\tat ") {
        return Some(("rastro de pilha do Java", Severity::Medium));
    }
    if has("node_modules") && has("    at ") {
        return Some((
            "rastro de pilha do Node.js com caminhos do servidor",
            Severity::Medium,
        ));
    }
    if (has("<b>fatal error</b>") || has("<b>warning</b>") || has("<b>notice</b>"))
        && has(" on line <b>")
    {
        return Some((
            "mensagem de erro do PHP com caminho de arquivo (display_errors ligado)",
            Severity::Low,
        ));
    }
    if has("you have an error in your sql syntax")
        || has("sqlstate[")
        || has("unclosed quotation mark after the character string")
        || has("pg::syntaxerror")
        || has("pg::undefinedtable")
        || has("syntax error at or near")
        || has("ora-00933")
        || has("ora-00942")
        || has("ora-01756")
        || has("sqlite3::sqlexception")
    {
        return Some((
            "mensagem de erro do banco de dados com detalhes da consulta",
            Severity::Medium,
        ));
    }
    if (has("\"stack\":\"error") || has("\"stack\": \"error") || has("\"stacktrace\":"))
        && (has(".js:") || has(".ts:") || has(".java:") || has(".py"))
    {
        return Some(("rastro de pilha em resposta JSON da API", Severity::Medium));
    }
    if has("whitelabel error page") {
        return Some(("página de erro padrão do Spring Boot", Severity::Low));
    }
    if has("apache tomcat/") {
        return Some((
            "página de erro do Tomcat com a versão do servidor",
            Severity::Low,
        ));
    }
    None
}

/// Reconhece o índice automático de diretórios de Apache, nginx, IIS e servidores embutidos.
pub fn listing_signature(body: &str) -> bool {
    let t = body.to_ascii_lowercase();
    t.contains("<title>index of /")
        || t.contains("<h1>index of /")
        || t.contains("directory listing for /")
        || t.contains("<title>directory listing")
        || t.contains("[to parent directory]")
}

/// Reconhece um source map v3: objeto JSON que começa com `"version": 3` e traz o campo
/// `mappings` (VLQ). Vite e esbuild põem `mappings` depois do `sourcesContent`, que pode ter
/// megabytes; nesse caso o código-fonte embutido logo no início já comprova o mapa, sem
/// depender de ler o arquivo inteiro. `sources` sozinho não basta.
pub fn source_map_signature(body: &[u8]) -> bool {
    let head = text(&body[..body.len().min(4096)]);
    // Prefixo anti-XSSI opcional (`)]}'`), previsto na especificação.
    let head = head.trim_start().trim_start_matches(")]}'");
    let compact: String = head.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.starts_with('{') || !compact.contains("\"version\":3") {
        return false;
    }
    compact.contains("\"sourcescontent\":[\"")
        || body.windows(10).any(|window| window == b"\"mappings\"")
}

/// Procura segredos embutidos no código-fonte original (`sourcesContent`) de um
/// source map JÁ baixado. Zero requisições novas; nunca devolve o valor do segredo.
/// Usa o texto cru (sem lowercase) para preservar prefixos sensíveis a maiúsculas (AWS).
pub fn source_map_secrets(body: &[u8]) -> Vec<crate::page::SecretHit> {
    let raw = String::from_utf8_lossy(body);
    if !raw.contains("\"sourcesContent\"") {
        return vec![];
    }
    crate::page::secrets(&raw)
}

/// Pede um caminho inexistente e procura páginas de depuração ou rastros de pilha. Devolve a
/// resposta como linha de base de soft-404 para o catálogo de exposição.
pub(crate) async fn error_page(
    scan: &mut Scan,
    base: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<Option<NotFoundBaseline>, String> {
    let id = "exposure.error-page";
    let marker: String = scan
        .id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let Some(target) = scoped(base, &scan.config, &format!("/qypher-inexistente-{marker}")) else {
        return Ok(None);
    };
    let Some(response) = send(scan, client, cancel, id, Method::GET, &target, None).await? else {
        return Ok(None);
    };
    let status = response.status().as_u16();
    let Some(body) = read_for_check(scan, id, &target, response, 64 * 1024, cancel).await? else {
        return Ok(None);
    };
    let complete = body.complete;
    let baseline = NotFoundBaseline::new(status, &body.bytes);
    let body = String::from_utf8_lossy(&body.bytes).into_owned();
    match debug_signature(&body) {
        Some((what, severity)) => {
            let mut f = Finding::at(
                id,
                target.as_str(),
                "Página de erro revela detalhes internos",
                severity,
                &format!("Um caminho inexistente respondeu HTTP {status} com assinatura de {what}. Corpo e credenciais foram descartados."),
                "Rastros de pilha e páginas de depuração revelam caminhos do servidor, versões, trechos de código e às vezes variáveis de ambiente e credenciais. Depuradores interativos permitem executar código.",
                "Desligue o modo de depuração em produção (DEBUG=False, APP_DEBUG=false, customErrors=On, display_errors=Off) e sirva uma página de erro genérica.",
                ERROR_REF,
            );
            f.confidence = scanner_core::Confidence::Confirmed;
            f.classification = "exposure".into();
            scan.log(
                "discovery.exposed",
                &format!("Página de erro: {what}"),
                LogLevel::Warn,
            );
            scan.findings.push(f.clone());
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::Finding,
                "Assinatura de página de depuração confirmada.",
                Some(f),
            ));
        }
        None => {
            // Aqui um 5xx sem assinatura também é aprovação: a página de erro não vazou
            // detalhes. Só limitação de taxa (429) fica inconclusiva.
            let (verdict, reason) = if status == 429 {
                (
                    CheckStatus::Error,
                    format!(
                        "HTTP {status}; limitação de taxa no servidor, resultado inconclusivo."
                    ),
                )
            } else {
                let read = if complete {
                    ""
                } else {
                    " (procurada no início da página)"
                };
                (
                    CheckStatus::Passed,
                    format!("HTTP {status}; nenhuma assinatura de depuração observada{read}."),
                )
            };
            scan.checks.push(check(id, &target, verdict, &reason, None))
        }
    }
    Ok(Some(baseline))
}

/// Diretórios comuns testados quanto à listagem automática de arquivos.
pub const LISTING_DIRECTORIES: [(&str, bool); 6] = [
    ("/uploads/", true),
    ("/backup/", true),
    ("/files/", true),
    ("/static/", false),
    ("/assets/", false),
    ("/images/", false),
];

pub async fn directory_listings(
    scan: &mut Scan,
    base: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let id = "exposure.directory-listing";
    for (path, sensitive) in LISTING_DIRECTORIES {
        let Some(target) = scoped(base, &scan.config, path) else {
            continue;
        };
        let Some(response) = send(scan, client, cancel, id, Method::GET, &target, None).await?
        else {
            continue;
        };
        let status = response.status().as_u16();
        let away = redirects_away(&target, response.headers());
        let Some(body) = read_for_check(scan, id, &target, response, BODY_LIMIT, cancel).await?
        else {
            continue;
        };
        let listed = status == 200 && listing_signature(&String::from_utf8_lossy(&body.bytes));
        if listed {
            let mut f = Finding::at(
                id,
                target.as_str(),
                "Listagem de diretório habilitada",
                if sensitive { Severity::Medium } else { Severity::Low },
                &format!("GET {} devolveu o índice automático de arquivos do diretório.", target.path()),
                "Qualquer visitante vê e baixa todos os arquivos da pasta, inclusive os que não têm link: uploads de usuários, backups e arquivos esquecidos.",
                "Desative a listagem (Apache: Options -Indexes; nginx: autoindex off) e sirva só os arquivos necessários.",
                A05_REF,
            );
            f.confidence = scanner_core::Confidence::Confirmed;
            f.classification = "exposure".into();
            scan.log(
                "discovery.exposed",
                &format!("Listagem de diretório: {path}"),
                LogLevel::Warn,
            );
            scan.findings.push(f.clone());
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::Finding,
                "Índice de diretório reconhecido.",
                Some(f),
            ));
        } else {
            let (verdict, reason) =
                unmatched(status, body.complete, "nenhum índice observado", away);
            scan.checks.push(check(id, &target, verdict, &reason, None));
        }
    }
    Ok(())
}

/// Teto de bundles por auditoria (scripts da página + chunks descobertos nos próprios bundles).
pub const MAX_BUNDLES: usize = 15;
/// Teto de bytes de JavaScript lidos por auditoria.
const BUNDLES_TOTAL_LIMIT: usize = 16 * 1024 * 1024;

/// Onde está o source map de um bundle.
pub(crate) enum MapHint {
    /// `SourceMap`/`X-SourceMap` ou comentário `sourceMappingURL` (mesma origem).
    Declared(Url),
    /// Mapa embutido no próprio bundle (`data:…;base64,`): sem requisição extra.
    Inline(Vec<u8>),
    /// Sem declaração: tenta `<script>.map`.
    Guess(Url),
}

pub(crate) struct Bundle {
    pub url: Url,
    pub map: MapHint,
}

fn map_hint(script: &Url, headers: &reqwest::header::HeaderMap, body: &str) -> Option<MapHint> {
    let declared = headers
        .get("sourcemap")
        .or_else(|| headers.get("x-sourcemap"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| crate::page::source_mapping_url(body).map(str::to_string));
    match declared {
        Some(value) if value.starts_with("data:") => {
            let (meta, data) = value.split_once(',')?;
            if !meta.ends_with(";base64") || data.len() > SOURCE_MAP_LIMIT * 2 {
                return None;
            }
            scanner_core::secrets::base64_decode(data).map(MapHint::Inline)
        }
        Some(value) => {
            let url = script.join(value.trim()).ok()?;
            (url.origin() == script.origin()).then_some(MapHint::Declared(url))
        }
        None => {
            let mut guess = script.clone();
            guess.set_path(&format!("{}.map", script.path()));
            Some(MapHint::Guess(guess))
        }
    }
}

/// Lê os bundles da própria origem e segue os chunks citados neles (busca em largura, mesma
/// origem, até `cap` arquivos e 16 MiB no total). Procura segredos em cada um e devolve onde
/// está o source map de cada bundle lido.
pub(crate) async fn script_bundles(
    scan: &mut Scan,
    scripts: &[Url],
    base: &Url,
    cap: usize,
    hints: &mut crate::backends::Hints,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<Vec<Bundle>, String> {
    let id = "page.bundle-secret";
    let mut queue: std::collections::VecDeque<Url> = std::collections::VecDeque::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let normalize = |u: &Url| {
        let mut target = u.clone();
        target.set_query(None);
        target.set_fragment(None);
        target
    };
    for script in scripts {
        let target = normalize(script);
        if seen.insert(target.path().to_string()) {
            queue.push_back(target);
        }
    }
    let mut bundles = vec![];
    let mut fetched = 0usize;
    let mut total = 0usize;
    let mut chunks_found = 0usize;
    let mut bundle_routes = 0usize;
    let mut internal_routes: Vec<String> = vec![];
    let mut internal_at: Option<Url> = None;
    while let Some(target) = queue.pop_front() {
        if fetched >= cap || total >= BUNDLES_TOTAL_LIMIT {
            break;
        }
        fetched += 1;
        let Some(response) = send(scan, client, cancel, id, Method::GET, &target, None).await?
        else {
            continue;
        };
        let status = response.status().as_u16();
        let away = redirects_away(&target, response.headers());
        let headers = response.headers().clone();
        if headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.to_ascii_lowercase().contains("text/html"))
        {
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::NotRun,
                "O script respondeu HTML; análise de bundle não executada.",
                None,
            ));
            continue;
        }
        let limit = BUNDLE_LIMIT.min(BUNDLES_TOTAL_LIMIT - total);
        let Some(body) = read_for_check(scan, id, &target, response, limit, cancel).await? else {
            continue;
        };
        total += body.bytes.len();
        let source = String::from_utf8_lossy(&body.bytes);
        if status == 200 {
            hints.collect(&source);
            // Rotas que o código chama ou declara: entram no inventário para os testes de API.
            let routes: Vec<scanner_core::Endpoint> =
                crate::crawl::routes_from_bundle(&source, &target)
                    .into_iter()
                    .filter(|e| Url::parse(&e.url).is_ok_and(|u| scan.config.check_url(&u).is_ok()))
                    .collect();
            for e in &routes {
                if let Ok(u) = Url::parse(&e.url) {
                    let path = u.path().to_string();
                    if crate::crawl::internal_route(&path)
                        && !internal_routes.contains(&path)
                        && internal_routes.len() < 10
                    {
                        internal_routes.push(path);
                        internal_at.get_or_insert_with(|| target.clone());
                    }
                }
            }
            bundle_routes += routes.len();
            crate::crawl::add_endpoints(&mut scan.inventory, routes);
        }
        if status == 200 {
            let libraries = crate::tech::from_bundle(&source);
            let old: Vec<String> = libraries
                .iter()
                .filter_map(crate::tech::outdated)
                .map(|(name, version, why)| format!("{name} {version} (banner do bundle): {why}"))
                .collect();
            crate::tech::remember(scan, libraries);
            if !old.is_empty() {
                let mut f = Finding::at(
                    "page.outdated-library",
                    target.as_str(),
                    "Biblioteca JavaScript com vulnerabilidade conhecida",
                    Severity::Medium,
                    &old.join("; "),
                    "Versões com falhas públicas podem ser exploradas quando a aplicação usa as funções afetadas. A versão foi lida do comentário de licença no topo do bundle.",
                    "Atualize para a versão estável mais recente da biblioteca e gere o build de novo.",
                    crate::page::A06_REF,
                );
                f.confidence = scanner_core::Confidence::Firm;
                if !scan
                    .findings
                    .iter()
                    .any(|e| e.detector_id == f.detector_id && e.evidence == f.evidence)
                {
                    scan.findings.push(f);
                }
            }
            if let Some(f) = crate::page::public_key_finding(&source, target.as_str()) {
                if !scan
                    .findings
                    .iter()
                    .any(|e| e.detector_id == f.detector_id && e.evidence == f.evidence)
                {
                    scan.findings.push(f);
                }
            }
        }
        let matched = if status == 200 {
            crate::page::secrets(&source)
        } else {
            vec![]
        };
        if status == 200 {
            if let Some(map) = map_hint(&target, &headers, &source) {
                bundles.push(Bundle {
                    url: target.clone(),
                    map,
                });
            }
            for chunk in crate::page::chunk_references(&source, &target, base) {
                if seen.len() >= cap * 4 {
                    break;
                }
                let chunk = normalize(&chunk);
                if scan.config.check_url(&chunk).is_ok() && seen.insert(chunk.path().to_string()) {
                    chunks_found += 1;
                    queue.push_back(chunk);
                }
            }
        }
        if matched.is_empty() {
            // Aqui a leitura parcial pesa de verdade: um segredo pode estar depois do limite.
            let (verdict, reason) = if status == 200 && !body.complete {
                (
                    CheckStatus::Error,
                    "Bundle acima do limite de leitura: só o início foi analisado; cobertura parcial."
                        .to_string(),
                )
            } else {
                unmatched(
                    status,
                    true,
                    "nenhum padrão privado reconhecido no bundle",
                    away,
                )
            };
            scan.checks.push(check(id, &target, verdict, &reason, None));
        } else {
            let evidence = matched
                .iter()
                .map(|(kind, hint, _, _)| format!("{kind} [{hint}]"))
                .collect::<Vec<_>>()
                .join("; ");
            let mut finding = Finding::at(id, target.as_str(), "Possível segredo privado em bundle JavaScript público", crate::page::worst(&matched),
                &evidence,
                "O padrão pode ser uma credencial privada incluída no build público. Sua validade não foi testada; fixtures e exemplos podem ser falsos positivos.",
                "Confirme sem divulgar o valor. Se for segredo real, revogue/rotacione, remova do build e mova o acesso privilegiado para o servidor. Não trate configurações públicas Firebase/Supabase como credenciais privadas por si só.",
                "OWASP Secrets Management — https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html");
            finding.confidence = crate::page::confidence(&matched);
            finding.classification = "potential".into();
            finding.detector_version = "1.1.0".into();
            scan.findings.push(finding.clone());
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::Finding,
                "Padrão observado em memória; valores e conteúdo não foram armazenados.",
                Some(finding),
            ));
            scan.log("leaks.bundle", "Padrão privado em bundle autorizado; somente metadados sanitizados foram registrados.", LogLevel::Warn);
        }
    }
    let left = queue.len();
    scan.log(
        "leaks.bundles",
        &format!(
            "{fetched} bundle(s) JavaScript lido(s), {chunks_found} chunk(s) descoberto(s) nos próprios bundles{}.",
            if left > 0 {
                format!("; {left} ficaram fora pelo limite desta auditoria")
            } else {
                String::new()
            }
        ),
        LogLevel::Info,
    );
    if bundle_routes > 0 {
        scan.log(
            "bundle.routes",
            &format!(
                "{bundle_routes} rota(s) citada(s) nos bundles entraram no inventário (nenhuma foi chamada aqui)."
            ),
            LogLevel::Info,
        );
    }
    if let Some(at) = internal_at {
        let mut f = Finding::at(
            "disclosure.bundle-routes",
            at.as_str(),
            "Rotas administrativas citadas no código do site",
            Severity::Info,
            &format!(
                "O JavaScript público cita {}: {}.",
                if internal_routes.len() == 1 { "esta rota" } else { "estas rotas" },
                internal_routes.join(", ")
            ),
            "Qualquer visitante lê essas rotas no código do site. Não é falha por si só, mas mostra a atacantes onde tentar entrar.",
            "Confirme que cada rota exige login e permissão no servidor, não só no menu do front-end. Rotas de depuração ou de teste não devem ir para o build de produção.",
            "OWASP WSTG-INFO-05 Revisar conteúdo e metadados — https://owasp.org/www-project-web-security-testing-guide/",
        );
        f.confidence = Confidence::Firm;
        scan.findings.push(f);
    }
    Ok(bundles)
}

/// Avalia um source map já obtido (baixado ou embutido) e registra os achados.
fn evaluate_map(
    scan: &mut Scan,
    target: &Url,
    status: u16,
    away: bool,
    body: &crate::discovery::BodyRead,
    inline: bool,
) {
    let id = "exposure.source-map";
    // A assinatura fica no início do JSON: mapas grandes (o caso comum) também confirmam.
    let exposed = status == 200 && source_map_signature(&body.bytes);
    if !exposed {
        let (verdict, reason) = unmatched(
            status,
            body.complete,
            "nenhuma assinatura de source map observada",
            away,
        );
        scan.checks.push(check(id, target, verdict, &reason, None));
        return;
    }
    let evidence = if inline {
        format!(
            "O bundle {} traz o source map embutido (sourceMappingURL=data:…).",
            target.path()
        )
    } else {
        format!("GET {} devolveu um source map válido.", target.path())
    };
    let mut f = Finding::at(
        id,
        target.as_str(),
        "Source map publicado em produção",
        Severity::Low,
        &evidence,
        "O código-fonte original do front-end pode ser reconstruído, com comentários, nomes internos, rotas de API e eventuais segredos embutidos no build.",
        "Não publique arquivos .map em produção (nem mapas embutidos no bundle), ou restrinja o acesso e envie os source maps só para a ferramenta de monitoramento de erros.",
        A05_REF,
    );
    f.confidence = scanner_core::Confidence::Confirmed;
    f.classification = "exposure".into();
    scan.findings.push(f.clone());
    scan.checks.push(check(
        id,
        target,
        CheckStatus::Finding,
        "Source map reconhecido.",
        Some(f),
    ));
    // Segredos embutidos no código-fonte original (sourcesContent): achado separado.
    let leaked = source_map_secrets(&body.bytes);
    let secret_id = "exposure.source-map-secret";
    if !leaked.is_empty() {
        let evidence = leaked
            .iter()
            .map(|(label, hint, _, _)| format!("{label} [{hint}]"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut sf = Finding::at(
            secret_id,
            target.as_str(),
            "Possível segredo embutido em source map exposto",
            crate::page::worst(&leaked),
            &format!("O source map {} inclui o código-fonte original com possível credencial: {evidence}.", target.path()),
            "O source map publicado embute o código-fonte (sourcesContent), que pode conter chaves, tokens ou strings de conexão. A validade não foi testada: exemplos e credenciais revogadas são falsos positivos.",
            "Remova arquivos .map de produção e rotacione qualquer segredo que estava no bundle. Mantenha segredos apenas no servidor ou em um cofre.",
            A05_REF,
        );
        sf.confidence = crate::page::confidence(&leaked);
        sf.classification = "potential".into();
        sf.detector_version = "1.0.0".into();
        scan.findings.push(sf.clone());
        scan.checks.push(check(
            secret_id,
            target,
            CheckStatus::Finding,
            "Possível segredo observado no sourcesContent.",
            Some(sf),
        ));
    } else {
        // Registro explícito: permite à comparação marcar o segredo como resolvido.
        scan.checks.push(check(
            secret_id,
            target,
            if body.complete {
                CheckStatus::Passed
            } else {
                CheckStatus::Error
            },
            if body.complete {
                "Nenhum segredo reconhecido no sourcesContent."
            } else {
                "Source map acima de 2 MiB: só o início do sourcesContent foi analisado."
            },
            None,
        ));
    }
}

/// Verifica os source maps dos bundles lidos: o declarado (header ou comentário), o embutido
/// (sem requisição) ou, sem declaração, `<script>.map`.
pub(crate) async fn source_maps(
    scan: &mut Scan,
    bundles: &[Bundle],
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let id = "exposure.source-map";
    let mut requested: std::collections::HashSet<String> = std::collections::HashSet::new();
    for bundle in bundles {
        let target = match &bundle.map {
            MapHint::Inline(bytes) => {
                let body = crate::discovery::BodyRead {
                    complete: bytes.len() <= SOURCE_MAP_LIMIT,
                    bytes: bytes[..bytes.len().min(SOURCE_MAP_LIMIT)].to_vec(),
                };
                let mut target = bundle.url.clone();
                target.set_fragment(Some("inline-source-map"));
                evaluate_map(scan, &target, 200, false, &body, true);
                continue;
            }
            MapHint::Declared(url) | MapHint::Guess(url) => {
                let mut target = url.clone();
                target.set_query(None);
                target.set_fragment(None);
                target
            }
        };
        if !requested.insert(target.path().to_string()) {
            continue;
        }
        let Some(response) = send(scan, client, cancel, id, Method::GET, &target, None).await?
        else {
            continue;
        };
        let status = response.status().as_u16();
        let away = redirects_away(&target, response.headers());
        let Some(body) =
            read_for_check(scan, id, &target, response, SOURCE_MAP_LIMIT, cancel).await?
        else {
            continue;
        };
        evaluate_map(scan, &target, status, away, &body, false);
    }
    Ok(())
}

/// HTTP e HTTPS são origens diferentes. O consentimento de testes ativos não
/// amplia a allowlist; a porta HTTP só pode ser analisada como alvo autorizado próprio.
pub async fn http_redirect(
    scan: &mut Scan,
    url: &Url,
    cancel: &CancellationToken,
) -> Result<(), String> {
    if cancel.is_cancelled() {
        return Err("cancelled".into());
    }
    scan.checks.push(omitted(
        "active.http-redirect",
        url,
        "HTTP usa outra origem/porta. Nenhuma conexão foi feita fora da allowlist; cadastre o endereço HTTP como alvo autorizado separado.",
    ));
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_pages_are_recognized() {
        let cases = [
            ("<title>Werkzeug Debugger</title>", Severity::High),
            (
                "You're seeing this error because you have <code>DEBUG = True</code>",
                Severity::Medium,
            ),
            (
                "<h1>Whoops!</h1> Illuminate\\Database\\QueryException <h2>Stack trace</h2>",
                Severity::Medium,
            ),
            (
                "Server Error in '/' Application.<b>Stack Trace:</b>",
                Severity::Medium,
            ),
            (
                "Traceback (most recent call last):\n  File \"app.py\"",
                Severity::Medium,
            ),
            (
                "<b>Warning</b>: include(x) in <b>/var/www/a.php</b> on line <b>3</b>",
                Severity::Low,
            ),
            ("<h1>Whitelabel Error Page</h1>", Severity::Low),
        ];
        for (body, severity) in cases {
            assert_eq!(debug_signature(body).map(|s| s.1), Some(severity), "{body}");
        }
    }

    #[test]
    fn ordinary_not_found_pages_are_ignored() {
        for body in [
            "",
            "<html><h1>404 Not Found</h1><hr>nginx</html>",
            "<html>Página não encontrada. Voltar ao início.</html>",
            "<h1>Whoops, looks like something went wrong.</h1>",
            "{\"error\":\"not found\"}",
        ] {
            assert_eq!(debug_signature(body), None, "{body}");
            assert!(!listing_signature(body), "{body}");
        }
    }

    #[test]
    fn directory_indexes_are_recognized() {
        assert!(listing_signature(
            "<html><head><title>Index of /uploads</title>"
        ));
        assert!(listing_signature("<h1>Directory listing for /files/</h1>"));
        assert!(listing_signature("<a href=\"/\">[To Parent Directory]</a>"));
    }

    #[test]
    fn source_maps_are_recognized() {
        assert!(source_map_signature(
            br#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#
        ));
        assert!(!source_map_signature(
            b"<!doctype html><html>\"version\" \"sources\"</html>"
        ));
        assert!(!source_map_signature(b"{\"error\":\"not found\"}"));
        // `sources` sem `mappings` não é um mapa utilizável comprovado.
        assert!(!source_map_signature(
            br#"{"version":3,"sources":["a.ts"]}"#
        ));
        // Mapa grande do Vite/esbuild lido só no início (mappings depois do sourcesContent).
        let vite = format!(
            "{{\"version\":3,\"file\":\"index.js\",\"sources\":[\"../src/main.ts\"],\"sourcesContent\":[\"{}",
            "const x = 1;\\n".repeat(30_000)
        );
        assert!(vite.len() > 300_000);
        assert!(source_map_signature(vite.as_bytes()));
        // Webpack com espaços e prefixo anti-XSSI.
        assert!(source_map_signature(
            b")]}'\n{ \"version\": 3, \"file\": \"a.js\", \"mappings\": \"AAAA\", \"sources\": [] }"
        ));
    }

    #[test]
    fn source_map_secrets_in_sources_content_are_detected_without_values() {
        let key = ["glpat-", &"a".repeat(20)].concat();
        let map = format!(
            r#"{{"version":3,"sources":["a.ts"],"mappings":"AAAA","sourcesContent":["const t='{key}';"]}}"#
        );
        let found = source_map_secrets(map.as_bytes());
        assert!(
            found.iter().any(|(_, _, s, _)| *s == Severity::High),
            "deveria achar o token embutido"
        );
        assert!(
            found.iter().all(|(_, hint, _, _)| !hint.contains(&key)),
            "o valor completo nunca pode aparecer"
        );
        // Sem sourcesContent (só mappings) não há código-fonte embutido para varrer.
        assert!(source_map_secrets(br#"{"version":3,"mappings":"AAAA"}"#).is_empty());
    }

    #[tokio::test]
    async fn bundle_secrets_are_metadata_only_and_other_origins_never_get_requested() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Url::parse(&format!(
            "http://{}/app/bundle.js",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let private_value = ["ghp_", &"Ab9".repeat(14)].concat();
        let body = format!("const token = '{private_value}';");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = [0u8; 2048];
            let n = socket.read(&mut data).await.unwrap();
            assert!(String::from_utf8_lossy(&data[..n]).starts_with("GET /app/bundle.js "));
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let config = ScanConfig {
            project_id: "fixture".into(),
            url: target.to_string(),
            authorized: true,
            allow_private: true,
            path_prefix: "/app".into(),
            max_requests: 3,
            max_redirects: 0,
            timeout_seconds: 2,
            discovery: true,
            active_checks: false,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        };
        let mut scan = Scan::new(config);
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = target.clone();
        script_bundles(
            &mut scan,
            &[
                target,
                Url::parse("https://outside.invalid/bundle.js").unwrap(),
            ],
            &base,
            MAX_BUNDLES,
            &mut crate::backends::Hints::default(),
            &client,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(scan.request_count, 1);
        assert_eq!(scan.findings.len(), 1);
        assert_eq!(scan.findings[0].detector_id, "page.bundle-secret");
        // Formato de provedor reconhecido: observado (a validade nunca é testada).
        assert_eq!(scan.findings[0].confidence, scanner_core::Confidence::Firm);
        assert!(scan
            .checks
            .iter()
            .any(|check| check.status == CheckStatus::NotRun));
        assert!(!serde_json::to_string(&scan)
            .unwrap()
            .contains(&private_value));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_upgrade_probe_never_opens_an_unlisted_origin() {
        let url = Url::parse("https://example.test/app").unwrap();
        let mut scan = Scan::new(ScanConfig {
            project_id: "fixture".into(),
            url: url.to_string(),
            authorized: true,
            allow_private: false,
            path_prefix: "/app".into(),
            max_requests: 2,
            max_redirects: 0,
            timeout_seconds: 2,
            discovery: false,
            active_checks: true,
            external_hosts: vec![],
            allow_osv: false,
            authorization: None,
        });
        http_redirect(&mut scan, &url, &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(scan.request_count, 0);
        assert_eq!(scan.checks[0].status, CheckStatus::NotRun);
    }
}
