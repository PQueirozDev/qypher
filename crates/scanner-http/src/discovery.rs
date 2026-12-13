//! Fase opcional de exposição: lista fixa de caminhos sensíveis, validada por assinatura
//! de conteúdo (evita falsos positivos de páginas 200 genéricas), e testes ativos não
//! destrutivos. Tudo dentro da origem/prefixo autorizados, um pedido por vez e no orçamento.

use crate::probes;
use reqwest::{Client, Method, Response};
use scanner_core::*;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

const A05_REF: &str =
    "OWASP Top 10 A05 Configuração insegura — https://owasp.org/Top10/A05_2021-Security_Misconfiguration/";
const WSTG_REF: &str =
    "OWASP WSTG — Enumerar arquivos e backups expostos — https://owasp.org/www-project-web-security-testing-guide/";
const CORS_REF: &str = "PortSwigger — CORS — https://portswigger.net/web-security/cors";

/// Origem sintética usada no teste de reflexão. `.invalid` nunca resolve (RFC 6761).
pub const PROBE_ORIGIN: &str = "https://qypher-probe.invalid";
pub(crate) const BODY_LIMIT: usize = 8 * 1024;
pub const PAGE_LIMIT: usize = 1024 * 1024;

/// Veredito de uma sonda sem assinatura confirmada. As assinaturas ficam no início do
/// conteúdo (magic bytes, primeiras linhas, título da página), então ler só o começo não
/// torna o resultado inconclusivo: respostas 2xx, 3xx e 4xx mostram que o recurso não está
/// exposto naquele caminho (inclusive o fallback HTML de SPAs, que responde 200 para tudo).
/// Um 3xx só conta quando manda para outro caminho (ex.: login): para o próprio recurso
/// (`/backup/` → `/backup/index.html`) o destino não foi verificado. Erro do servidor (5xx) e
/// limitação de taxa (429) também ficam inconclusivos.
pub(crate) fn unmatched(
    status: u16,
    complete: bool,
    observed: &str,
    redirects_away: bool,
) -> (CheckStatus, String) {
    if (300..400).contains(&status) && !redirects_away {
        return (
            CheckStatus::Error,
            format!("HTTP {status} para o mesmo recurso; o destino não foi verificado, resultado inconclusivo."),
        );
    }
    if status == 429 || !(200..500).contains(&status) {
        return (
            CheckStatus::Error,
            format!("HTTP {status}; erro ou limitação no servidor, resultado inconclusivo."),
        );
    }
    let read = if complete {
        ""
    } else {
        " (assinatura procurada no início do conteúdo)"
    };
    (
        CheckStatus::Passed,
        format!("HTTP {status}; {observed}{read}."),
    )
}

/// O redirecionamento leva para fora do caminho pedido (e não só para `/` ou `index` dele).
pub(crate) fn redirects_away(target: &Url, headers: &reqwest::header::HeaderMap) -> bool {
    let Some(dest) = headers
        .get("location")
        .and_then(|v| v.to_str().ok())
        .and_then(|l| target.join(l).ok())
    else {
        return false;
    };
    let base = target.path().trim_end_matches('/');
    let path = dest.path();
    !(dest.origin() == target.origin()
        && (path == target.path() || path == base || path.starts_with(&format!("{base}/"))))
}

pub struct Exposure {
    pub slug: &'static str,
    /// Estático no catálogo; montado a partir do host nos backups com o nome do site.
    pub path: std::borrow::Cow<'static, str>,
    pub title: &'static str,
    pub severity: Severity,
    pub matches: fn(&[u8]) -> bool,
    pub impact: &'static str,
    pub fix: &'static str,
}

pub(crate) fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).to_ascii_lowercase()
}
pub(crate) fn is_html(body: &[u8]) -> bool {
    let t = text(&body[..body.len().min(512)]);
    t.contains("<!doctype html") || t.contains("<html") || t.contains("<head")
}
/// `<title>` normalizado (minúsculas, espaços colapsados), se houver.
pub(crate) fn html_title(body: &[u8]) -> Option<String> {
    let t = text(&body[..body.len().min(BODY_LIMIT)]);
    let start = t.find("<title")?;
    let open = start + t[start..].find('>')? + 1;
    let close = open + t[open..].find("</title")?;
    let title = t[open..close]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!title.is_empty()).then_some(title)
}

/// Resposta a um caminho que certamente não existe (`/qypher-inexistente-…`). Quando o servidor
/// responde 200 para tudo (fallback de SPA, página "não encontrado" com status 200), um acerto
/// do catálogo igual a essa resposta não é o arquivo procurado: é a mesma página de sempre.
pub(crate) struct NotFoundBaseline {
    status: u16,
    prefix: [u8; 32],
    title: Option<String>,
}

fn prefix_digest(body: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(&body[..body.len().min(BODY_LIMIT)]).into()
}

impl NotFoundBaseline {
    pub(crate) fn new(status: u16, body: &[u8]) -> Self {
        Self {
            status,
            prefix: prefix_digest(body),
            title: is_html(body).then(|| html_title(body)).flatten(),
        }
    }
    /// A resposta é a mesma página genérica do caminho inexistente.
    pub(crate) fn matches(&self, status: u16, body: &[u8]) -> bool {
        if !(200..300).contains(&self.status) || status != self.status {
            return false;
        }
        prefix_digest(body) == self.prefix
            || (self.title.is_some() && is_html(body) && html_title(body) == self.title)
    }
}

fn env_file(body: &[u8]) -> bool {
    if is_html(body) {
        return false;
    }
    let t = String::from_utf8_lossy(body);
    let assignments = t
        .lines()
        .filter(|l| {
            l.split_once('=').is_some_and(|(k, _)| {
                let k = k.trim().trim_start_matches("export ");
                k.len() >= 3
                    && k.chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            })
        })
        .count();
    assignments >= 2
}
fn sql_dump(body: &[u8]) -> bool {
    let t = text(body);
    !is_html(body)
        && (t.contains("-- mysql dump")
            || t.contains("-- postgresql database dump")
            || (t.contains("create table") && t.contains("insert into")))
}
fn zip(body: &[u8]) -> bool {
    body.starts_with(b"PK\x03\x04")
}
fn gzip(body: &[u8]) -> bool {
    body.starts_with(&[0x1f, 0x8b])
}

fn sqlite(body: &[u8]) -> bool {
    body.starts_with(b"SQLite format 3\0")
}
fn api_spec(body: &[u8]) -> bool {
    let t = text(body);
    !is_html(body) && (t.contains("\"swagger\"") || t.contains("\"openapi\""))
}

pub fn catalog() -> Vec<Exposure> {
    let git = "O histórico e o código-fonte completos podem ser reconstruídos por qualquer visitante, incluindo credenciais antigas.";
    let git_fix = "Bloqueie o acesso a diretórios ocultos no servidor (ex.: location ~ /\\. { deny all; }) e não publique a pasta .git. Troque credenciais que já estiveram no repositório.";
    let backup = "Backups costumam conter código, senhas e dados de usuários; o download é direto e sem autenticação.";
    let backup_fix = "Remova o arquivo da raiz pública, guarde backups fora do diretório servido e troque as credenciais contidas nele.";
    let debug = "Painéis de diagnóstico revelam configuração interna, variáveis de ambiente, rotas e às vezes permitem alterar o estado da aplicação.";
    let debug_fix = "Desative o recurso em produção ou restrinja por autenticação e rede interna.";
    let secret = "A credencial dá acesso direto ao serviço em nome do dono: leitura e alteração de dados, publicação de código ou controle da infraestrutura.";
    let secret_fix = "Revogue e gere a credencial de novo imediatamente, remova o arquivo da raiz pública e bloqueie arquivos ocultos no servidor.";
    let admin = "Gerenciadores de banco expostos ficam sujeitos a força bruta e às falhas do próprio painel; um acesso equivale ao controle do banco de dados.";
    let admin_fix = "Remova o painel de produção ou restrinja por VPN/IP e autenticação adicional.";
    vec![
        Exposure { slug: "git-head", path: "/.git/HEAD".into(), title: "Repositório Git exposto", severity: Severity::High,
            matches: |b| { let t = text(b); t.starts_with("ref: refs/") || (t.trim().len() == 40 && t.trim().chars().all(|c| c.is_ascii_hexdigit())) },
            impact: git, fix: git_fix },
        Exposure { slug: "git-config", path: "/.git/config".into(), title: "Configuração do Git exposta", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("[core]") && (t.contains("repositoryformatversion") || t.contains("[remote ")) }, impact: git, fix: git_fix },
        Exposure { slug: "svn", path: "/.svn/entries".into(), title: "Metadados do Subversion expostos", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.starts_with("12\n") || t.starts_with("10\n") || t.contains("svn:") }, impact: git, fix: git_fix },
        Exposure { slug: "env", path: "/.env".into(), title: "Arquivo .env exposto", severity: Severity::High,
            matches: env_file,
            impact: "Arquivos .env guardam senhas de banco, chaves de API e segredos de sessão; a exposição costuma levar ao comprometimento total da aplicação.",
            fix: "Remova o arquivo da raiz pública, bloqueie arquivos ocultos no servidor e troque todos os segredos que ele continha." },
        Exposure { slug: "env-backup", path: "/.env.bak".into(), title: "Cópia do arquivo .env exposta", severity: Severity::High,
            matches: env_file, impact: backup, fix: backup_fix },
        Exposure { slug: "htpasswd", path: "/.htpasswd".into(), title: "Arquivo de senhas .htpasswd exposto", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = String::from_utf8_lossy(b); t.lines().any(|l| l.contains(":$apr1$") || l.contains(":$2y$") || l.contains(":{SHA}")) },
            impact: "Os hashes de senha podem ser quebrados offline e usados para entrar nas áreas protegidas.",
            fix: "Mova o arquivo para fora da raiz pública, bloqueie arquivos ocultos e troque as senhas." },
        Exposure { slug: "ds-store", path: "/.DS_Store".into(), title: "Arquivo .DS_Store exposto", severity: Severity::Low,
            matches: |b| b.len() > 8 && &b[4..8] == b"Bud1",
            impact: "Revela nomes de arquivos e pastas do diretório, inclusive os que não têm link em lugar nenhum.",
            fix: "Remova o arquivo e bloqueie arquivos ocultos no servidor." },
        Exposure { slug: "backup-zip", path: "/backup.zip".into(), title: "Backup compactado acessível", severity: Severity::High,
            matches: zip, impact: backup, fix: backup_fix },
        Exposure { slug: "backup-tar", path: "/backup.tar.gz".into(), title: "Backup compactado acessível", severity: Severity::High,
            matches: gzip, impact: backup, fix: backup_fix },
        Exposure { slug: "backup-sql", path: "/backup.sql".into(), title: "Dump de banco de dados acessível", severity: Severity::High,
            matches: sql_dump, impact: backup, fix: backup_fix },
        Exposure { slug: "dump-sql", path: "/dump.sql".into(), title: "Dump de banco de dados acessível", severity: Severity::High,
            matches: sql_dump, impact: backup, fix: backup_fix },
        Exposure { slug: "database-sql", path: "/database.sql".into(), title: "Dump de banco de dados acessível", severity: Severity::High,
            matches: sql_dump, impact: backup, fix: backup_fix },
        Exposure { slug: "wp-config-backup", path: "/wp-config.php.bak".into(), title: "Backup do wp-config.php acessível", severity: Severity::High,
            matches: |b| { let t = text(b); t.contains("<?php") && t.contains("db_password") }, impact: backup, fix: backup_fix },
        Exposure { slug: "wp-config-backup-tilde", path: "/wp-config.php~".into(), title: "Backup do wp-config.php acessível", severity: Severity::High,
            matches: |b| { let t = text(b); t.contains("<?php") && t.contains("db_password") }, impact: backup, fix: backup_fix },
        Exposure { slug: "wp-config-backup-save", path: "/wp-config.php.save".into(), title: "Backup do wp-config.php acessível", severity: Severity::High,
            matches: |b| { let t = text(b); t.contains("<?php") && t.contains("db_password") }, impact: backup, fix: backup_fix },
        Exposure { slug: "wp-config-backup-swp", path: "/.wp-config.php.swp".into(), title: "Arquivo de troca do editor com o wp-config.php acessível", severity: Severity::High,
            matches: |b| { let t = text(b); t.starts_with("b0vim") && t.contains("db_password") }, impact: backup, fix: backup_fix },
        Exposure { slug: "phpinfo", path: "/phpinfo.php".into(), title: "Página phpinfo() pública", severity: Severity::Medium,
            matches: |b| { let t = text(b); t.contains("phpinfo()") || (t.contains("php version") && t.contains("configure command")) }, impact: debug, fix: "Apague o arquivo do servidor." },
        Exposure { slug: "php-info", path: "/info.php".into(), title: "Página phpinfo() pública", severity: Severity::Medium,
            matches: |b| { let t = text(b); t.contains("phpinfo()") || (t.contains("php version") && t.contains("configure command")) }, impact: debug, fix: "Apague o arquivo do servidor." },
        Exposure { slug: "server-status", path: "/server-status".into(), title: "Apache server-status público", severity: Severity::Medium,
            matches: |b| text(b).contains("apache server status"), impact: debug, fix: debug_fix },
        Exposure { slug: "actuator-env", path: "/actuator/env".into(), title: "Spring Boot Actuator /env público", severity: Severity::High,
            matches: |b| { let t = text(b); t.contains("propertysources") || t.contains("activeprofiles") }, impact: debug, fix: debug_fix },
        Exposure { slug: "actuator", path: "/actuator".into(), title: "Spring Boot Actuator público", severity: Severity::Medium,
            matches: |b| { let t = text(b); t.contains("\"_links\"") && t.contains("actuator") }, impact: debug, fix: debug_fix },
        Exposure { slug: "pprof", path: "/debug/pprof/".into(), title: "Profiler Go (pprof) público", severity: Severity::Medium,
            matches: |b| { let t = text(b); t.contains("pprof") && t.contains("goroutine") }, impact: debug, fix: debug_fix },
        Exposure { slug: "elmah", path: "/elmah.axd".into(), title: "Log de erros ELMAH público", severity: Severity::Medium,
            matches: |b| text(b).contains("error log for"), impact: debug, fix: debug_fix },
        Exposure { slug: "symfony-profiler", path: "/_profiler/".into(), title: "Symfony Profiler público", severity: Severity::Medium,
            matches: |b| text(b).contains("symfony profiler"), impact: debug, fix: debug_fix },
        Exposure { slug: "telescope", path: "/telescope/requests".into(), title: "Laravel Telescope público", severity: Severity::Medium,
            matches: |b| text(b).contains("laravel telescope"), impact: debug, fix: debug_fix },
        Exposure { slug: "swagger", path: "/swagger.json".into(), title: "Especificação da API publicada", severity: Severity::Info,
            matches: |b| { let t = text(b); !is_html(b) && (t.contains("\"swagger\"") || t.contains("\"openapi\"")) },
            impact: "A especificação lista todos os endpoints e parâmetros. É intencional em APIs públicas, mas revela superfície interna em APIs privadas.",
            fix: "Confirme se a documentação deveria ser pública; se não, proteja por autenticação." },
        Exposure { slug: "openapi", path: "/openapi.json".into(), title: "Especificação da API publicada", severity: Severity::Info,
            matches: |b| { let t = text(b); !is_html(b) && (t.contains("\"swagger\"") || t.contains("\"openapi\"")) },
            impact: "A especificação lista todos os endpoints e parâmetros. É intencional em APIs públicas, mas revela superfície interna em APIs privadas.",
            fix: "Confirme se a documentação deveria ser pública; se não, proteja por autenticação." },
        Exposure { slug: "crossdomain", path: "/crossdomain.xml".into(), title: "crossdomain.xml permite qualquer domínio", severity: Severity::Low,
            matches: |b| { let t = text(b); t.contains("allow-access-from") && t.contains("domain=\"*\"") },
            impact: "Clientes legados (Flash, Silverlight, alguns PDFs) de qualquer site podem ler respostas autenticadas.",
            fix: "Remova o arquivo ou limite os domínios permitidos." },
        // Credenciais e chaves
        Exposure { slug: "aws-credentials", path: "/.aws/credentials".into(), title: "Credenciais da AWS expostas", severity: Severity::High,
            matches: |b| !is_html(b) && text(b).contains("aws_access_key_id"), impact: secret, fix: secret_fix },
        Exposure { slug: "npmrc", path: "/.npmrc".into(), title: "Token do npm exposto (.npmrc)", severity: Severity::High,
            matches: |b| !is_html(b) && text(b).contains("_authtoken"), impact: secret, fix: secret_fix },
        Exposure { slug: "git-credentials", path: "/.git-credentials".into(), title: "Credenciais do Git expostas", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.lines().any(|l| (l.starts_with("https://") || l.starts_with("http://")) && l.contains('@') && l.matches(':').count() >= 2) },
            impact: secret, fix: secret_fix },
        Exposure { slug: "ssh-key", path: "/id_rsa".into(), title: "Chave privada SSH exposta", severity: Severity::High,
            matches: |b| { let t = text(b); t.contains("-----begin") && t.contains("private key-----") }, impact: secret, fix: secret_fix },
        Exposure { slug: "rails-master-key", path: "/config/master.key".into(), title: "Chave mestra do Rails exposta (master.key)", severity: Severity::High,
            matches: |b| { let t = String::from_utf8_lossy(b); let t = t.trim(); t.len() == 32 && t.bytes().all(|c| c.is_ascii_hexdigit()) },
            impact: "A master.key decifra o credentials.yml.enc do Rails, onde ficam senhas de banco, chaves de API e o secret_key_base que assina as sessões.",
            fix: secret_fix },
        Exposure { slug: "rails-database", path: "/config/database.yml".into(), title: "database.yml com credenciais de banco acessível", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("adapter:") && t.contains("password:") }, impact: secret, fix: secret_fix },
        Exposure { slug: "sftp-config-sublime", path: "/sftp-config.json".into(), title: "Configuração de SFTP com credenciais exposta", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"host\"") && (t.contains("\"password\"") || t.contains("\"ssh_key_file\"")) && (t.contains("\"remote_path\"") || t.contains("\"type\"")) },
            impact: secret, fix: secret_fix },
        Exposure { slug: "sftp-config", path: "/.vscode/sftp.json".into(), title: "Configuração de SFTP com credenciais exposta", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"host\"") && (t.contains("\"password\"") || t.contains("\"privatekeypath\"") || t.contains("\"passphrase\"")) },
            impact: secret, fix: secret_fix },
        Exposure { slug: "config-php-backup", path: "/config.php.bak".into(), title: "Backup de configuração PHP acessível", severity: Severity::High,
            matches: |b| !is_html(b) && text(b).trim_start().starts_with("<?php"), impact: backup, fix: backup_fix },
        Exposure { slug: "web-inf", path: "/WEB-INF/web.xml".into(), title: "Descritor WEB-INF/web.xml acessível", severity: Severity::High,
            matches: |b| text(b).contains("<web-app"),
            impact: "A pasta WEB-INF guarda configuração, classes e bibliotecas da aplicação Java; o acesso direto indica que o código e os segredos podem ser baixados.",
            fix: "Corrija a configuração do servidor/proxy para nunca servir WEB-INF e META-INF." },
        Exposure { slug: "web-config", path: "/web.config".into(), title: "Arquivo web.config acessível", severity: Severity::Medium,
            matches: |b| !is_html(b) && text(b).contains("<configuration"),
            impact: "O web.config pode conter strings de conexão, chaves de máquina e regras internas da aplicação.",
            fix: "Bloqueie o download de arquivos de configuração no servidor e mova segredos para um cofre." },
        Exposure { slug: "docker-compose", path: "/docker-compose.yml".into(), title: "docker-compose.yml acessível", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("services:") && (t.contains("image:") || t.contains("build:")) },
            impact: "Revela a arquitetura, portas internas e, com frequência, senhas definidas em variáveis de ambiente.",
            fix: "Não publique arquivos de infraestrutura na raiz servida e troque as senhas que constavam nele." },
        Exposure { slug: "package-json", path: "/package.json".into(), title: "Manifesto de dependências acessível", severity: Severity::Low,
            matches: |b| !is_html(b) && text(b).contains("\"dependencies\""),
            impact: "Lista as dependências e versões exatas do projeto, o que facilita procurar falhas públicas aplicáveis.",
            fix: "Sirva apenas a pasta de build; não publique a raiz do projeto." },
        Exposure { slug: "package-lock", path: "/package-lock.json".into(), title: "Lockfile do npm acessível", severity: Severity::Low,
            matches: |b| !is_html(b) && text(b).contains("\"lockfileversion\""),
            impact: "Lista as dependências e versões exatas do projeto, o que facilita procurar falhas públicas aplicáveis.",
            fix: "Sirva apenas a pasta de build; não publique a raiz do projeto." },
        Exposure { slug: "yarn-lock", path: "/yarn.lock".into(), title: "Lockfile do Yarn acessível", severity: Severity::Low,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("# yarn lockfile v1") || (t.contains("__metadata:") && t.contains("resolution:")) },
            impact: "Lista as dependências e versões exatas do projeto, o que facilita procurar falhas públicas aplicáveis.",
            fix: "Sirva apenas a pasta de build; não publique a raiz do projeto." },
        Exposure { slug: "composer-lock", path: "/composer.lock".into(), title: "Lockfile do Composer acessível", severity: Severity::Low,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"content-hash\"") && t.contains("\"packages\"") },
            impact: "Lista as dependências e versões exatas do projeto, o que facilita procurar falhas públicas aplicáveis.",
            fix: "Sirva apenas a pasta de build; não publique a raiz do projeto." },
        Exposure { slug: "hg", path: "/.hg/requires".into(), title: "Repositório Mercurial exposto", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("revlogv1") || t.contains("fncache") || t.contains("dotencode") }, impact: git, fix: git_fix },
        // Logs e diagnóstico
        Exposure { slug: "laravel-log", path: "/storage/logs/laravel.log".into(), title: "Log do Laravel acessível", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("local.error") || t.contains("production.error") || t.contains("[stacktrace]") },
            impact: "Logs de aplicação guardam rastros de pilha, consultas SQL, e-mails, tokens e dados de usuários.",
            fix: "Bloqueie o acesso à pasta storage e sirva somente a pasta public." },
        Exposure { slug: "npm-debug-log", path: "/npm-debug.log".into(), title: "Log de erro do npm acessível", severity: Severity::Low,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("verbose cli") || t.contains("npm err!") },
            impact: "O log mostra caminhos da máquina de build, versões e às vezes variáveis de ambiente e endereços de registro com token.",
            fix: "Apague o arquivo e configure o servidor para gravar logs fora da pasta pública; bloqueie o acesso a arquivos .log." },
        Exposure { slug: "yarn-error-log", path: "/yarn-error.log".into(), title: "Log de erro do Yarn acessível", severity: Severity::Low,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("yarn version:") && t.contains("node version:") },
            impact: "O log mostra caminhos da máquina de build, versões e às vezes variáveis de ambiente e endereços de registro com token.",
            fix: "Apague o arquivo e configure o servidor para gravar logs fora da pasta pública; bloqueie o acesso a arquivos .log." },
        Exposure { slug: "php-error-log", path: "/error_log".into(), title: "Log de erros do PHP acessível", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("php warning:") || t.contains("php fatal error:") || t.contains("php parse error:") || t.contains("php notice:") },
            impact: "O log revela caminhos do servidor, consultas e erros que ajudam a montar um ataque, e às vezes dados de usuários.",
            fix: "Apague o arquivo e configure o servidor para gravar logs fora da pasta pública; bloqueie o acesso a arquivos .log." },
        Exposure { slug: "debug-log", path: "/debug.log".into(), title: "Log de depuração acessível", severity: Severity::Low,
            matches: |b| !is_html(b) && { let t = text(b); t.lines().count() >= 3 && (t.contains("php warning") || t.contains("php notice") || t.contains("traceback (most recent call last)") || t.contains("stack trace:") || t.contains("[debug]")) },
            impact: "Logs de depuração guardam rastros de pilha, caminhos do servidor e às vezes tokens e dados de usuários.",
            fix: "Apague o arquivo e configure o servidor para gravar logs fora da pasta pública; bloqueie o acesso a arquivos .log." },
        Exposure { slug: "wp-debug-log", path: "/wp-content/debug.log".into(), title: "Log de depuração do WordPress acessível", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("php notice") || t.contains("php warning") || t.contains("php fatal error") },
            impact: "O log revela caminhos do servidor, plugins instalados e erros que ajudam a montar um ataque.",
            fix: "Desative WP_DEBUG_LOG em produção, apague o arquivo e bloqueie o acesso a arquivos .log." },
        Exposure { slug: "server-info", path: "/server-info".into(), title: "Apache server-info público", severity: Severity::Medium,
            matches: |b| text(b).contains("apache server information"), impact: debug, fix: debug_fix },
        Exposure { slug: "trace-axd", path: "/trace.axd".into(), title: "Rastreamento do ASP.NET (trace.axd) público", severity: Severity::Medium,
            matches: |b| { let t = text(b); t.contains("application trace") && t.contains("requests to this application") }, impact: debug, fix: debug_fix },
        Exposure { slug: "actuator-heapdump", path: "/actuator/heapdump".into(), title: "Dump de memória do Spring Boot acessível", severity: Severity::High,
            matches: |b| b.starts_with(b"JAVA PROFILE"),
            impact: "O dump de memória contém senhas, tokens de sessão e dados de usuários em texto claro.",
            fix: debug_fix },
        // Painéis administrativos
        Exposure { slug: "admin-phpmyadmin", path: "/phpmyadmin/".into(), title: "phpMyAdmin acessível pela internet", severity: Severity::Medium,
            matches: |b| { let t = text(b); t.contains("phpmyadmin") && (t.contains("pma_username") || t.contains("<title>phpmyadmin")) }, impact: admin, fix: admin_fix },
        Exposure { slug: "admin-adminer", path: "/adminer.php".into(), title: "Adminer acessível pela internet", severity: Severity::Medium,
            matches: |b| { let t = text(b); t.contains("adminer") && t.contains("auth[") }, impact: admin, fix: admin_fix },
        Exposure { slug: "admin-wp-login", path: "/wp-login.php".into(), title: "Tela de login do WordPress exposta", severity: Severity::Info,
            matches: |b| { let t = text(b); t.contains("wp-submit") || t.contains("user_login") },
            impact: "A tela de login pública permite tentativas de adivinhação de senha e enumeração de usuários.",
            fix: "Ative autenticação em dois fatores e limite de tentativas; se possível, restrinja o acesso por IP." },
        // Variantes de .env (frameworks geram vários; todos costumam ter segredos reais)
        Exposure { slug: "env-local", path: "/.env.local".into(), title: "Arquivo .env.local exposto", severity: Severity::High, matches: env_file, impact: secret, fix: secret_fix },
        Exposure { slug: "env-production", path: "/.env.production".into(), title: "Arquivo .env.production exposto", severity: Severity::High, matches: env_file, impact: secret, fix: secret_fix },
        Exposure { slug: "env-development", path: "/.env.development".into(), title: "Arquivo .env.development exposto", severity: Severity::High, matches: env_file, impact: secret, fix: secret_fix },
        Exposure { slug: "env-staging", path: "/.env.staging".into(), title: "Arquivo .env.staging exposto", severity: Severity::High, matches: env_file, impact: secret, fix: secret_fix },
        Exposure { slug: "env-old", path: "/.env.old".into(), title: "Cópia antiga do .env exposta", severity: Severity::High, matches: env_file, impact: backup, fix: backup_fix },
        Exposure { slug: "env-save", path: "/.env.save".into(), title: "Cópia do .env salva pelo editor exposta", severity: Severity::High, matches: env_file, impact: backup, fix: backup_fix },
        Exposure { slug: "env-tilde", path: "/.env~".into(), title: "Cópia de backup do .env (~) exposta", severity: Severity::High, matches: env_file, impact: backup, fix: backup_fix },
        // Configuração com credenciais
        Exposure { slug: "appsettings", path: "/appsettings.json".into(), title: "appsettings.json com strings de conexão acessível", severity: Severity::High,
            matches: |b| !is_html(b) && text(b).contains("\"connectionstrings\""), impact: secret, fix: secret_fix },
        Exposure { slug: "appsettings-production", path: "/appsettings.Production.json".into(), title: "appsettings.Production.json com strings de conexão acessível", severity: Severity::High,
            matches: |b| !is_html(b) && text(b).contains("\"connectionstrings\""), impact: secret, fix: secret_fix },
        Exposure { slug: "spring-application-yml", path: "/application.yml".into(), title: "application.yml do Spring com credenciais acessível", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("datasource:") && t.contains("password") }, impact: secret, fix: secret_fix },
        Exposure { slug: "spring-application-properties", path: "/application.properties".into(), title: "application.properties do Spring com credenciais acessível", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("spring.datasource") && t.contains("password") }, impact: secret, fix: secret_fix },
        Exposure { slug: "terraform-state", path: "/terraform.tfstate".into(), title: "Estado do Terraform acessível", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"terraform_version\"") && t.contains("\"resources\"") },
            impact: "O tfstate guarda a infraestrutura inteira em texto claro, inclusive senhas de banco, chaves e tokens gerados pelo Terraform.",
            fix: "Remova o arquivo da raiz pública, use um backend remoto com criptografia e acesso restrito e rotacione os segredos que ele continha." },
        Exposure { slug: "gcp-service-account", path: "/serviceAccountKey.json".into(), title: "Chave de conta de serviço do Google exposta", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"service_account\"") && t.contains("\"private_key\"") }, impact: secret, fix: secret_fix },
        Exposure { slug: "kubeconfig", path: "/.kube/config".into(), title: "kubeconfig com acesso ao cluster exposto", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("clusters:") && t.contains("users:") && (t.contains("token:") || t.contains("client-key-data") || t.contains("client-certificate-data")) },
            impact: "Dá acesso administrativo ao cluster Kubernetes: ler segredos, executar contêineres e mudar a infraestrutura.",
            fix: "Remova o arquivo, revogue o token ou certificado do usuário e audite o cluster." },
        Exposure { slug: "gitignore", path: "/.gitignore".into(), title: "Arquivo .gitignore público", severity: Severity::Info,
            matches: |b| !is_html(b) && { let t = text(b); !t.contains('<') && (t.contains("node_modules") || t.contains(".env") || t.contains("*.log") || t.contains("vendor/")) },
            impact: "Lista nomes de arquivos sensíveis do projeto (.env, chaves, bancos locais) e indica que a raiz do repositório está sendo servida.",
            fix: "Sirva apenas a pasta de build e bloqueie arquivos ocultos no servidor." },
        // Backups e bancos
        Exposure { slug: "backup-www-zip", path: "/www.zip".into(), title: "Backup compactado acessível", severity: Severity::High, matches: zip, impact: backup, fix: backup_fix },
        Exposure { slug: "backup-site-zip", path: "/site.zip".into(), title: "Backup compactado acessível", severity: Severity::High, matches: zip, impact: backup, fix: backup_fix },
        Exposure { slug: "backup-sql-gz", path: "/backup.sql.gz".into(), title: "Dump de banco compactado acessível", severity: Severity::High, matches: gzip, impact: backup, fix: backup_fix },
        Exposure { slug: "sqlite-database", path: "/database.sqlite".into(), title: "Banco SQLite acessível", severity: Severity::High, matches: sqlite, impact: backup, fix: backup_fix },
        Exposure { slug: "sqlite-db-sqlite3", path: "/db.sqlite3".into(), title: "Banco SQLite acessível", severity: Severity::High, matches: sqlite, impact: backup, fix: backup_fix },
        Exposure { slug: "sqlite-data-db", path: "/data.db".into(), title: "Banco SQLite acessível", severity: Severity::High, matches: sqlite, impact: backup, fix: backup_fix },
        // Diagnóstico e APIs
        Exposure { slug: "api-docs-v2", path: "/v2/api-docs".into(), title: "Especificação da API publicada", severity: Severity::Info, matches: api_spec,
            impact: "A especificação lista todos os endpoints e parâmetros. É intencional em APIs públicas, mas revela superfície interna em APIs privadas.",
            fix: "Confirme se a documentação deveria ser pública; se não, proteja por autenticação." },
        Exposure { slug: "api-docs-v3", path: "/v3/api-docs".into(), title: "Especificação da API publicada", severity: Severity::Info, matches: api_spec,
            impact: "A especificação lista todos os endpoints e parâmetros. É intencional em APIs públicas, mas revela superfície interna em APIs privadas.",
            fix: "Confirme se a documentação deveria ser pública; se não, proteja por autenticação." },
        Exposure { slug: "swagger-ui", path: "/swagger-ui/index.html".into(), title: "Swagger UI publicado", severity: Severity::Info,
            matches: |b| { let t = text(b); t.contains("swagger-ui") && t.contains("<title>swagger ui") },
            impact: "A interface lista e permite chamar os endpoints da API direto do navegador.",
            fix: "Confirme se a documentação deveria ser pública; se não, proteja por autenticação." },
        Exposure { slug: "swagger-aspnet", path: "/swagger/v1/swagger.json".into(), title: "Especificação da API publicada", severity: Severity::Info, matches: api_spec,
            impact: "A especificação lista todos os endpoints e parâmetros. É intencional em APIs públicas, mas revela superfície interna em APIs privadas.",
            fix: "Confirme se a documentação deveria ser pública; se não, proteja por autenticação." },
        Exposure { slug: "api-docs", path: "/api-docs".into(), title: "Especificação da API publicada", severity: Severity::Info, matches: api_spec,
            impact: "A especificação lista todos os endpoints e parâmetros. É intencional em APIs públicas, mas revela superfície interna em APIs privadas.",
            fix: "Confirme se a documentação deveria ser pública; se não, proteja por autenticação." },
        Exposure { slug: "swagger-api", path: "/api/swagger.json".into(), title: "Especificação da API publicada", severity: Severity::Info, matches: api_spec,
            impact: "A especificação lista todos os endpoints e parâmetros. É intencional em APIs públicas, mas revela superfície interna em APIs privadas.",
            fix: "Confirme se a documentação deveria ser pública; se não, proteja por autenticação." },
        Exposure { slug: "graphiql", path: "/graphiql".into(), title: "GraphiQL (IDE do GraphQL) público", severity: Severity::Low,
            matches: |b| { let t = text(b); t.contains("graphiql") && (t.contains("<title>graphiql") || t.contains("graphiql.min.js") || t.contains("graphiql.min.css") || t.contains("graphiql.css")) },
            impact: "A IDE permite montar e enviar consultas à API GraphQL direto do navegador e costuma vir junto com a introspecção do esquema.",
            fix: "Desative a IDE em produção ou exija autenticação para ela." },
        Exposure { slug: "prometheus-metrics", path: "/metrics".into(), title: "Métricas Prometheus públicas", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("# help ") && t.contains("# type ") }, impact: debug, fix: debug_fix },
        Exposure { slug: "go-expvar", path: "/debug/vars".into(), title: "Variáveis de depuração do Go (expvar) públicas", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"cmdline\"") && t.contains("\"memstats\"") }, impact: debug, fix: debug_fix },
        Exposure { slug: "actuator-mappings", path: "/actuator/mappings".into(), title: "Spring Boot Actuator /mappings público", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"contexts\"") && t.contains("\"mappings\"") }, impact: debug, fix: debug_fix },
        Exposure { slug: "actuator-configprops", path: "/actuator/configprops".into(), title: "Spring Boot Actuator /configprops público", severity: Severity::High,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"contexts\"") && t.contains("\"beans\"") && t.contains("\"prefix\"") }, impact: debug, fix: debug_fix },
        Exposure { slug: "laravel-ignition", path: "/_ignition/health-check".into(), title: "Laravel Ignition com execução de comandos habilitada", severity: Severity::High,
            matches: |b| !is_html(b) && text(b).replace(' ', "").contains("\"can_execute_commands\":true"),
            impact: "Versões vulneráveis do Ignition permitem executar código no servidor (CVE-2021-3129) com o modo de depuração ligado.",
            fix: "Desligue APP_DEBUG em produção e atualize facade/ignition; remova a rota _ignition do ambiente público." },
        Exposure { slug: "laravel-horizon", path: "/horizon/api/stats".into(), title: "Painel Laravel Horizon público", severity: Severity::Medium,
            matches: |b| !is_html(b) && { let t = text(b); t.contains("\"jobsperminute\"") || t.contains("\"recentjobs\"") }, impact: debug, fix: debug_fix },
        Exposure { slug: "wp-users", path: "/wp-json/wp/v2/users".into(), title: "Usuários do WordPress listados pela API", severity: Severity::Low,
            matches: |b| !is_html(b) && { let t = text(b); t.trim_start().starts_with('[') && t.contains("\"slug\"") && t.contains("/author/") },
            impact: "Nomes de login dos autores ficam públicos, o que facilita ataques de adivinhação de senha.",
            fix: "Restrinja o endpoint /wp/v2/users a usuários autenticados (plugin de segurança ou filtro rest_endpoints)." },
        Exposure { slug: "wp-xmlrpc", path: "/xmlrpc.php".into(), title: "XML-RPC do WordPress habilitado", severity: Severity::Low,
            matches: |b| text(b).contains("xml-rpc server accepts post requests only"),
            impact: "O XML-RPC permite testar centenas de senhas em um único pedido (system.multicall) e é usado em ataques de amplificação.",
            fix: "Desative o XML-RPC se não usa aplicativos/Jetpack, ou bloqueie /xmlrpc.php no servidor." },
    ]
}

/// Backups com o nome do próprio site (`meusite.com.br.zip`, `meusite.zip`), comuns em
/// hospedagens que geram cópias na raiz. Hosts que são IP não geram candidatos.
pub fn host_backups(host: &str) -> Vec<Exposure> {
    let host = host.trim_start_matches("www.").to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok()
        || host.starts_with('[')
        || host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return vec![];
    }
    let backup = "Backups costumam conter código, senhas e dados de usuários; o download é direto e sem autenticação.";
    let backup_fix = "Remova o arquivo da raiz pública, guarde backups fora do diretório servido e troque as credenciais contidas nele.";
    let mut out = vec![Exposure {
        slug: "backup-host-zip",
        path: format!("/{host}.zip").into(),
        title: "Backup compactado com o nome do site acessível",
        severity: Severity::High,
        matches: zip,
        impact: backup,
        fix: backup_fix,
    }];
    if let Some(label) = host
        .split('.')
        .next()
        .filter(|l| *l != host && l.len() >= 3)
    {
        out.push(Exposure {
            slug: "backup-host-label-zip",
            path: format!("/{label}.zip").into(),
            title: "Backup compactado com o nome do site acessível",
            severity: Severity::High,
            matches: zip,
            impact: backup,
            fix: backup_fix,
        });
    }
    out
}

pub(crate) struct BodyRead {
    pub bytes: Vec<u8>,
    pub complete: bool,
}

pub(crate) async fn read_limited(
    mut response: Response,
    limit: usize,
    cancel: &CancellationToken,
) -> Result<BodyRead, String> {
    let mut out = Vec::new();
    loop {
        let next = tokio::select! { biased;
            _=cancel.cancelled()=>return Err("cancelled".into()),
            next=response.chunk()=>next.map_err(|_| "Leitura HTTP interrompida; cobertura inconclusiva.")?
        };
        match next {
            Some(chunk) => {
                let take = chunk.len().min(limit - out.len());
                out.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    return Ok(BodyRead {
                        bytes: out,
                        complete: false,
                    });
                }
            }
            None => {
                return Ok(BodyRead {
                    bytes: out,
                    complete: true,
                })
            }
        }
    }
}

pub(crate) async fn read_for_check(
    scan: &mut Scan,
    id: &str,
    target: &Url,
    response: Response,
    limit: usize,
    cancel: &CancellationToken,
) -> Result<Option<BodyRead>, String> {
    match read_limited(response, limit, cancel).await {
        Ok(body) => Ok(Some(body)),
        Err(error) if error == "cancelled" => Err(error),
        Err(_) => {
            scan.checks.push(check(
                id,
                target,
                CheckStatus::Error,
                "Leitura HTTP incompleta; nenhuma ausência de problemas pode ser inferida.",
                None,
            ));
            Ok(None)
        }
    }
}

/// URL de um caminho de sonda dentro do prefixo autorizado (`/app` + `/.env` → `/app/.env`).
pub(crate) fn scoped(base: &Url, config: &ScanConfig, path: &str) -> Option<Url> {
    let prefix = config.path_prefix.trim_end_matches('/');
    base.join(&format!("{prefix}{path}")).ok()
}

pub(crate) fn check(
    id: &str,
    resource: &Url,
    status: CheckStatus,
    reason: &str,
    finding: Option<Finding>,
) -> CheckResult {
    CheckResult {
        detector_id: id.into(),
        detector_version: if id == "page.bundle-secret" || id.starts_with("active.cors-") {
            "1.0.1"
        } else {
            "1.0.0"
        }
        .into(),
        resource: resource.to_string(),
        status,
        reason: reason.into(),
        findings: finding.into_iter().collect(),
        not_applicable: false,
    }
}

/// Verificação omitida por desenho (política de segurança ou escopo), não por limite da
/// execução: não deixa a cobertura parcial.
pub(crate) fn omitted(id: &str, resource: &Url, reason: &str) -> CheckResult {
    CheckResult {
        not_applicable: true,
        ..check(id, resource, CheckStatus::NotRun, reason, None)
    }
}

/// Envia um pedido dentro do escopo e do orçamento. `Ok(None)` = não executado (motivo no check).
pub(crate) async fn send(
    scan: &mut Scan,
    client: &Client,
    cancel: &CancellationToken,
    id: &str,
    method: Method,
    target: &Url,
    origin: Option<&str>,
) -> Result<Option<Response>, String> {
    send_scoped(scan, client, cancel, id, method, target, target, origin).await
}

/// Como `send`, mas o escopo é conferido em `scope` (a mesma URL sem a query de teste). Os
/// testes que mudam parâmetros (redirecionamento aberto, injeção) usam: a política recusa
/// parâmetros em qualquer outra URL.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_scoped(
    scan: &mut Scan,
    client: &Client,
    cancel: &CancellationToken,
    id: &str,
    method: Method,
    target: &Url,
    scope: &Url,
    origin: Option<&str>,
) -> Result<Option<Response>, String> {
    let mut request = client.request(method, target.clone());
    if let Some(origin) = origin {
        request = request.header("Origin", origin);
    }
    dispatch(scan, cancel, id, scope, request).await
}

/// Único ponto de saída das requisições ao site: confere escopo e orçamento, respeita o
/// ritmo (`throttle`), envia e registra um eventual 429. Falha de rede vira verificação
/// inconclusiva, nunca "sem achado".
pub(crate) async fn dispatch(
    scan: &mut Scan,
    cancel: &CancellationToken,
    id: &str,
    scope: &Url,
    request: reqwest::RequestBuilder,
) -> Result<Option<Response>, String> {
    if cancel.is_cancelled() {
        return Err("cancelled".into());
    }
    if scan.config.check_url(scope).is_err() {
        scan.checks.push(check(
            id,
            scope,
            CheckStatus::NotRun,
            "Caminho fora do prefixo autorizado.",
            None,
        ));
        return Ok(None);
    }
    if scan.request_count >= scan.config.max_requests {
        scan.checks.push(check(
            id,
            scope,
            CheckStatus::NotRun,
            "Orçamento de requisições esgotado.",
            None,
        ));
        return Ok(None);
    }
    crate::throttle::wait_turn(scan, cancel).await?;
    scan.add_requests(1);
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err("cancelled".into()),
        r = request.send() => r,
    };
    match result {
        Ok(response) => {
            crate::throttle::record(scan, response.status().as_u16(), response.headers());
            Ok(Some(response))
        }
        Err(_) => {
            scan.checks.push(check(
                id,
                scope,
                CheckStatus::Error,
                "Falha de rede ou timeout; resultado inconclusivo.",
                None,
            ));
            Ok(None)
        }
    }
}

fn exposure_finding(id: &str, target: &Url, e: &Exposure) -> Finding {
    let mut f = Finding::at(
        id,
        target.as_str(),
        e.title,
        e.severity.clone(),
        &format!("GET {} respondeu 200 e o conteúdo corresponde à assinatura esperada. Um trecho do conteúdo exposto está anexado para você conferir e avisar o responsável.", target.path()),
        e.impact,
        e.fix,
        if e.severity == Severity::Info { A05_REF } else { WSTG_REF },
    );
    f.confidence = scanner_core::Confidence::Confirmed;
    f.classification = "exposure".into();
    f
}

/// Concorrência da fase de descoberta: pequena e limitada, para acelerar sem sobrecarregar
/// o alvo. Só GETs de leitura em caminhos estáticos passam por aqui.
const DISCOVERY_CONCURRENCY: usize = 4;
/// Intervalo mínimo entre o início de dois pedidos do catálogo.
const DISCOVERY_SPACING: Duration = Duration::from_millis(50);
async fn pause(cancel: &CancellationToken, duration: Duration) -> Result<(), String> {
    tokio::select! { biased;
        _ = cancel.cancelled() => Err("cancelled".into()),
        _ = tokio::time::sleep(duration) => Ok(()),
    }
}

enum Fetched {
    Done {
        status: u16,
        away: bool,
        body: BodyRead,
        /// Pausa pedida pelo servidor numa resposta 429.
        slow_down: Option<Duration>,
    },
    Error,
}

/// Busca os caminhos planejados com no máximo `DISCOVERY_CONCURRENCY` conexões ao mesmo tempo,
/// em janela deslizante: assim que um pedido termina o próximo começa (em lotes fixos, um
/// caminho lento segurava os outros três). Cada início respeita `DISCOVERY_SPACING`. Na primeira
/// resposta 429 a busca espera o `Retry-After` (até 10 s) e passa a um pedido por vez.
/// Preserva a ordem de `planned` no resultado e não toca no `Scan` (os resultados são
/// aplicados depois); o `bool` indica que o alvo pediu para desacelerar.
async fn fetch_concurrent(
    client: &Client,
    cancel: &CancellationToken,
    planned: &[(usize, Url)],
) -> Result<(Vec<Fetched>, bool), String> {
    let mut out: Vec<Option<Fetched>> = (0..planned.len()).map(|_| None).collect();
    let mut queue = planned.iter().map(|(_, url)| url.clone()).enumerate();
    let mut set = tokio::task::JoinSet::new();
    let spawn = |set: &mut tokio::task::JoinSet<_>, idx: usize, url: Url| {
        let client = client.clone();
        let cancel = cancel.clone();
        set.spawn(async move {
            let sent = tokio::select! { biased;
                _ = cancel.cancelled() => return (idx, None),
                r = client.get(url.clone()).send() => r,
            };
            let fetched = match sent {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let away = redirects_away(&url, response.headers());
                    let slow_down =
                        (status == 429).then(|| crate::throttle::retry_after(response.headers()));
                    match read_limited(response, BODY_LIMIT, &cancel).await {
                        Ok(body) => Fetched::Done {
                            status,
                            away,
                            body,
                            slow_down,
                        },
                        Err(_) => Fetched::Error,
                    }
                }
                Err(_) => Fetched::Error,
            };
            (idx, Some(fetched))
        });
    };
    let mut throttled = false;
    for (started, (idx, url)) in queue.by_ref().take(DISCOVERY_CONCURRENCY).enumerate() {
        if started > 0 {
            pause(cancel, DISCOVERY_SPACING).await?;
        }
        spawn(&mut set, idx, url);
    }
    while let Some(joined) = set.join_next().await {
        if let Ok((idx, result)) = joined {
            match result {
                Some(f) => {
                    if let Fetched::Done {
                        slow_down: Some(wait),
                        ..
                    } = &f
                    {
                        if !throttled {
                            throttled = true;
                            pause(cancel, *wait).await?;
                        }
                    }
                    out[idx] = Some(f);
                }
                None => return Err("cancelled".into()),
            }
        }
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        let limit = if throttled { 1 } else { DISCOVERY_CONCURRENCY };
        while set.len() < limit {
            let Some((idx, url)) = queue.next() else {
                break;
            };
            pause(cancel, DISCOVERY_SPACING).await?;
            spawn(&mut set, idx, url);
        }
    }
    Ok((
        out.into_iter()
            .map(|o| o.unwrap_or(Fetched::Error))
            .collect(),
        throttled,
    ))
}

/// Requisições dos testes ativos: duas reflexões de CORS, OPTIONS, TRACE e a introspecção
/// GraphQL em dois caminhos.
const ACTIVE_REQUESTS: usize = 10;

/// Caminhos onde a introspecção GraphQL é testada (dentro do prefixo autorizado).
const GRAPHQL_PATHS: [&str; 2] = ["/graphql", "/api/graphql"];
/// Consulta mínima: só o nome do tipo raiz. Não lê dados nem lista o esquema inteiro.
const INTROSPECTION_QUERY: &str = r#"{"query":"{__schema{queryType{name}}}"}"#;

/// Requisições das sondas que rodam depois do catálogo, reservadas antes de planejá-lo:
/// listagens de diretório, bundles e source maps (até 3 scripts cada), security.txt,
/// robots.txt e sitemap.xml, e os testes ativos se foram autorizados. A página de erro roda
/// antes do catálogo (serve de linha de base de soft-404) e já foi contada.
fn follow_up_requests(scripts: usize, active: bool) -> usize {
    probes::LISTING_DIRECTORIES.len()
        + 2 * bundle_reservation(scripts)
        + LATE_REQUESTS
        + if active { ACTIVE_REQUESTS } else { 0 }
}

/// security.txt, robots.txt e sitemap.xml, depois dos bundles.
const LATE_REQUESTS: usize = 3;
/// Chunks que costumam aparecer além dos scripts da página (SPAs dividem o código).
const EXPECTED_CHUNKS: usize = 6;

/// Bundles reservados antes do catálogo: os scripts da página e alguns chunks.
fn bundle_reservation(scripts: usize) -> usize {
    if scripts == 0 {
        0
    } else {
        (scripts + EXPECTED_CHUNKS).min(probes::MAX_BUNDLES)
    }
}

/// Ordem de corte do catálogo quando falta orçamento: alta primeiro.
fn severity_rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Critical | Severity::High => 0,
        Severity::Medium => 1,
        Severity::Low => 2,
        Severity::Info => 3,
        Severity::Unrated => 4,
    }
}

pub(crate) async fn exposures(
    scan: &mut Scan,
    base: &Url,
    client: &Client,
    scripts: &[Url],
    hints: &mut crate::backends::Hints,
    cancel: &CancellationToken,
    progress: &(impl Fn(&Scan) + Send + Sync),
) -> Result<(), String> {
    scan.log(
        "discovery.start",
        "Busca por arquivos e painéis expostos iniciada (lista fixa, poucos pedidos simultâneos, gentil com o alvo).",
        LogLevel::Info,
    );
    progress(scan);
    // Primeiro o caminho inexistente: procura página de depuração e vira linha de base para
    // descartar acertos que são só o fallback genérico do servidor (soft-404).
    let baseline = probes::error_page(scan, base, client, cancel).await?;
    let mut catalog = catalog();
    catalog.extend(host_backups(base.host_str().unwrap_or_default()));
    // Monta a fila: respeita escopo, pula o heapdump (NotRun) e reserva o orçamento das sondas
    // que vêm depois (bundles, source maps, robots/sitemap/security.txt e testes ativos). Sem a
    // reserva, um orçamento apertado era todo gasto aqui e as verificações de maior valor
    // ficavam de fora. Se faltar espaço, o catálogo é cortado da menor para a maior severidade.
    let available = scan.config.max_requests.saturating_sub(scan.request_count) as usize;
    let for_catalog = available.saturating_sub(
        follow_up_requests(scripts.len(), scan.config.active_checks)
            + crate::backends::reserved_requests(&scan.config),
    );
    let mut candidates: Vec<(usize, Url)> = vec![];
    for (i, e) in catalog.iter().enumerate() {
        let id = format!("exposure.{}", e.slug);
        let Some(target) = scoped(base, &scan.config, &e.path) else {
            continue;
        };
        if e.slug == "actuator-heapdump" {
            scan.checks.push(omitted(&id, &target,
                "GET pode gerar um dump de memória no servidor. A sonda foi omitida para evitar custo e coleta de conteúdo privado."));
            continue;
        }
        candidates.push((i, target));
    }
    let mut ranked: Vec<usize> = (0..candidates.len()).collect();
    ranked.sort_by_key(|&k| severity_rank(&catalog[candidates[k].0].severity));
    let keep: std::collections::HashSet<usize> = ranked.into_iter().take(for_catalog).collect();
    let mut planned: Vec<(usize, Url)> = vec![];
    for (k, (i, target)) in candidates.into_iter().enumerate() {
        if keep.contains(&k) {
            planned.push((i, target));
        } else {
            scan.checks.push(check(
                &format!("exposure.{}", catalog[i].slug),
                &target,
                CheckStatus::NotRun,
                if for_catalog == 0 {
                    "Orçamento de requisições esgotado."
                } else {
                    "Orçamento de requisições esgotado: caminho de menor severidade deixado de fora."
                },
                None,
            ));
        }
    }
    // Busca os caminhos planejados com concorrência limitada (gentil com o alvo).
    scan.add_requests(planned.len().min(u16::MAX as usize) as u16);
    // Respeita uma pausa pedida antes (429 na página inicial, por exemplo).
    crate::throttle::wait_turn(scan, cancel).await?;
    let (results, throttled) = fetch_concurrent(client, cancel, &planned).await?;
    let mut verbose_error_reported = false;
    if throttled {
        // As fases seguintes também passam a ir devagar.
        scan.pacing.throttled = true;
        scan.log(
            "discovery.throttled",
            "O alvo respondeu 429 (limite de taxa): a busca respeitou o Retry-After e passou a um pedido por vez. Caminhos com 429 ficam inconclusivos.",
            LogLevel::Warn,
        );
    }
    for ((cat_index, target), outcome) in planned.iter().zip(results) {
        let e = &catalog[*cat_index];
        let id = format!("exposure.{}", e.slug);
        match outcome {
            Fetched::Done {
                status, away, body, ..
            } => {
                let generic = baseline
                    .as_ref()
                    .is_some_and(|b| b.matches(status, &body.bytes));
                let exposed = status == 200 && !generic && (e.matches)(&body.bytes);
                if exposed {
                    let finding = exposure_finding(&id, target, e).with_sample(&body.bytes);
                    scan.log(
                        "discovery.exposed",
                        &format!("Exposto: {} ({})", e.path, e.title),
                        LogLevel::Warn,
                    );
                    scan.findings.push(finding.clone());
                    scan.checks.push(check(
                        &id,
                        target,
                        CheckStatus::Finding,
                        "Assinatura de conteúdo confirmada.",
                        Some(finding),
                    ));
                } else if generic && status == 200 && (e.matches)(&body.bytes) {
                    scan.checks.push(check(
                        &id,
                        target,
                        CheckStatus::Passed,
                        "Resposta igual à de um caminho inexistente (fallback genérico do servidor); o arquivo não está exposto aqui.",
                        None,
                    ));
                } else {
                    let (verdict, reason) =
                        unmatched(status, body.complete, "nenhuma assinatura observada", away);
                    scan.checks.push(check(&id, target, verdict, &reason, None));
                    // Respostas de erro (ou JSON) a caminhos comuns às vezes trazem rastro de
                    // pilha ou erro SQL. Um achado por auditoria basta para apontar o problema.
                    if !verbose_error_reported
                        && !generic
                        && (status >= 400 || !is_html(&body.bytes))
                    {
                        if let Some((what, severity)) =
                            probes::debug_signature(&String::from_utf8_lossy(&body.bytes))
                        {
                            verbose_error_reported = true;
                            let vid = "exposure.verbose-error";
                            let mut f = Finding::at(
                                vid,
                                target.as_str(),
                                "Resposta de erro revela detalhes internos",
                                severity,
                                &format!("GET {} respondeu HTTP {status} com {what}. Corpo descartado.", target.path()),
                                "Mensagens de erro detalhadas revelam consultas SQL, caminhos do servidor, versões e trechos de código, e ajudam a explorar outras falhas (como injeção de SQL).",
                                "Capture as exceções e devolva uma mensagem genérica com um identificador de erro; registre os detalhes só no log do servidor.",
                                "OWASP WSTG-ERRH-01 Tratamento de erros — https://owasp.org/www-project-web-security-testing-guide/",
                            );
                            f.confidence = scanner_core::Confidence::Confirmed;
                            f.classification = "exposure".into();
                            scan.findings.push(f.clone());
                            scan.checks.push(check(
                                vid,
                                target,
                                CheckStatus::Finding,
                                "Assinatura de erro detalhado confirmada.",
                                Some(f),
                            ));
                        }
                    }
                }
            }
            Fetched::Error => {
                scan.checks.push(check(
                    &id,
                    target,
                    CheckStatus::Error,
                    "Falha de rede ou timeout; resultado inconclusivo.",
                    None,
                ));
            }
        }
    }
    progress(scan);
    probes::directory_listings(scan, base, client, cancel).await?;
    firebase_hosting(scan, base, client, hints, cancel).await?;
    // Cada bundle pode precisar de um pedido para o source map: o teto de bundles é metade do
    // que sobrou depois de guardar as sondas finais (robots/sitemap/security.txt e ativos).
    let after = LATE_REQUESTS
        + crate::backends::reserved_requests(&scan.config)
        + if scan.config.active_checks {
            ACTIVE_REQUESTS
        } else {
            0
        };
    let left = scan.config.max_requests.saturating_sub(scan.request_count) as usize;
    let cap = (left.saturating_sub(after) / 2).min(probes::MAX_BUNDLES);
    scan.set_phase(Phase::Bundles);
    progress(scan);
    let bundles = probes::script_bundles(scan, scripts, base, cap, hints, client, cancel).await?;
    probes::source_maps(scan, &bundles, client, cancel).await?;
    progress(scan);
    security_txt(scan, base, client, cancel).await?;
    robots(scan, base, client, cancel).await?;
    sitemap(scan, base, client, cancel).await?;
    progress(scan);
    Ok(())
}

async fn security_txt(
    scan: &mut Scan,
    base: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let id = "disclosure.security-txt";
    let Ok(target) = base.join("/.well-known/security.txt") else {
        return Ok(());
    };
    let Some(response) = send(scan, client, cancel, id, Method::GET, &target, None).await? else {
        return Ok(());
    };
    let status = response.status().as_u16();
    let Some(body) = read_for_check(scan, id, &target, response, BODY_LIMIT, cancel).await? else {
        return Ok(());
    };
    let ok = status == 200 && !is_html(&body.bytes) && text(&body.bytes).contains("contact:");
    if !ok && !body.complete {
        scan.checks.push(check(
            id,
            &target,
            CheckStatus::Error,
            "security.txt acima do limite; verificação inconclusiva.",
            None,
        ));
        return Ok(());
    }
    if ok {
        scan.checks.push(check(
            id,
            &target,
            CheckStatus::Passed,
            "security.txt com campo Contact encontrado.",
            None,
        ));
    } else {
        let f = Finding::at(id, target.as_str(), "security.txt ausente", Severity::Info,
            "/.well-known/security.txt não existe ou não tem o campo Contact.",
            "Pesquisadores que encontrarem uma falha não têm um canal claro para avisar, e o problema pode ficar sem correção.",
            "Publique /.well-known/security.txt com Contact e Expires, conforme a RFC 9116.",
            "RFC 9116 — https://www.rfc-editor.org/rfc/rfc9116");
        scan.findings.push(f.clone());
        scan.checks.push(check(
            id,
            &target,
            CheckStatus::Finding,
            "Arquivo ausente ou incompleto.",
            Some(f),
        ));
    }
    Ok(())
}

/// Caminhos do robots.txt que sugerem áreas sensíveis.
pub fn sensitive_robots_paths(body: &str) -> Vec<String> {
    // "api", "test" e "dev" ficaram de fora: aparecem em quase todo robots.txt e geravam ruído.
    const WORDS: [&str; 9] = [
        "admin", "backup", "private", "secret", "config", "internal", "staging", "login", "db",
    ];
    let mut out: Vec<String> = body
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim().eq_ignore_ascii_case("disallow")).then(|| v.trim().to_string())
        })
        .filter(|p| p.starts_with('/') && p.len() > 1)
        .filter(|p| {
            let p = p.to_ascii_lowercase();
            WORDS.iter().any(|w| {
                p.split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|seg| seg == *w)
            })
        })
        .map(|p| clean(&p, 80))
        .collect();
    out.sort();
    out.dedup();
    out.truncate(10);
    out
}

/// Extrai caminhos da mesma origem de um sitemap.xml (ou índice de sitemaps).
/// Retorna no máximo 40 caminhos distintos, ordenados.
pub fn sitemap_paths(body: &str, base: &Url) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let lower = body.to_ascii_lowercase();
    let mut from = 0;
    while let Some(start) = lower[from..].find("<loc>") {
        let s = from + start + 5;
        let Some(end) = lower[s..].find("</loc>") else {
            break;
        };
        let raw = body[s..s + end].trim();
        from = s + end + 6;
        if let Ok(url) = base.join(raw) {
            if url.origin() == base.origin() {
                let path = clean(url.path(), 120);
                if !out.contains(&path) {
                    out.push(path);
                }
            }
        }
        if out.len() >= 400 {
            break;
        }
    }
    out.sort();
    out.dedup();
    out.truncate(40);
    out
}

async fn sitemap(
    scan: &mut Scan,
    base: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let id = "disclosure.sitemap";
    let Ok(target) = base.join("/sitemap.xml") else {
        return Ok(());
    };
    let Some(response) = send(scan, client, cancel, id, Method::GET, &target, None).await? else {
        return Ok(());
    };
    let status = response.status().as_u16();
    let Some(body) = read_for_check(scan, id, &target, response, 512 * 1024, cancel).await? else {
        return Ok(());
    };
    let paths = if status == 200 && !is_html(&body.bytes) {
        sitemap_paths(&String::from_utf8_lossy(&body.bytes), base)
    } else {
        vec![]
    };
    if paths.is_empty() {
        scan.checks.push(check(
            id,
            &target,
            if body.complete {
                CheckStatus::Passed
            } else {
                CheckStatus::Error
            },
            "sitemap.xml ausente, vazio ou acima do limite de leitura.",
            None,
        ));
    } else {
        scan.log(
            "discovery.routes",
            &format!(
                "{} rota(s) pública(s) descoberta(s) no sitemap.",
                paths.len()
            ),
            LogLevel::Info,
        );
        let shown: Vec<_> = paths.iter().take(20).cloned().collect();
        let f = Finding::at(id, target.as_str(), "Rotas públicas mapeadas pelo sitemap", Severity::Info,
            &format!("{} rota(s) same-origin no sitemap.xml. Amostra: {}.", paths.len(), shown.join(", ")),
            "O sitemap revela a superfície pública da aplicação. É útil para SEO, mas também entrega aos atacantes um mapa das rotas, inclusive áreas que você talvez não quisesse divulgar.",
            "Confirme que nenhuma rota administrativa, de teste ou interna aparece no sitemap. Áreas sensíveis devem exigir autenticação, não depender de ocultação.",
            WSTG_REF);
        scan.findings.push(f.clone());
        scan.checks.push(check(
            id,
            &target,
            CheckStatus::Finding,
            "Rotas públicas enumeradas.",
            Some(f),
        ));
    }
    Ok(())
}

async fn robots(
    scan: &mut Scan,
    base: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let id = "disclosure.robots";
    let Ok(target) = base.join("/robots.txt") else {
        return Ok(());
    };
    let Some(response) = send(scan, client, cancel, id, Method::GET, &target, None).await? else {
        return Ok(());
    };
    let status = response.status().as_u16();
    let Some(body) = read_for_check(scan, id, &target, response, 64 * 1024, cancel).await? else {
        return Ok(());
    };
    let paths = if status == 200 {
        if is_html(&body.bytes) {
            vec![]
        } else {
            sensitive_robots_paths(&String::from_utf8_lossy(&body.bytes))
        }
    } else {
        vec![]
    };
    if paths.is_empty() {
        scan.checks.push(check(
            id,
            &target,
            if body.complete {
                CheckStatus::Passed
            } else {
                CheckStatus::Error
            },
            if body.complete {
                "robots.txt ausente ou sem caminhos sensíveis na resposta."
            } else {
                "robots.txt acima do limite; nenhuma ausência de caminhos sensíveis foi inferida."
            },
            None,
        ));
    } else {
        let f = Finding::at(id, target.as_str(), "robots.txt aponta para áreas sensíveis", Severity::Info,
            &format!("Caminhos em Disallow: {}.", paths.join(", ")),
            "robots.txt é público e não protege nada: ele funciona como um mapa das áreas que o dono prefere esconder.",
            "Proteja essas áreas com autenticação em vez de depender do robots.txt e evite listar caminhos reveladores.",
            WSTG_REF);
        scan.findings.push(f.clone());
        scan.checks.push(check(
            id,
            &target,
            CheckStatus::Finding,
            "Caminhos sensíveis listados.",
            Some(f),
        ));
    }
    Ok(())
}

/// Testes ativos não destrutivos na URL final: reflexão de origem e métodos HTTP.
/// Domínio reservado (RFC 2606): nunca existe, então o teste não leva ninguém a lugar nenhum.
const REDIRECT_PROBE: &str = "https://qypher-redirect-check.invalid/";

/// Redirecionamento aberto: troca o valor de `?next=`/`?redirect=` dos links do próprio site
/// por um domínio inexistente e confere se o servidor manda o navegador para lá.
pub async fn open_redirect(
    scan: &mut Scan,
    candidates: &[(Url, String)],
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    const ID: &str = "active.open-redirect";
    for (link, param) in candidates {
        // Links que podem mudar algo no site nunca são chamados, nem sem sessão.
        if crate::crawl::changes_state(link.path()) {
            continue;
        }
        // Só o parâmetro de redirecionamento, com o domínio de teste; os demais valores do
        // link (que podem ser tokens) não são enviados.
        let mut scope = link.clone();
        scope.set_query(None);
        scope.set_fragment(None);
        let mut target = scope.clone();
        target.query_pairs_mut().append_pair(param, REDIRECT_PROBE);
        let Some(response) =
            send_scoped(scan, client, cancel, ID, Method::GET, &target, &scope, None).await?
        else {
            continue;
        };
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let host = "qypher-redirect-check.invalid";
        let leaves = response.status().is_redirection()
            && (location.starts_with(&format!("https://{host}"))
                || location.starts_with(&format!("http://{host}"))
                || location.starts_with(&format!("//{host}")));
        let mut shown = target.clone();
        shown.set_query(Some(&format!("{param}=…")));
        if leaves {
            let mut f = Finding::at(
                ID,
                shown.as_str(),
                "Redirecionamento aberto: o site leva para qualquer endereço",
                Severity::Medium,
                &format!(
                    "Com ?{param}= apontando para um domínio de teste, o servidor respondeu {} e Location para esse domínio.",
                    response.status().as_u16()
                ),
                "Golpistas mandam links do seu domínio verdadeiro (que passam em filtros e inspiram confiança) e o visitante cai numa página falsa de login ou pagamento.",
                "Só redirecione para caminhos da própria aplicação (comece com / e recuse // e esquemas) ou para uma lista fixa de destinos.",
                "OWASP Unvalidated Redirects and Forwards Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
            );
            f.classification = "vulnerability".into();
            scan.findings.push(f.clone());
            scan.checks.push(check(
                ID,
                &shown,
                CheckStatus::Finding,
                "Redireciona para domínio externo arbitrário.",
                Some(f),
            ));
        } else {
            scan.checks.push(check(
                ID,
                &shown,
                CheckStatus::Passed,
                "Destino externo não foi aceito.",
                None,
            ));
        }
    }
    Ok(())
}

/// Firebase Hosting publica a configuração do projeto em `/__/firebase/init.json` (é pública
/// por desenho). Os endereços do banco e do Storage entram nas pistas de back-end, para o aviso
/// de back-end detectado; testar as regras continua exigindo `--allow-host`.
async fn firebase_hosting(
    scan: &mut Scan,
    base: &Url,
    client: &Client,
    hints: &mut crate::backends::Hints,
    cancel: &CancellationToken,
) -> Result<(), String> {
    const ID: &str = "backend.firebase-hosting";
    let Some(target) = scoped(base, &scan.config, "/__/firebase/init.json") else {
        return Ok(());
    };
    let Some(response) = send(scan, client, cancel, ID, Method::GET, &target, None).await? else {
        return Ok(());
    };
    let status = response.status().as_u16();
    let Some(body) = read_for_check(scan, ID, &target, response, 64 * 1024, cancel).await? else {
        return Ok(());
    };
    let config = (status == 200 && !is_html(&body.bytes))
        .then(|| serde_json::from_slice::<serde_json::Value>(&body.bytes).ok())
        .flatten()
        .filter(|v| v.get("projectId").and_then(|p| p.as_str()).is_some());
    let reason = match &config {
        Some(_) => {
            hints.collect(&String::from_utf8_lossy(&body.bytes));
            "Configuração pública do Firebase Hosting lida; banco e Storage do projeto entram no aviso de back-end."
        }
        None => "Sem configuração do Firebase Hosting neste endereço.",
    };
    scan.checks
        .push(check(ID, &target, CheckStatus::Passed, reason, None));
    Ok(())
}

/// Endpoints de API do inventário que podem receber um GET de teste: da própria origem e do
/// prefixo, sem parâmetro de rota (`{id}`, `:id`, `[id]`) e sem palavras de mudança de estado.
pub(crate) fn api_endpoints(scan: &Scan, root: &Url) -> Vec<Url> {
    let mut seen = std::collections::BTreeSet::from([root.path().to_string()]);
    scan.inventory
        .endpoints
        .iter()
        .filter(|e| e.method == "GET")
        .filter_map(|e| Url::parse(&e.url).ok())
        .filter(|u| {
            let path = u.path();
            (path.contains("/api") || crate::crawl::api_like(path))
                && !crate::crawl::has_placeholder(path)
                && !crate::crawl::risky(path)
                && scan.config.check_url(u).is_ok()
                && seen.insert(path.to_string())
        })
        .collect()
}

/// Um pedido GET com `Origin` de teste. Devolve se a origem foi refletida.
async fn cors_reflection(
    scan: &mut Scan,
    client: &Client,
    cancel: &CancellationToken,
    id: &str,
    target: &Url,
    origin: &str,
) -> Result<bool, String> {
    let mut reflected_any = false;
    if let Some(response) =
        send(scan, client, cancel, id, Method::GET, target, Some(origin)).await?
    {
        let header = |n: &str| {
            response
                .headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.trim().to_string())
        };
        let reflected = header("access-control-allow-origin").is_some_and(|v| v == origin);
        reflected_any = reflected;
        let credentials = header("access-control-allow-credentials")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if reflected {
            let mut f = Finding::at(id, target.as_str(),
                if origin == "null" { "CORS confia na origem null" } else { "CORS reflete qualquer origem" },
                if credentials { Severity::Medium } else { Severity::Low },
                &format!("Pedido com Origin: {origin} recebeu Access-Control-Allow-Origin: {origin}{}.",
                    if credentials { " e Access-Control-Allow-Credentials: true" } else { "" }),
                if credentials {
                    "A resposta aceita a origem de teste e credenciais. Se houver dados sensíveis autenticados e o navegador enviar a sessão, pode haver leitura por outra origem. Este teste não usou contas nem comprovou acesso a dados privados."
                } else {
                    "A resposta aceita leitura por essa origem sem credenciais. O risco depende de haver conteúdo que não deva ser público; a reflexão isolada não comprova exploração."
                },
                "Compare o Origin recebido com uma allowlist fixa no servidor, nunca devolva o valor recebido, não aceite null e envie Vary: Origin.",
                CORS_REF);
            f.confidence = scanner_core::Confidence::Firm;
            f.classification = "configuration".into();
            f.detector_version = "1.0.1".into();
            scan.findings.push(f.clone());
            scan.checks.push(check(
                id,
                target,
                CheckStatus::Finding,
                "Origem de teste refletida.",
                Some(f),
            ));
        } else {
            scan.checks.push(check(
                id,
                target,
                CheckStatus::Passed,
                "Origem de teste não foi refletida.",
                None,
            ));
        }
    }
    Ok(reflected_any)
}

/// Reconhece mensagens de erro SQL comuns. É um sinal de comportamento, não prova
/// exploração: a sonda envia apenas uma aspa isolada em parâmetro GET, sem operadores booleanos,
/// UNION, time-delay, leitura ou alteração de dados.
fn sql_error_signature(body: &str) -> Option<&'static str> {
    let t = body.to_ascii_lowercase();
    [
        (
            "you have an error in your sql syntax",
            "erro de sintaxe SQL (MySQL/MariaDB)",
        ),
        ("sqlstate[", "erro SQLSTATE"),
        (
            "syntax error at or near",
            "erro de sintaxe SQL (PostgreSQL)",
        ),
        (
            "unclosed quotation mark after the character string",
            "erro de aspas SQL (SQL Server)",
        ),
        ("ora-01756", "erro de aspas SQL (Oracle)"),
        ("sqlite3::sqlexception", "exceção SQL do SQLite"),
        ("jdbc sql exception", "exceção SQL JDBC"),
    ]
    .into_iter()
    .find_map(|(needle, label)| t.contains(needle).then_some(label))
}

/// Executa somente sondas GET sobre parâmetros de consulta não sensíveis já encontrados
/// durante o rastreamento. Nenhum formulário é enviado e nenhum valor real é coletado.
async fn injection_probes(
    scan: &mut Scan,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    const SQL_ID: &str = "active.sqli-error-signal";
    const XSS_ID: &str = "active.xss-reflection";
    const CANARY: &str = "<qypher-probe-7f3a>";

    let sensitive = [
        "token",
        "secret",
        "password",
        "passwd",
        "auth",
        "session",
        "cookie",
        "csrf",
        "xsrf",
        "api_key",
        "apikey",
        "key",
        "signature",
        "sig",
        "code",
        "otp",
        "email",
        "phone",
    ];
    let mut seen = std::collections::BTreeSet::new();
    let candidates: Vec<Parameter> = scan
        .inventory
        .parameters
        .iter()
        .filter(|p| p.method.eq_ignore_ascii_case("GET") && p.source == "query")
        .filter(|p| {
            let name = p.name.to_ascii_lowercase();
            !name.is_empty()
                && !sensitive.iter().any(|part| name.contains(part))
                && seen.insert((p.endpoint.clone(), name))
        })
        .filter(|p| Url::parse(&p.endpoint).is_ok_and(|u| scan.config.check_url(&u).is_ok()))
        .take(2)
        .cloned()
        .collect();

    for parameter in candidates {
        if cancel.is_cancelled() {
            return Err("cancelled".into());
        }
        let Ok(endpoint) = Url::parse(&parameter.endpoint) else {
            continue;
        };

        // SQLi: aspa única, sem lógica booleana, delay, UNION ou payload de extração.
        let mut sql_target = endpoint.clone();
        sql_target
            .query_pairs_mut()
            .clear()
            .append_pair(&parameter.name, "'");
        if let Some(response) = send_scoped(
            scan,
            client,
            cancel,
            SQL_ID,
            Method::GET,
            &sql_target,
            &endpoint,
            None,
        )
        .await?
        {
            let status = response.status().as_u16();
            if let Some(body) =
                read_for_check(scan, SQL_ID, &endpoint, response, BODY_LIMIT, cancel).await?
            {
                let content = String::from_utf8_lossy(&body.bytes);
                if let Some(signal) = sql_error_signature(&content) {
                    let mut f = Finding::at(
                        SQL_ID,
                        endpoint.as_str(),
                        "Possível tratamento inseguro de entrada em consulta SQL",
                        Severity::Medium,
                        &format!("Uma aspa isolada no parâmetro GET {} provocou uma resposta com assinatura de {signal}. Nenhum dado foi consultado ou alterado.", parameter.name),
                        "A resposta sugere que a entrada pode alcançar uma consulta SQL sem tratamento adequado. Isso não confirma SQL Injection explorável; a mensagem pode vir de validação ou de um componente intermediário.",
                        "Use consultas parametrizadas/prepared statements, valide o tipo esperado e não devolva mensagens internas do banco ao visitante. Confirme em homologação com dados sintéticos.",
                        "OWASP WSTG-INPV-05 — https://owasp.org/www-project-web-security-testing-guide/");
                    f.confidence = Confidence::Tentative;
                    f.classification = "injection".into();
                    scan.findings.push(f.clone());
                    scan.checks.push(check(
                        SQL_ID,
                        &endpoint,
                        CheckStatus::Finding,
                        "Assinatura de erro SQL após sonda inerte; validar manualmente em homologação.",
                        Some(f),
                    ));
                } else if body.complete && (200..500).contains(&status) {
                    scan.checks.push(check(
                        SQL_ID,
                        &endpoint,
                        CheckStatus::Passed,
                        "Nenhuma assinatura de erro SQL observada após aspa isolada.",
                        None,
                    ));
                } else {
                    scan.checks.push(check(
                        SQL_ID,
                        &endpoint,
                        CheckStatus::Error,
                        "Resposta incompleta ou erro HTTP; resultado inconclusivo.",
                        None,
                    ));
                }
            }
        }

        // XSS: marcador HTML customizado e inerte. Não contém script, evento ou URL executável.
        let mut xss_target = endpoint.clone();
        xss_target
            .query_pairs_mut()
            .clear()
            .append_pair(&parameter.name, CANARY);
        if let Some(response) = send_scoped(
            scan,
            client,
            cancel,
            XSS_ID,
            Method::GET,
            &xss_target,
            &endpoint,
            None,
        )
        .await?
        {
            let status = response.status().as_u16();
            if let Some(body) =
                read_for_check(scan, XSS_ID, &endpoint, response, BODY_LIMIT, cancel).await?
            {
                let content = String::from_utf8_lossy(&body.bytes);
                if content.contains(CANARY) {
                    let mut f = Finding::at(
                        XSS_ID,
                        endpoint.as_str(),
                        "Entrada refletida sem escape HTML (sinal de XSS)",
                        Severity::Low,
                        &format!("O marcador inerte foi refletido sem codificação no parâmetro GET {}. Nenhum JavaScript foi enviado ou executado.", parameter.name),
                        "A reflexão em HTML sem codificação contextual pode permitir Cross-Site Scripting dependendo do contexto exato de inserção. Esta sonda não executa código e não confirma XSS explorável.",
                        "Codifique a saída conforme o contexto (HTML, atributo, URL ou JavaScript), use templates com escape automático e evite inserir entrada em sinks HTML.",
                        "OWASP WSTG-INPV-01 — https://owasp.org/www-project-web-security-testing-guide/");
                    f.confidence = Confidence::Tentative;
                    f.classification = "injection".into();
                    scan.findings.push(f.clone());
                    scan.checks.push(check(
                        XSS_ID,
                        &endpoint,
                        CheckStatus::Finding,
                        "Marcador HTML inerte refletido sem escape; contexto precisa de validação manual.",
                        Some(f),
                    ));
                } else if body.complete && (200..500).contains(&status) {
                    scan.checks.push(check(
                        XSS_ID,
                        &endpoint,
                        CheckStatus::Passed,
                        "Marcador não foi refletido literalmente na resposta.",
                        None,
                    ));
                } else {
                    scan.checks.push(check(
                        XSS_ID,
                        &endpoint,
                        CheckStatus::Error,
                        "Resposta incompleta ou erro HTTP; resultado inconclusivo.",
                        None,
                    ));
                }
            }
        }
    }
    Ok(())
}

pub async fn active(
    scan: &mut Scan,
    url: &Url,
    client: &Client,
    cancel: &CancellationToken,
) -> Result<(), String> {
    scan.log(
        "active.start",
        "Testes ativos não destrutivos iniciados (CORS, sondas SQLi/XSS inertes, métodos HTTP, GraphQL e observação de WAF/rate limit).",
        LogLevel::Info,
    );

    // 1. Reflexão de origem arbitrária: na raiz e em até 3 endpoints de API do inventário
    // (só GET, com o cabeçalho Origin de teste). Um achado de API basta.
    for (id, origin) in [
        ("active.cors-reflection", PROBE_ORIGIN),
        ("active.cors-null", "null"),
    ] {
        cors_reflection(scan, client, cancel, id, url, origin).await?;
    }
    for target in api_endpoints(scan, url).into_iter().take(3) {
        if cors_reflection(
            scan,
            client,
            cancel,
            "active.cors-reflection",
            &target,
            PROBE_ORIGIN,
        )
        .await?
        {
            break;
        }
    }

    // Sondas de injeção limitadas a GET e parâmetros não sensíveis do inventário.
    injection_probes(scan, client, cancel).await?;

    // 3. Métodos anunciados em OPTIONS. PUT/DELETE não são enviados, só lidos do cabeçalho Allow.
    let id = "active.http-methods";
    if let Some(response) = send(scan, client, cancel, id, Method::OPTIONS, url, None).await? {
        let allow = ["allow", "access-control-allow-methods"]
            .iter()
            .filter_map(|n| response.headers().get(*n).and_then(|v| v.to_str().ok()))
            .collect::<Vec<_>>()
            .join(",")
            .to_ascii_uppercase();
        let risky: Vec<&str> = ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]
            .into_iter()
            .filter(|m| allow.split(',').any(|a| a.trim() == *m))
            .collect();
        if risky.is_empty() {
            scan.checks.push(check(
                id,
                url,
                CheckStatus::Passed,
                "Nenhum método de risco anunciado em OPTIONS.",
                None,
            ));
        } else {
            let f = Finding::at(id, url.as_str(), "Métodos HTTP de escrita ou diagnóstico anunciados", Severity::Low,
                &format!("OPTIONS anuncia: {}. Os métodos não foram executados.", risky.join(", ")),
                "Se esses métodos não exigirem autenticação, permitem alterar ou apagar recursos. O anúncio sozinho não prova que funcionam sem login.",
                "Permita só os métodos que a aplicação usa (em geral GET, POST, HEAD) e exija autenticação e autorização nos de escrita.",
                A05_REF);
            scan.findings.push(f.clone());
            scan.checks.push(check(
                id,
                url,
                CheckStatus::Finding,
                "Métodos de risco anunciados.",
                Some(f),
            ));
        }
    }

    // 4. TRACE habilitado (Cross-Site Tracing). TRACE não altera estado no servidor.
    let id = "active.trace";
    if let Some(response) = send(scan, client, cancel, id, Method::TRACE, url, None).await? {
        let echoed = response.status().as_u16() == 200
            && response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().starts_with("message/http"));
        if echoed {
            let mut f = Finding::at(id, url.as_str(), "Método TRACE habilitado", Severity::Low,
                "TRACE respondeu 200 com Content-Type message/http, devolvendo o pedido recebido.",
                "O servidor devolve os cabeçalhos do pedido, o que pode expor cookies HttpOnly e credenciais de proxy em ataques combinados (Cross-Site Tracing).",
                "Desative TRACE (Apache: TraceEnable off; nginx já recusa por padrão).",
                A05_REF);
            f.confidence = scanner_core::Confidence::Confirmed;
            scan.findings.push(f.clone());
            scan.checks.push(check(
                id,
                url,
                CheckStatus::Finding,
                "TRACE devolveu o pedido.",
                Some(f),
            ));
        } else {
            scan.checks
                .push(check(id, url, CheckStatus::Passed, "TRACE recusado.", None));
        }
    }

    // 5. Introspecção GraphQL: um POST de leitura com a consulta mínima do esquema.
    let id = "active.graphql-introspection";
    // Caminhos fixos e, no máximo, um caminho GraphQL a mais achado nos bundles.
    let mut graphql: Vec<Url> = GRAPHQL_PATHS
        .iter()
        .filter_map(|p| scoped(url, &scan.config, p))
        .collect();
    if let Some(found) = scan
        .inventory
        .endpoints
        .iter()
        .filter_map(|e| Url::parse(&e.url).ok())
        .find(|u| {
            u.path().ends_with("/graphql")
                && scan.config.check_url(u).is_ok()
                && !graphql.iter().any(|g| g.path() == u.path())
        })
    {
        graphql.push(found);
    }
    for target in graphql {
        let Some(response) =
            send_json(scan, client, cancel, id, &target, INTROSPECTION_QUERY).await?
        else {
            continue;
        };
        let status = response.status().as_u16();
        let Some(body) = read_for_check(scan, id, &target, response, BODY_LIMIT, cancel).await?
        else {
            continue;
        };
        let t = text(&body.bytes);
        let open = status == 200 && t.contains("\"__schema\"") && t.contains("\"querytype\"");
        if open {
            let mut f = Finding::at(id, target.as_str(), "Introspecção GraphQL habilitada", Severity::Medium,
                &format!("POST {} com a consulta {{__schema{{queryType{{name}}}}}} devolveu o esquema.", target.path()),
                "Qualquer visitante pode listar todos os tipos, consultas e mutações da API, inclusive campos internos e administrativos, o que facilita encontrar falhas de autorização.",
                "Desative a introspecção em produção (Apollo: introspection: false; graphql-yoga/Helix: plugin de bloqueio) ou exija autenticação para ela.",
                "OWASP GraphQL Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html");
            f.confidence = scanner_core::Confidence::Confirmed;
            f.classification = "exposure".into();
            scan.findings.push(f.clone());
            scan.checks.push(check(
                id,
                &target,
                CheckStatus::Finding,
                "Esquema GraphQL devolvido.",
                Some(f),
            ));
            break;
        }
        let (verdict, reason) = unmatched(
            status,
            body.complete,
            "introspecção recusada ou endpoint inexistente",
            false,
        );
        scan.checks.push(check(id, &target, verdict, &reason, None));
    }
    Ok(())
}

/// POST JSON dentro do escopo e do orçamento (mesmas regras de `send`).
async fn send_json(
    scan: &mut Scan,
    client: &Client,
    cancel: &CancellationToken,
    id: &str,
    target: &Url,
    body: &'static str,
) -> Result<Option<Response>, String> {
    let request = client
        .post(target.clone())
        .header("content-type", "application/json")
        .body(body);
    dispatch(scan, cancel, id, target, request).await
}

#[cfg(test)]
mod tests {

    #[test]
    fn redirect_to_the_same_resource_is_inconclusive() {
        use reqwest::header::{HeaderMap, HeaderValue, LOCATION};
        let target = Url::parse("https://site.example/backup/").unwrap();
        let mut same = HeaderMap::new();
        same.insert(LOCATION, HeaderValue::from_static("/backup/index.html"));
        assert!(!redirects_away(&target, &same));
        assert_eq!(unmatched(301, true, "x", false).0, CheckStatus::Error);
        let mut login = HeaderMap::new();
        login.insert(LOCATION, HeaderValue::from_static("/login?next=/backup/"));
        assert!(redirects_away(&target, &login));
        assert_eq!(unmatched(302, true, "x", true).0, CheckStatus::Passed);
    }
    use super::*;

    #[test]
    fn sql_error_signatures_are_recognized_without_payload_execution() {
        assert_eq!(
            sql_error_signature("SQLSTATE[42000]: syntax error"),
            Some("erro SQLSTATE")
        );
        assert_eq!(
            sql_error_signature("syntax error at or near"),
            Some("erro de sintaxe SQL (PostgreSQL)")
        );
        assert_eq!(sql_error_signature("consulta inválida"), None);
    }

    #[test]
    fn xss_canary_is_inert_markup_and_not_a_script() {
        let canary = "<qypher-probe-7f3a>";
        assert!(!canary.contains("script"));
        assert!(!canary.contains("onerror"));
        assert!(!canary.contains("javascript:"));
        assert!("valor <qypher-probe-7f3a>".contains(canary));
        assert!("valor &lt;qypher-probe-7f3a&gt;".contains("&lt;"));
    }

    fn exposure(slug: &str) -> Exposure {
        catalog().into_iter().find(|e| e.slug == slug).unwrap()
    }

    #[test]
    fn sitemap_extracts_same_origin_paths() {
        let base = Url::parse("https://exemplo.com/").unwrap();
        let xml = r#"<urlset><url><loc>https://exemplo.com/produtos</loc></url>
            <url><loc>https://exemplo.com/admin/painel</loc></url>
            <url><loc>https://outro.com/externo</loc></url>
            <url><loc>https://exemplo.com/produtos</loc></url></urlset>"#;
        let paths = sitemap_paths(xml, &base);
        assert_eq!(paths, vec!["/admin/painel", "/produtos"]);
    }

    #[test]
    fn signatures_reject_generic_pages() {
        let soft_404 =
            b"<!DOCTYPE html><html><body>Pagina nao encontrada APP_KEY=1 DB_PASS=2</body></html>";
        for e in catalog() {
            assert!(
                !(e.matches)(soft_404),
                "{} aceitou uma página HTML genérica",
                e.slug
            );
            assert!(!(e.matches)(b""), "{} aceitou corpo vazio", e.slug);
        }
    }

    #[test]
    fn signatures_accept_real_content() {
        assert!((exposure("git-head").matches)(b"ref: refs/heads/main\n"));
        assert!((exposure("git-config").matches)(
            b"[core]\n\trepositoryformatversion = 0\n"
        ));
        assert!((exposure("env").matches)(
            b"APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n"
        ));
        assert!((exposure("backup-zip").matches)(b"PK\x03\x04rest"));
        assert!((exposure("backup-sql").matches)(
            b"-- MySQL dump 10.13\nCREATE TABLE users (id int);"
        ));
        assert!((exposure("htpasswd").matches)(b"admin:$apr1$abc$def\n"));
        assert!((exposure("actuator-env").matches)(
            b"{\"activeProfiles\":[],\"propertySources\":[]}"
        ));
    }

    #[tokio::test]
    async fn bounded_reads_distinguish_complete_truncated_failed_and_cancelled_bodies() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        async fn response(bytes: &'static [u8], declared: usize) -> Response {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 2048];
                let _ = socket.read(&mut request).await;
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
                );
                socket.write_all(headers.as_bytes()).await.unwrap();
                socket.write_all(bytes).await.unwrap();
            });
            Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(url)
                .send()
                .await
                .unwrap()
        }
        let cancel = CancellationToken::new();
        let exact = read_limited(response(b"12345678", 8).await, 8, &cancel)
            .await
            .unwrap();
        assert!(exact.complete);
        assert_eq!(exact.bytes.len(), 8);
        let truncated = read_limited(response(b"123456789", 9).await, 8, &cancel)
            .await
            .unwrap();
        assert!(!truncated.complete);
        assert_eq!(truncated.bytes.len(), 8);
        assert!(read_limited(response(b"short", 100).await, 8, &cancel)
            .await
            .is_err());
        let incoming = response(b"12345678", 8).await;
        cancel.cancel();
        assert_eq!(
            read_limited(incoming, 8, &cancel).await.err().as_deref(),
            Some("cancelled")
        );
    }

    #[test]
    fn new_leak_signatures_match_real_files_and_reject_html() {
        let html = b"<!doctype html><html><head><title>App</title></head><body>[core] password connectionstrings</body></html>";
        let positives: [(&str, &[u8]); 16] = [
            (
                "env-production",
                b"DB_HOST=db
DB_PASSWORD=s3cr3t
",
            ),
            (
                "appsettings",
                br#"{"ConnectionStrings":{"Default":"Server=db;Password=x"}}"#,
            ),
            (
                "spring-application-yml",
                b"spring:
  datasource:
    password: s3cr3t
",
            ),
            (
                "spring-application-properties",
                b"spring.datasource.password=s3cr3t
",
            ),
            (
                "terraform-state",
                br#"{"version":4,"terraform_version":"1.6.0","resources":[]}"#,
            ),
            (
                "gcp-service-account",
                br#"{"type":"service_account","private_key":"-----BEGIN"}"#,
            ),
            (
                "kubeconfig",
                b"apiVersion: v1
clusters:
- cluster: {}
users:
- user:
    token: abc
",
            ),
            (
                "gitignore",
                b"node_modules/
.env
*.log
",
            ),
            ("sqlite-database", b"SQLite format 3\x00\x10\x00"),
            ("api-docs-v3", br#"{"openapi":"3.0.1","paths":{}}"#),
            (
                "prometheus-metrics",
                b"# HELP http_requests_total x
# TYPE http_requests_total counter
",
            ),
            ("go-expvar", br#"{"cmdline":["/app"],"memstats":{}}"#),
            (
                "actuator-configprops",
                br#"{"contexts":{"app":{"beans":{"x":{"prefix":"spring"}}}}}"#,
            ),
            ("laravel-ignition", br#"{"can_execute_commands": true}"#),
            (
                "wp-users",
                br#"[{"id":1,"name":"admin","slug":"admin","link":"https://a.com/author/admin/"}]"#,
            ),
            ("wp-xmlrpc", b"XML-RPC server accepts POST requests only."),
        ];
        for (slug, body) in positives {
            let e = exposure(slug);
            assert!((e.matches)(body), "{slug} deveria casar");
            if slug != "wp-xmlrpc" {
                assert!(
                    !(e.matches)(html),
                    "{slug} não pode casar com HTML genérico"
                );
            }
        }
        assert!(!(exposure("laravel-ignition").matches)(
            br#"{"can_execute_commands":false}"#
        ));
        assert!(!(exposure("git-config").matches)(html));
        assert!((exposure("git-config").matches)(
            b"[core]
	repositoryformatversion = 0
"
        ));
        assert!(!(exposure("config-php-backup").matches)(
            b"<!doctype html><p>Use <?php echo 1; ?> no template</p>"
        ));
        assert!((exposure("config-php-backup").matches)(
            b"<?php
$db_pass = 'x';
"
        ));
    }

    #[test]
    fn host_named_backups_use_the_site_name_only() {
        let paths: Vec<String> = host_backups("www.meusite.com.br")
            .into_iter()
            .map(|e| e.path.into_owned())
            .collect();
        assert_eq!(paths, vec!["/meusite.com.br.zip", "/meusite.zip"]);
        assert!(host_backups("127.0.0.1").is_empty());
        assert!(host_backups("[::1]").is_empty());
        assert_eq!(host_backups("localhost").len(), 1);
    }

    #[test]
    fn soft_404_baseline_recognises_the_generic_page() {
        let spa = b"<!doctype html><html><head><title>Minha App</title></head><body><div id=root></div></body></html>";
        let baseline = NotFoundBaseline::new(200, spa);
        assert!(baseline.matches(200, spa));
        // Página "não encontrado" dinâmica: corpo diferente, mesmo título.
        let dynamic = b"<!doctype html><html><head><title>Minha  App</title></head><body>/phpinfo.php nao existe</body></html>";
        assert!(baseline.matches(200, dynamic));
        let phpinfo = b"<!doctype html><html><head><title>PHP 8.2.1 - phpinfo()</title></head><body>PHP Version</body></html>";
        assert!(!baseline.matches(200, phpinfo));
        assert!(!baseline.matches(404, spa));
        // Servidor que responde 404 de verdade não gera linha de base.
        assert!(!NotFoundBaseline::new(404, spa).matches(200, spa));
    }

    #[tokio::test]
    async fn rate_limited_target_slows_the_catalog_down() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = Arc::new(AtomicUsize::new(0));
        let counter = served.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let n = counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut request = [0u8; 2048];
                    let _ = socket.read(&mut request).await;
                    let reply = if n == 0 {
                        "HTTP/1.1 429 Too Many Requests
Retry-After: 1
Content-Length: 0
Connection: close

"
                    } else {
                        "HTTP/1.1 404 Not Found
Content-Length: 0
Connection: close

"
                    };
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        let planned: Vec<(usize, Url)> = (0..6)
            .map(|i| (i, Url::parse(&format!("{base}/p{i}")).unwrap()))
            .collect();
        let client = Client::builder().no_proxy().build().unwrap();
        let started = std::time::Instant::now();
        let (results, throttled) = fetch_concurrent(&client, &CancellationToken::new(), &planned)
            .await
            .unwrap();
        assert!(throttled);
        assert_eq!(results.len(), 6);
        assert!(results.iter().all(|r| matches!(r, Fetched::Done { .. })));
        assert!(
            started.elapsed() >= Duration::from_secs(1),
            "respeitou o Retry-After"
        );
        assert_eq!(served.load(Ordering::SeqCst), 6, "sem repetir pedidos");
    }

    #[test]
    fn new_catalog_signatures_match_real_files_and_not_html() {
        let c = catalog();
        let matches = |slug: &str, body: &[u8]| {
            let e = c
                .iter()
                .find(|e| e.slug == slug)
                .unwrap_or_else(|| panic!("{slug}"));
            (e.matches)(body)
        };
        let html = b"<!doctype html><html><body>password: adapter: \"lockfileVersion\" db_password</body></html>";
        for (slug, body) in [
            (
                "rails-master-key",
                &b"0123456789abcdef0123456789abcdef\n"[..],
            ),
            (
                "rails-database",
                b"production:\n  adapter: postgresql\n  password: x\n",
            ),
            (
                "sftp-config-sublime",
                b"{\"type\": \"sftp\", \"host\": \"h\", \"password\": \"x\"}",
            ),
            (
                "package-lock",
                b"{\"name\": \"app\", \"lockfileVersion\": 3}",
            ),
            (
                "yarn-lock",
                b"# yarn lockfile v1\n\nreact@^18:\n  version \"18.2.0\"\n",
            ),
            (
                "composer-lock",
                b"{\"content-hash\": \"abc\", \"packages\": []}",
            ),
            (
                "php-error-log",
                b"[01-Jan-2026] PHP Warning:  include(): failed in /var/www/x.php",
            ),
            (
                "wp-config-backup-swp",
                b"b0VIM 8.2\x00\x00define('DB_PASSWORD', 'x');",
            ),
            ("swagger-aspnet", b"{\"openapi\": \"3.0.1\", \"paths\": {}}"),
        ] {
            assert!(matches(slug, body), "{slug} deveria casar");
            assert!(!matches(slug, html), "{slug} não deveria casar com HTML");
        }
        assert!(!matches(
            "rails-master-key",
            b"not a key at all, just text...."
        ));
        assert!(scanner_core::taxonomy::is_api_spec(
            "exposure.swagger-aspnet"
        ));
    }

    #[test]
    fn catalog_slugs_and_paths_are_unique_and_absolute() {
        let c = catalog();
        let mut slugs: Vec<_> = c.iter().map(|e| e.slug).collect();
        slugs.sort();
        slugs.dedup();
        assert_eq!(slugs.len(), c.len());
        assert!(c
            .iter()
            .all(|e| e.path.starts_with('/') && !e.path.contains("..")));
    }

    #[test]
    fn robots_sensitive_paths() {
        let body = "User-agent: *\nDisallow: /admin/\nDisallow: /images/\nDisallow: /api/v1/internal\nAllow: /\n";
        assert_eq!(
            sensitive_robots_paths(body),
            vec!["/admin/", "/api/v1/internal"]
        );
        assert!(sensitive_robots_paths("Disallow: /\n").is_empty());
    }

    #[test]
    fn robots_noise_words_are_ignored() {
        let robots = "User-agent: *\nDisallow: /api/\nDisallow: /test/\nDisallow: /dev/\nDisallow: /admin/\nDisallow: /backup.zip";
        assert_eq!(
            sensitive_robots_paths(robots),
            vec!["/admin/", "/backup.zip"]
        );
    }
}
