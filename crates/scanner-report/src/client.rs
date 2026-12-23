//! Relatório em PDF para o cliente: o que precisa melhorar, em linguagem comum e em ordem de
//! prioridade. O relatório técnico completo continua em [`crate::pdf`].
//!
//! Achados com a mesma causa viram um item só, para quem não é da área ler em poucos minutos.
//! Nada aqui afirma mais do que a auditoria observou: suspeitas saem marcadas "a confirmar", e
//! só aparece em "O que já está bom" o que foi verificado e passou.
use crate::{pdf::ansi, severity_rank};
use lopdf::{
    content::{Content, Operation},
    dictionary, Document, Object, Stream, StringFormat,
};
use scanner_core::{
    taxonomy, CheckStatus, Confidence, Finding, FindingStatus, Project, Scan, ScanStatus, Severity,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    Urgent,
    Important,
    Recommended,
    Improvement,
}

type Rgb = (f32, f32, f32);
const INK: Rgb = (0.09, 0.11, 0.15);
const MUTED: Rgb = (0.36, 0.39, 0.45);
const LINE: Rgb = (0.84, 0.86, 0.89);
const SOFT: Rgb = (0.96, 0.965, 0.975);

impl Priority {
    const ALL: [Priority; 4] = [
        Priority::Urgent,
        Priority::Important,
        Priority::Recommended,
        Priority::Improvement,
    ];
    fn of(f: &Finding) -> Self {
        if taxonomy::is_quality(&f.detector_id) {
            return Priority::Improvement;
        }
        match f.severity {
            Severity::Critical | Severity::High => Priority::Urgent,
            Severity::Medium => Priority::Important,
            Severity::Low | Severity::Info | Severity::Unrated => Priority::Recommended,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Priority::Urgent => "Urgente",
            Priority::Important => "Importante",
            Priority::Recommended => "Recomendado",
            Priority::Improvement => "Melhoria",
        }
    }
    fn heading(self) -> &'static str {
        match self {
            Priority::Urgent => "Urgente: corrigir primeiro",
            Priority::Important => "Importante: corrigir em seguida",
            Priority::Recommended => "Recomendado: ajustes de segurança",
            Priority::Improvement => "Melhorias para os visitantes e para o Google",
        }
    }
    fn deadline(self) -> &'static str {
        match self {
            Priority::Urgent => "Prazo sugerido: agora, em no máximo 7 dias.",
            Priority::Important => "Prazo sugerido: até 30 dias.",
            Priority::Recommended => "Prazo sugerido: na próxima manutenção do site.",
            Priority::Improvement => {
                "Não são falhas de segurança. Podem entrar no planejamento do site."
            }
        }
    }
    fn color(self) -> Rgb {
        match self {
            Priority::Urgent => (0.72, 0.11, 0.11),
            Priority::Important => (0.70, 0.33, 0.02),
            Priority::Recommended => (0.12, 0.36, 0.66),
            Priority::Improvement => (0.10, 0.42, 0.30),
        }
    }
}

/// Texto para leigos: título, por que importa e o que fazer.
type Plain = (&'static str, &'static str, &'static str);

const SECRET: &str = "Senha ou chave de acesso visível no código do site";

/// Observações sem ação necessária para o cliente: ficam só no relatório técnico.
fn technical_only(id: &str) -> bool {
    matches!(
        id,
        "infra.edge"
            | "disclosure.sitemap"
            | "disclosure.robots"
            | "disclosure.security-txt"
            | "disclosure.bundle-routes"
            | "backend.supabase-detected"
            | "backend.firebase-detected"
            | "exposure.admin-wp-login"
            | "exposure.gitignore"
    )
}

fn is_secret(id: &str) -> bool {
    matches!(
        id,
        "page.inline-secret" | "page.bundle-secret" | "exposure.source-map-secret"
    )
}

/// `None` quando o texto do próprio achado já serve.
fn plain(id: &str) -> Option<Plain> {
    let cwe = taxonomy::taxonomy(id).map(|t| t.cwe).unwrap_or_default();
    Some(match id {
        _ if is_secret(id) => (
            SECRET,
            "Qualquer visitante consegue ver esse código. Se a chave for verdadeira, outra pessoa pode usá-la para entrar em serviços da empresa, gerar cobranças ou ler dados. A chave não foi testada.",
            "Confirmar se a chave é real. Se for, cancelá-la no serviço de origem, criar outra e guardar a nova só no servidor.",
        ),
        "page.public-key" => (
            "Chave de serviço sem limite de uso confirmado",
            "É normal essa chave aparecer no site, mas sem limite outra pessoa pode usá-la e gastar a cota da empresa.",
            "No painel do serviço, permitir a chave só no endereço do site e só nas funções usadas.",
        ),
        "transport.https" | "active.http-redirect" | "page.password-over-http"
        | "page.mixed-content" | "headers.hsts" | "headers.hsts-strength" => (
            "Conexão segura (HTTPS) incompleta",
            "Em parte dos acessos, quem está na mesma rede, como um Wi-Fi público, pode ver ou alterar o que o visitante envia e recebe.",
            "Usar HTTPS em todas as páginas e recursos, redirecionar o endereço antigo e ativar a proteção HSTS.",
        ),
        "tls.expiry" => (
            "Certificado de segurança vencido ou perto de vencer",
            "Com o certificado vencido, o navegador mostra um aviso de site perigoso e a maioria das pessoas desiste.",
            "Renovar o certificado e ativar a renovação automática.",
        ),
        "tls.invalid-certificate" => (
            "Certificado de segurança com problema",
            "O navegador mostra um aviso de site perigoso antes de abrir a página.",
            "Corrigir ou emitir de novo o certificado para o endereço do site.",
        ),
        _ if id.starts_with("tls.") => (
            "Conexão segura aceita tecnologia antiga",
            "O servidor ainda aceita formas antigas de proteger a conexão, que são mais fáceis de quebrar.",
            "Desligar as versões e cifras antigas no servidor, mantendo TLS 1.2 e 1.3.",
        ),
        "headers.csp" | "headers.csp-strength" | "headers.csp-report-only" | "headers.nosniff"
        | "headers.referrer" | "headers.permissions" | "headers.framing" => (
            "Faltam proteções do navegador",
            "O site não pede ao navegador do visitante algumas proteções extras. Sozinho isso não é uma invasão, mas facilita golpes quando existe outra falha.",
            "Configurar os cabeçalhos de segurança no servidor ou na hospedagem e testar o site depois.",
        ),
        "headers.debug-token" | "exposure.verbose-error" | "exposure.error-page" => (
            "Informações internas de erro visíveis",
            "Mensagens de erro e ferramentas de teste mostram como o sistema funciona por dentro e ajudam quem procura falhas.",
            "Desligar o modo de teste no site publicado e mostrar uma página de erro simples.",
        ),
        "headers.disclosure" | "headers.version" | "headers.internal-host" | "page.generator"
        | "page.private-ip" | "page.html-comment" => (
            "O site revela detalhes técnicos",
            "Nomes, versões e endereços internos ajudam alguém a procurar falhas já conhecidas daquela tecnologia.",
            "Remover essas informações do código e das respostas do servidor.",
        ),
        "page.outdated-library" | "headers.outdated-software" | "tech.known-vulnerability" => (
            "Programas desatualizados com falhas conhecidas",
            "As falhas dessas versões são públicas. Nem todas afetam o site, mas elas são as primeiras que robôs tentam.",
            "Atualizar para uma versão com suporte e conferir se tudo continua funcionando.",
        ),
        _ if id.starts_with("cookies.") => (
            "Cookies sem proteção completa",
            "Cookies podem guardar o acesso de quem entrou no site. Sem proteção, fica mais fácil copiá-los.",
            "Ativar as opções Secure, HttpOnly e SameSite nos cookies do site.",
        ),
        _ if id.starts_with("cors.") || id.starts_with("active.cors") => (
            "Regras de acesso entre sites muito abertas",
            "Dependendo do que o endereço devolve, outros sites podem ler dados pelo navegador do visitante.",
            "Permitir só os endereços que realmente precisam acessar os dados.",
        ),
        "email.dmarc" | "email.spf" => (
            "E-mails falsos podem usar o nome da empresa",
            "A configuração do domínio não impede bem que outras pessoas enviem mensagens, como boletos falsos, parecendo ser da empresa.",
            "Ajustar os registros SPF, DKIM e DMARC no painel do domínio, começando em modo de observação para não bloquear e-mails legítimos.",
        ),
        "page.compromised-cdn" | "page.cryptominer" => (
            "Código suspeito carregado pelo site",
            "O site carrega um código associado a golpes ou a uso indevido do computador do visitante.",
            "Remover o código, descobrir como ele entrou e trocar as senhas de administração.",
        ),
        "page.sri" | "page.dangling-script" => (
            "Códigos de outros sites sem conferência",
            "O site usa arquivos hospedados por terceiros. Se um deles for alterado, a mudança chega direto ao visitante.",
            "Hospedar esses arquivos no próprio site ou ativar a verificação de integridade, e remover os que não são usados.",
        ),
        "page.trackers-consent" => (
            "Rastreamento antes da autorização do visitante",
            "Ferramentas de anúncio ou medição carregam antes de o visitante aceitar. Isso merece revisão por causa da LGPD.",
            "Carregar essas ferramentas só depois do aceite no aviso de cookies.",
        ),
        "page.password-external" | "page.csrf-token" | "page.token-in-url" => (
            "Formulário precisa de mais proteção",
            "A forma como o formulário envia os dados pode expor informações ou permitir envios em nome do usuário.",
            "Revisar o envio: destino no próprio site, dados fora do endereço da página e código de proteção (CSRF).",
        ),
        "active.open-redirect" => (
            "Link do site pode levar a uma página falsa",
            "Um golpista pode montar um link que começa com o endereço da empresa e termina em outro site.",
            "Aceitar redirecionamentos só para páginas do próprio site.",
        ),
        "active.sqli-error-signal" | "active.xss-reflection" => (
            "Sinal de falha em campo que recebe dados",
            "O site reagiu de forma estranha a um teste inofensivo. Pode existir uma falha grave, e isso precisa de verificação manual.",
            "Pedir ao desenvolvedor para revisar como o site trata o que o visitante digita.",
        ),
        "active.http-methods" | "active.trace" | "active.graphql-introspection" => (
            "Funções técnicas do servidor abertas sem necessidade",
            "Funções que o visitante não usa ficam disponíveis e dão mais caminhos para quem procura falhas.",
            "Desligar no servidor o que o site não usa.",
        ),
        "api.unauthenticated-endpoint" | "api.excessive-data" | "backend.supabase-rls"
        | "backend.supabase-storage" | "backend.firebase-database" | "backend.firebase-storage"
        | "backend.supabase-signup" => (
            "Dados do sistema acessíveis sem login",
            "Parte do sistema respondeu a um visitante sem senha. Dependendo do conteúdo, isso pode expor dados de clientes.",
            "Exigir login e conferir as permissões de cada área, começando pelas que guardam dados pessoais.",
        ),
        "api.openapi-no-auth" | "backend.supabase-schema" | "exposure.graphiql"
        | "exposure.swagger-ui" => API_DOCS,
        _ if taxonomy::is_api_spec(id) => API_DOCS,
        _ if id.starts_with("exposure.admin") => (
            "Tela de administração aberta na internet",
            "Qualquer pessoa pode chegar à tela de acesso e tentar adivinhar a senha.",
            "Limitar o acesso à equipe e usar senha forte com verificação em duas etapas.",
        ),
        // Pela mesma classificação do relatório técnico: repositório, cópia de segurança,
        // credenciais e registros.
        _ if id.starts_with("exposure.") && cwe == "CWE-527" => (
            "Código do site aberto na internet",
            "Quem baixar esses arquivos pode ver como o sistema foi feito e procurar senhas no histórico.",
            "Bloquear o acesso à pasta agora e trocar as senhas que já passaram por ela.",
        ),
        "exposure.sqlite-database" | "exposure.sqlite-db-sqlite3" | "exposure.sqlite-data-db" => {
            BACKUP
        }
        _ if id.starts_with("exposure.") && !id.starts_with("exposure.env") && cwe == "CWE-530" => {
            BACKUP
        }
        "exposure.ds-store" => FILES,
        _ if id.starts_with("exposure.") && matches!(cwe, "CWE-538" | "CWE-530") => (
            "Arquivo com senhas do sistema aberto na internet",
            "Esse tipo de arquivo costuma guardar senhas de banco de dados e de serviços. Qualquer pessoa pode baixá-lo.",
            "Tirar o arquivo do ar agora e trocar todas as senhas e chaves que estavam nele.",
        ),
        "exposure.source-map" | "exposure.package-json" | "exposure.package-lock"
        | "exposure.yarn-lock" | "exposure.composer-lock" | "exposure.crossdomain"
        | "exposure.directory-listing" => FILES,
        "exposure.wp-users" | "exposure.wp-xmlrpc" => (
            "WordPress facilita tentativas de adivinhar a senha",
            "O site mostra nomes de usuário ou aceita um tipo antigo de acesso, o que ajuda robôs a tentar senhas.",
            "Desligar a lista de usuários e o XML-RPC, e ativar a verificação em duas etapas.",
        ),
        _ if id.starts_with("exposure.") => (
            "Área interna do sistema aberta na internet",
            "Painéis e registros internos mostram o funcionamento do sistema e podem conter dados de clientes ou senhas.",
            "Bloquear o acesso público e deixar disponível só para a equipe.",
        ),
        "quality.title" => (
            "Página sem nome no Google e na aba do navegador",
            "O nome da página é o texto em que a pessoa clica no resultado da busca.",
            "Dar a cada página um nome próprio, com o serviço e o nome da empresa.",
        ),
        "quality.description" => (
            "Página sem texto de apresentação para o Google",
            "Sem um texto próprio, o Google escolhe sozinho o trecho que aparece no resultado, e ele pode não convidar ao clique.",
            "Escrever uma ou duas frases por página, dizendo o que o visitante encontra ali.",
        ),
        "quality.viewport" => (
            "Página não preparada para celular",
            "No celular, a página aparece reduzida como no computador, com letras pequenas.",
            "Ativar a adaptação para telas pequenas e conferir cada página no celular.",
        ),
        "quality.lang" => (
            "Idioma da página não informado",
            "Leitores de tela, usados por pessoas cegas, e tradutores automáticos podem ler o texto errado.",
            "Informar no código que a página está em português.",
        ),
        "quality.h1" => (
            "Página sem título principal",
            "O título principal diz ao visitante e ao Google do que a página trata.",
            "Colocar um título principal em cada página, com o assunto dela.",
        ),
        "quality.image-alt" => (
            "Imagens sem descrição",
            "Quem usa leitor de tela não sabe o que a imagem mostra, e o Google Imagens tem menos informação sobre ela.",
            "Escrever uma descrição curta para cada imagem que traz informação.",
        ),
        "quality.social-preview" => (
            "Link sem prévia completa no WhatsApp e nas redes",
            "Quando alguém compartilha o site, o link pode aparecer sem imagem ou sem título e chamar menos atenção.",
            "Definir a imagem, o título e o texto que aparecem no compartilhamento.",
        ),
        "quality.noindex" => (
            "Página inicial escondida do Google",
            "O site pede aos buscadores para não aparecer nos resultados.",
            "Se o site é público, retirar esse bloqueio e pedir ao Google para visitar o site de novo.",
        ),
        _ => return None,
    })
}

const API_DOCS: Plain = (
    "Mapa técnico do sistema visível",
    "A documentação interna mostra os caminhos do sistema para qualquer pessoa. Não é invasão, mas facilita a procura por falhas.",
    "Se a documentação não precisa ser pública, exigir login para vê-la.",
);
const BACKUP: Plain = (
    "Cópia do site ou do banco de dados aberta na internet",
    "Qualquer pessoa pode baixar o arquivo, que pode conter dados de clientes e senhas.",
    "Apagar o arquivo do servidor agora, guardar cópias fora do site e trocar as senhas que estavam nele.",
);
const FILES: Plain = (
    "Arquivos técnicos que não precisam ser públicos",
    "Eles mostram como o site foi montado e quais programas usa.",
    "Retirar esses arquivos do site publicado ou bloquear o acesso.",
);

#[derive(Debug)]
struct Item {
    priority: Priority,
    rank: u8,
    title: String,
    why: String,
    fix: String,
    /// Todos os achados do item são suspeitas (ou chaves, que nunca são testadas).
    to_confirm: bool,
    places: Vec<String>,
    technical: Vec<String>,
}

/// Caminho dentro do site (`/assets/app.js`), sem query: ela pode carregar dados.
fn place(location: &str) -> Option<String> {
    let rest = match location.split_once("://") {
        Some((_, rest)) => &rest[rest.find('/').unwrap_or(rest.len())..],
        None => location.strip_prefix("[origem ocultada]")?,
    };
    let path = rest.split(['?', '#']).next().unwrap_or_default();
    Some(match path {
        "" | "/" => "página inicial".into(),
        p => p.to_string(),
    })
}

fn push_new(list: &mut Vec<String>, value: String) {
    if !value.is_empty() && !list.contains(&value) {
        list.push(value);
    }
}

fn items(scan: &Scan) -> Vec<Item> {
    let mut out: Vec<Item> = vec![];
    for f in scan
        .findings
        .iter()
        .filter(|f| f.status.counts() && !technical_only(&f.detector_id))
    {
        let id = f.detector_id.as_str();
        let (title, why, fix) = match plain(id) {
            Some((t, w, x)) => (t.to_string(), w.to_string(), x.to_string()),
            None => (f.title.clone(), f.impact.clone(), f.recommendation.clone()),
        };
        let priority = Priority::of(f);
        let rank = severity_rank(&f.severity);
        let unsure = f.status != FindingStatus::Confirmed
            && (f.confidence == Confidence::Tentative || is_secret(id));
        let index = match out.iter().position(|i| i.title == title) {
            Some(index) => index,
            None => {
                out.push(Item {
                    priority,
                    rank,
                    title,
                    why,
                    fix,
                    to_confirm: true,
                    places: vec![],
                    technical: vec![],
                });
                out.len() - 1
            }
        };
        let item = &mut out[index];
        item.priority = item.priority.min(priority);
        item.rank = item.rank.max(rank);
        item.to_confirm &= unsure;
        // SPF e DMARC são do domínio, não de uma página.
        if !id.starts_with("email.") {
            if let Some(p) = place(&f.location) {
                push_new(&mut item.places, p);
            }
        }
        // A evidência só entra onde diz o que corrigir; chaves já vêm mascaradas nela.
        let detailed = is_secret(id)
            || taxonomy::is_quality(id)
            || matches!(
                id,
                "page.outdated-library"
                    | "headers.outdated-software"
                    | "tech.known-vulnerability"
                    | "page.public-key"
                    | "tls.expiry"
            );
        let evidence = f.evidence.trim();
        push_new(
            &mut item.technical,
            if detailed && !evidence.is_empty() {
                if taxonomy::is_quality(id) {
                    evidence.to_string()
                } else {
                    format!("{}: {evidence}", f.title)
                }
            } else {
                f.title.clone()
            },
        );
    }
    out.sort_by(|a, b| a.priority.cmp(&b.priority).then(b.rank.cmp(&a.rank)));
    out
}

/// O que foi verificado e passou. Um erro ou achado no mesmo grupo tira a linha.
fn strengths(scan: &Scan) -> Vec<String> {
    let passed = |matches: &dyn Fn(&str) -> bool| {
        let checks: Vec<_> = scan
            .checks
            .iter()
            .filter(|c| matches(&c.detector_id))
            .collect();
        let count = checks
            .iter()
            .filter(|c| c.status == CheckStatus::Passed)
            .count();
        let clean = !checks.iter().any(|c| c.status == CheckStatus::Error)
            && !scan
                .findings
                .iter()
                .any(|f| f.status.counts() && matches(&f.detector_id));
        if clean {
            count
        } else {
            0
        }
    };
    let found = |id: &str| {
        scan.findings
            .iter()
            .any(|f| f.status.counts() && f.detector_id == id)
    };
    let mut out = vec![];
    let https = scan
        .observations
        .last()
        .is_some_and(|o| o.url.starts_with("https://"));
    if https && !found("tls.invalid-certificate") {
        out.push("O site abre com conexão segura (HTTPS).".into());
    }
    if passed(&|id| id == "tls.expiry") > 0 {
        out.push("O certificado de segurança está dentro da validade.".into());
    }
    let exposures = passed(&|id| {
        id.starts_with("exposure.")
            && !matches!(
                id,
                "exposure.source-map" | "exposure.source-map-secret" | "exposure.admin-wp-login"
            )
    });
    if exposures > 0 {
        out.push(format!(
            "Nenhum dos {exposures} arquivos e painéis sensíveis procurados estava aberto."
        ));
    }
    let analyzed = |id: &str| {
        scan.checks
            .iter()
            .any(|c| c.detector_id == id && c.status == CheckStatus::Passed)
    };
    if passed(&is_secret) > 0
        && scan
            .checks
            .iter()
            .any(|c| c.detector_id == "page.content" && c.status != CheckStatus::Error)
    {
        out.push("Nenhuma senha ou chave conhecida apareceu no código analisado.".into());
    }
    if analyzed("cookies.attributes")
        && passed(&|id| id.starts_with("cookies.")) > 0
        && scan.observations.iter().any(|o| !o.cookies.is_empty())
    {
        out.push("Os cookies observados usam as proteções esperadas.".into());
    }
    if analyzed("email.spf")
        && analyzed("email.dmarc")
        && passed(&|id| id.starts_with("email.")) > 0
    {
        out.push("O domínio tem proteção contra e-mails falsos (SPF e DMARC).".into());
    }
    if passed(&taxonomy::is_quality) > 0 {
        out.push(
            "A página inicial tem os itens básicos para busca, celular e acessibilidade.".into(),
        );
    }
    out
}

const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const LEFT: f32 = 54.0;
const WIDTH: f32 = PAGE_W - 2.0 * LEFT;
const BOTTOM: f32 = 64.0;

/// Larguras AFM da Helvetica para ASCII 32–126 (milésimos do corpo).
const REGULAR: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
const BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

fn char_width(byte: u8, bold: bool) -> u16 {
    let table = if bold { &BOLD } else { &REGULAR };
    // Letras acentuadas têm a largura da letra base.
    let base = match byte {
        32..=126 => byte,
        0xC0..=0xC5 => b'A',
        0xC7 => b'C',
        0xC8..=0xCB => b'E',
        0xCC..=0xCF => b'I',
        0xD1 => b'N',
        0xD2..=0xD6 => b'O',
        0xD9..=0xDC => b'U',
        0xE0..=0xE5 => b'a',
        0xE7 => b'c',
        0xE8..=0xEB => b'e',
        0xEC..=0xEF => b'i',
        0xF1 => b'n',
        0xF2..=0xF6 => b'o',
        0xF9..=0xFC => b'u',
        0x85 | 0x97 => return 1000,
        0x95 => return 350,
        0xB7 => return 278,
        _ => return 600,
    };
    table[(base - 32) as usize]
}

fn width(text: &str, size: f32, bold: bool) -> f32 {
    ansi(text)
        .iter()
        .map(|b| f32::from(char_width(*b, bold)))
        .sum::<f32>()
        * size
        / 1000.0
}

fn wrap(text: &str, size: f32, bold: bool, max: f32) -> Vec<String> {
    let mut lines = vec![];
    let mut line = String::new();
    for word in text.split_whitespace() {
        let candidate = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if width(&candidate, size, bold) <= max {
            line = candidate;
            continue;
        }
        if !line.is_empty() {
            lines.push(std::mem::take(&mut line));
        }
        // Endereço ou nome de arquivo maior que a linha: quebra no meio.
        for c in word.chars() {
            line.push(c);
            if width(&line, size, bold) > max {
                line.pop();
                lines.push(std::mem::take(&mut line));
                line.push(c);
            }
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Páginas em construção; `y` é a próxima linha de base livre, de cima para baixo.
struct Canvas {
    pages: Vec<Vec<Operation>>,
    y: f32,
}

impl Canvas {
    fn new() -> Self {
        Self {
            pages: vec![vec![]],
            y: PAGE_H - 60.0,
        }
    }
    fn ops(&mut self) -> &mut Vec<Operation> {
        self.pages.last_mut().expect("sempre há uma página")
    }
    /// Abre outra página se não couber `height` nesta.
    fn reserve(&mut self, height: f32) {
        if self.y - height < BOTTOM {
            self.pages.push(vec![]);
            self.y = PAGE_H - 60.0;
        }
    }
    fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: Rgb) {
        self.ops().extend([
            Operation::new("rg", vec![color.0.into(), color.1.into(), color.2.into()]),
            Operation::new("re", vec![x.into(), y.into(), w.into(), h.into()]),
            Operation::new("f", vec![]),
        ]);
    }
    fn text(&mut self, x: f32, y: f32, value: &str, size: f32, bold: bool, color: Rgb) {
        text(self.ops(), x, y, value, size, bold, color);
    }
    /// Parágrafo a partir de `y`, com quebra de página linha a linha.
    fn paragraph(&mut self, x: f32, value: &str, size: f32, bold: bool, color: Rgb) {
        let leading = size * 1.42;
        for line in wrap(value, size, bold, LEFT + WIDTH - x) {
            self.reserve(leading);
            self.y -= leading;
            let y = self.y;
            self.text(x, y, &line, size, bold, color);
        }
    }
    fn gap(&mut self, height: f32) {
        self.y -= height;
    }
    fn heading(&mut self, value: &str, keep: f32) {
        self.gap(22.0);
        self.reserve(26.0 + keep);
        self.paragraph(LEFT, value, 15.0, true, INK);
        self.gap(4.0);
    }
}

fn text(ops: &mut Vec<Operation>, x: f32, y: f32, value: &str, size: f32, bold: bool, color: Rgb) {
    ops.extend([
        Operation::new("BT", vec![]),
        Operation::new("rg", vec![color.0.into(), color.1.into(), color.2.into()]),
        Operation::new(
            "Tf",
            vec![if bold { "F2" } else { "F1" }.into(), size.into()],
        ),
        Operation::new("Td", vec![x.into(), y.into()]),
        Operation::new(
            "Tj",
            vec![Object::String(ansi(value), StringFormat::Literal)],
        ),
        Operation::new("ET", vec![]),
    ]);
}

fn count_label(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// `2026-12-11T…` → `11/12/2026`.
fn date(rfc3339: &str) -> String {
    match (rfc3339.get(..4), rfc3339.get(5..7), rfc3339.get(8..10)) {
        (Some(y), Some(m), Some(d)) => format!("{d}/{m}/{y}"),
        _ => rfc3339.to_string(),
    }
}

/// Endereço para o título, ou texto neutro quando o relatório foi salvo com dados ocultados.
fn site_name(project: &Project, scan: &Scan) -> String {
    let url = &scan.config.url;
    match url.split_once("://") {
        Some((_, rest)) => rest.split('/').next().unwrap_or(rest).to_string(),
        None if project.name.starts_with('[') => "Site auditado".into(),
        None => project.name.clone(),
    }
}

fn verdict(items: &[Item]) -> String {
    let n = |p| items.iter().filter(|i| i.priority == p).count();
    let (urgent, important, recommended) = (
        n(Priority::Urgent),
        n(Priority::Important),
        n(Priority::Recommended),
    );
    if urgent > 0 {
        format!(
            "{} de atenção imediata. Comece por aí antes de qualquer outra mudança no site.",
            count_label(urgent, "ponto precisa", "pontos precisam")
        )
    } else if important > 0 {
        format!(
            "Nada urgente foi encontrado, mas {} de correção nas próximas semanas.",
            count_label(important, "ponto precisa", "pontos precisam")
        )
    } else if recommended > 0 {
        "Nada urgente foi encontrado. Há ajustes que deixam o site mais protegido.".into()
    } else {
        "Nenhum problema de segurança foi encontrado no que foi verificado.".into()
    }
}

/// Gera o PDF para o cliente. `prepared_by` (nome, empresa, contato) sai no cabeçalho e no
/// rodapé. Só auditorias concluídas: uma parcial daria ao cliente uma falsa ideia de cobertura.
pub fn render(
    project: &Project,
    scan: &Scan,
    prepared_by: Option<&str>,
) -> Result<Vec<u8>, String> {
    if scan.status != ScanStatus::Completed {
        return Err("O PDF para o cliente só sai de uma auditoria concluída.".into());
    }
    let items = items(scan);
    let site = site_name(project, scan);
    let author = prepared_by.map(str::trim).filter(|a| !a.is_empty());
    let mut c = Canvas::new();

    c.paragraph(LEFT, "Auditoria do site", 11.0, false, MUTED);
    c.gap(4.0);
    c.paragraph(LEFT, &site, 25.0, true, INK);
    c.gap(3.0);
    let mut byline = format!("Feita em {}", date(&scan.started_at));
    if let Some(a) = author {
        byline.push_str(&format!(" por {a}"));
    }
    c.paragraph(LEFT, &byline, 10.5, false, MUTED);
    c.gap(18.0);

    // Resumo: nota, frase e contagem por prioridade.
    c.paragraph(LEFT, &verdict(&items), 13.0, true, INK);
    c.gap(12.0);
    if let Some(risk) = &scan.risk {
        let y = c.y - 12.0;
        c.text(LEFT, y, "Nota de segurança", 10.5, false, MUTED);
        let score = format!("{} de 100", risk.score);
        c.text(LEFT + 100.0, y, &score, 12.0, true, INK);
        let (x, w) = (LEFT + 176.0, WIDTH - 176.0);
        c.rect(x, y - 0.5, w, 9.0, LINE);
        let color = match risk.score {
            0..=59 => Priority::Urgent.color(),
            60..=74 => Priority::Important.color(),
            _ => Priority::Improvement.color(),
        };
        c.rect(
            x,
            y - 0.5,
            w * f32::from(risk.score.min(100)) / 100.0,
            9.0,
            color,
        );
        c.y = y - 8.0;
    }
    c.gap(10.0);
    let tile = WIDTH / 4.0;
    let top = c.y;
    c.rect(LEFT, top - 54.0, WIDTH, 54.0, SOFT);
    for (i, p) in Priority::ALL.into_iter().enumerate() {
        let n = items.iter().filter(|x| x.priority == p).count();
        let x = LEFT + tile * i as f32 + 14.0;
        let color = if n > 0 { p.color() } else { MUTED };
        c.text(x, top - 26.0, &n.to_string(), 19.0, true, color);
        let label = match (p, n) {
            (_, 1) => p.label().to_string(),
            _ => format!("{}s", p.label()),
        };
        c.text(x, top - 42.0, &label, 10.0, false, INK);
    }
    c.y = top - 54.0;

    let good = strengths(scan);
    if !good.is_empty() {
        c.heading("O que já está bom", 20.0);
        for g in &good {
            c.reserve(18.0);
            let y = c.y - 14.2;
            c.text(
                LEFT,
                y,
                "\u{2022}",
                10.5,
                true,
                Priority::Improvement.color(),
            );
            c.paragraph(LEFT + 14.0, g, 10.5, false, INK);
            c.gap(2.0);
        }
    }

    for p in Priority::ALL {
        let group: Vec<&Item> = items.iter().filter(|i| i.priority == p).collect();
        if group.is_empty() {
            continue;
        }
        // O título nunca fica sozinho no fim da página: leva junto o primeiro item.
        c.heading(p.heading(), 24.0 + item_height(group[0]));
        c.paragraph(LEFT, p.deadline(), 10.0, false, MUTED);
        c.gap(6.0);
        for item in group {
            draw_item(&mut c, item);
        }
    }

    c.heading("Próximos passos", 90.0);
    let mut steps = vec![];
    if items.iter().any(|i| i.priority == Priority::Urgent) {
        steps.push("Resolver os itens urgentes e trocar as senhas ou chaves envolvidas.");
    }
    if items
        .iter()
        .any(|i| matches!(i.priority, Priority::Important | Priority::Recommended))
    {
        steps.push("Agendar os demais ajustes de segurança, na ordem deste relatório.");
    }
    if items.iter().any(|i| i.priority == Priority::Improvement) {
        steps.push("Incluir as melhorias na próxima atualização do site.");
    }
    steps.push(if items.is_empty() {
        "Repetir a auditoria a cada mudança importante no site."
    } else {
        "Repetir a auditoria depois das correções, para confirmar que funcionaram."
    });
    for (i, step) in steps.iter().enumerate() {
        c.reserve(18.0);
        let y = c.y - 14.9;
        c.text(LEFT, y, &format!("{}.", i + 1), 10.5, true, INK);
        c.paragraph(LEFT + 16.0, step, 10.5, false, INK);
        c.gap(2.0);
    }

    c.heading("O que foi verificado", 60.0);
    for line in coverage(scan, &items) {
        // Parágrafo inteiro na mesma página: uma linha solta na última parece erro.
        c.reserve(wrap(&line, 9.5, false, WIDTH).len() as f32 * 9.5 * 1.42);
        c.paragraph(LEFT, &line, 9.5, false, MUTED);
        c.gap(5.0);
    }
    finish(c, &site, author)
}

/// Linha técnica do item, para quem vai corrigir.
fn details(item: &Item) -> String {
    let mut places = item.places.iter().take(3).cloned().collect::<Vec<_>>();
    if item.places.len() > 3 {
        places.push(format!("mais {}", item.places.len() - 3));
    }
    let mut technical = item
        .technical
        .iter()
        .take(6)
        .map(|t| t.trim_end_matches('.').to_string())
        .collect::<Vec<_>>();
    if item.technical.len() > 6 {
        technical.push(format!("mais {}", item.technical.len() - 6));
    }
    format!(
        "Para o desenvolvedor: {}.{}",
        technical.join("; "),
        if places.is_empty() {
            String::new()
        } else {
            format!(" Onde: {}.", places.join(", "))
        }
    )
}

/// Altura do item, para mantê-lo inteiro na mesma página sempre que couber.
fn item_height(item: &Item) -> f32 {
    let height =
        |t: &str, size: f32, bold: bool| wrap(t, size, bold, WIDTH).len() as f32 * size * 1.42;
    let total = 40.0
        + height(&item.title, 12.0, true)
        + height(&item.why, 10.5, false)
        + height(&format!("O que fazer: {}", item.fix), 10.5, false)
        + height(&details(item), 9.0, false);
    total.min(PAGE_H - 60.0 - BOTTOM)
}

fn draw_item(c: &mut Canvas, item: &Item) {
    c.reserve(item_height(item));
    let y = c.y;
    c.rect(LEFT, y, WIDTH, 0.7, LINE);
    c.gap(8.0);
    if item.to_confirm {
        c.paragraph(LEFT, "A confirmar", 9.0, true, item.priority.color());
    }
    c.paragraph(LEFT, &item.title, 12.0, true, INK);
    c.gap(2.0);
    c.paragraph(LEFT, &item.why, 10.5, false, INK);
    c.gap(3.0);
    c.paragraph(
        LEFT,
        &format!("O que fazer: {}", item.fix),
        10.5,
        false,
        INK,
    );
    c.gap(3.0);
    c.paragraph(LEFT, &details(item), 9.0, false, MUTED);
    c.gap(9.0);
}

fn coverage(scan: &Scan, items: &[Item]) -> Vec<String> {
    let config = &scan.config;
    let mut done = vec!["conexão segura", "configuração do servidor", "cookies"];
    if config.discovery {
        done.extend([
            "arquivos expostos",
            "chaves vazadas no código",
            "páginas e formulários",
            "tecnologias usadas",
            "itens básicos de busca, celular e acessibilidade",
        ]);
    }
    if config.active_checks {
        done.push("testes que não alteram dados");
    }
    let last = done.pop().unwrap_or_default();
    let mut out = vec![format!(
        "Verificação automatizada, feita com autorização declarada por quem a executou: {} e {last}. {} em {} ao site.",
        done.join(", "),
        count_label(
            scan.inventory.pages.len().max(1),
            "página analisada",
            "páginas analisadas"
        ),
        count_label(scan.request_count as usize, "acesso", "acessos"),
    )];
    if !config.discovery {
        out.push("Esta foi uma auditoria rápida: arquivos expostos e chaves no código não foram procurados.".into());
    }
    if scan.blocked_redirect.is_some() {
        out.push("O site encaminhou para outro endereço, que não foi auditado. O resultado vale só para o endereço acima.".into());
    }
    let inconclusive = scan
        .checks
        .iter()
        .filter(|x| x.status == CheckStatus::Error)
        .count();
    if inconclusive > 0 {
        out.push(format!(
            "{} sem conclusão, por falta de resposta ou por tamanho do conteúdo.",
            count_label(inconclusive, "verificação ficou", "verificações ficaram")
        ));
    }
    if items.iter().any(|i| i.to_confirm) {
        out.push("\"A confirmar\" indica um sinal que precisa ser conferido por uma pessoa antes da correção.".into());
    }
    let notes = scan
        .findings
        .iter()
        .filter(|f| f.status.counts() && technical_only(&f.detector_id))
        .count();
    if notes > 0 {
        out.push(format!(
            "{} sem ação necessária {} só no relatório técnico.",
            count_label(notes, "observação", "observações"),
            if notes == 1 { "está" } else { "estão" }
        ));
    }
    out.push(format!(
        "A nota é um resumo interno para comparar auditorias. Áreas com login e regras do negócio não foram testadas, e nenhum resultado garante que o site esteja livre de falhas. Feito com Qypher {}.",
        scan.engine_version
    ));
    out
}

fn finish(canvas: Canvas, site: &str, author: Option<&str>) -> Result<Vec<u8>, String> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let mut font = |name: &str| {
        doc.add_object(dictionary! {"Type"=>"Font","Subtype"=>"Type1","BaseFont"=>name,"Encoding"=>"WinAnsiEncoding"})
    };
    let (regular, bold) = (font("Helvetica"), font("Helvetica-Bold"));
    let resources = doc.add_object(dictionary! {"Font"=>dictionary!{"F1"=>regular,"F2"=>bold}});
    let total = canvas.pages.len();
    let mut kids = vec![];
    for (i, mut operations) in canvas.pages.into_iter().enumerate() {
        let number = format!("{} de {total}", i + 1);
        let left = match author {
            Some(a) => format!("{site} \u{00B7} {a}"),
            None => site.to_string(),
        };
        // Identificação longa não pode invadir o número da página.
        let left = wrap(&left, 8.5, false, WIDTH - 60.0)
            .into_iter()
            .next()
            .unwrap_or_default();
        text(&mut operations, LEFT, 36.0, &left, 8.5, false, MUTED);
        let x = LEFT + WIDTH - width(&number, 8.5, false);
        text(&mut operations, x, 36.0, &number, 8.5, false, MUTED);
        let content = Content { operations }
            .encode()
            .map_err(|_| "Falha ao montar o PDF.")?;
        let content = doc.add_object(Stream::new(dictionary! {}, content));
        let page = doc.add_object(dictionary! {"Type"=>"Page","Parent"=>pages_id,"Contents"=>content,"Resources"=>resources,"MediaBox"=>vec![0.into(),0.into(),595.into(),842.into()]});
        kids.push(page.into());
    }
    doc.objects.insert(
        pages_id,
        dictionary! {"Type"=>"Pages","Kids"=>kids,"Count"=>total as i64}.into(),
    );
    let catalog = doc.add_object(dictionary! {
        "Type"=>"Catalog","Pages"=>pages_id,
        "Lang"=>Object::string_literal("pt-BR"),
        "ViewerPreferences"=>dictionary!{"DisplayDocTitle"=>true},
    });
    doc.trailer.set("Root", catalog);
    // UTF-16 com BOM: o título do documento aceita acento em qualquer leitor.
    let mut title = vec![0xFE, 0xFF];
    title.extend(
        format!("Auditoria do site {site}")
            .encode_utf16()
            .flat_map(u16::to_be_bytes),
    );
    let info =
        doc.add_object(dictionary! {"Title"=>Object::String(title, StringFormat::Hexadecimal)});
    doc.trailer.set("Info", info);
    doc.compress();
    let mut out = vec![];
    doc.save_to(&mut out)
        .map_err(|_| "Falha ao montar o PDF.".to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scanner_core::{CheckResult, ScanConfig};

    fn finding(id: &str, path: &str, severity: Severity, evidence: &str) -> Finding {
        Finding::at(
            id,
            &format!("https://loja.example{path}"),
            &format!("Título de {id}"),
            severity,
            evidence,
            "Impacto próprio",
            "Correção própria",
            "ref",
        )
    }

    fn scan(findings: Vec<Finding>) -> (Project, Scan) {
        let project = Project {
            id: "p".into(),
            name: "loja.example".into(),
            url: "https://loja.example/".into(),
            created_at: "now".into(),
        };
        let mut s = Scan::new(ScanConfig {
            project_id: "p".into(),
            url: "https://loja.example/".into(),
            authorized: true,
            allow_private: false,
            path_prefix: "/".into(),
            max_requests: 250,
            max_redirects: 5,
            timeout_seconds: 10,
            discovery: true,
            active_checks: true,
            external_hosts: vec![],
            allow_osv: true,
            authorization: None,
        });
        s.started_at = "2026-12-11T10:00:00Z".into();
        s.status = ScanStatus::Completed;
        s.findings = findings;
        s.risk = Some(scanner_core::risk::risk(&s.findings));
        (project, s)
    }

    fn pdf_text(bytes: &[u8]) -> String {
        let doc = Document::load_mem(bytes).unwrap();
        let pages: Vec<u32> = doc.get_pages().keys().copied().collect();
        doc.extract_text(&pages)
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn related_findings_become_one_item_in_priority_order() {
        let (_, s) = scan(vec![
            finding("quality.title", "/", Severity::Unrated, "Sem <title>."),
            finding("headers.csp", "/", Severity::Low, "e"),
            finding("headers.nosniff", "/", Severity::Low, "e"),
            finding("tls.legacy-version", "/", Severity::Medium, "e"),
            finding("exposure.env", "/.env", Severity::High, "e"),
            finding("infra.edge", "/", Severity::Info, "e"),
        ]);
        let list = items(&s);
        let order: Vec<_> = list.iter().map(|i| i.priority).collect();
        assert_eq!(
            order,
            [
                Priority::Urgent,
                Priority::Important,
                Priority::Recommended,
                Priority::Improvement
            ]
        );
        assert_eq!(list[0].places, ["/.env"]);
        assert_eq!(list[2].technical.len(), 2, "os dois cabeçalhos num item só");
        assert!(!list[2].to_confirm);
        assert_eq!(
            list[3].title,
            "Página sem nome no Google e na aba do navegador"
        );
    }

    #[test]
    fn exposures_are_described_by_what_they_leak() {
        for (id, title) in [
            ("exposure.env", "Arquivo com senhas"),
            ("exposure.env-backup", "Arquivo com senhas"),
            ("exposure.aws-credentials", "Arquivo com senhas"),
            ("exposure.git-head", "Código do site"),
            ("exposure.dump-sql", "Cópia do site"),
            ("exposure.backup-zip", "Cópia do site"),
            ("exposure.sqlite-data-db", "Cópia do site"),
            ("exposure.laravel-log", "Área interna"),
            ("exposure.phpinfo", "Área interna"),
            ("exposure.package-lock", "Arquivos técnicos"),
            ("exposure.ds-store", "Arquivos técnicos"),
            ("exposure.swagger", "Mapa técnico"),
            ("exposure.admin-adminer", "Tela de administração"),
        ] {
            assert!(plain(id).unwrap().0.starts_with(title), "{id}");
        }
        assert!(plain("detector.novo").is_none());
    }

    #[test]
    fn secrets_are_masked_marked_to_confirm_and_queries_are_dropped() {
        let mut secret = finding(
            "page.bundle-secret",
            "/app.js?token=nao-pode-sair",
            Severity::High,
            "chave de acesso AWS [AKIA…(20 caracteres)]",
        );
        secret.sample = Some("amostra-nunca-sai".into());
        let (p, s) = scan(vec![secret]);
        let text = pdf_text(&render(&p, &s, Some("Estúdio Exemplo")).unwrap());
        for expected in [
            "loja.example",
            "11/12/2026",
            "Estúdio Exemplo",
            "A confirmar",
            "/app.js",
            "AKIA",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        assert!(!text.contains("nao-pode-sair") && !text.contains("amostra-nunca-sai"));
    }

    #[test]
    fn strengths_need_a_passed_check_and_no_error_or_finding() {
        let check = |id: &str, status| CheckResult {
            detector_id: id.into(),
            detector_version: "1".into(),
            resource: "https://loja.example/".into(),
            status,
            reason: String::new(),
            findings: vec![],
            not_applicable: false,
        };
        let (_, mut s) = scan(vec![]);
        assert!(strengths(&s).is_empty(), "sem verificação, sem elogio");
        s.checks = vec![
            check("exposure.env", CheckStatus::Passed),
            check("exposure.git-head", CheckStatus::Passed),
        ];
        assert!(strengths(&s)[0].contains("Nenhum dos 2"));
        s.checks
            .push(check("exposure.htpasswd", CheckStatus::Error));
        assert!(
            strengths(&s).is_empty(),
            "cobertura incompleta não vira elogio"
        );
    }

    #[test]
    fn incomplete_audits_are_refused_and_false_positives_stay_out() {
        let mut fp = finding("exposure.env", "/.env", Severity::High, "e");
        fp.status = FindingStatus::FalsePositive;
        let (p, mut s) = scan(vec![fp]);
        let text = pdf_text(&render(&p, &s, None).unwrap());
        assert!(text.contains("Nenhum problema de segurança"), "{text}");
        assert!(!text.contains("Arquivo com senhas"));
        s.status = ScanStatus::Cancelled;
        assert!(render(&p, &s, None).is_err());
    }

    #[test]
    fn long_words_break_and_lines_fit_the_page() {
        let long = format!("/{}", "a".repeat(400));
        let lines = wrap(&long, 9.0, false, WIDTH);
        assert!(lines.len() > 1);
        assert_eq!(lines.concat(), long);
        assert!(lines.iter().all(|l| width(l, 9.0, false) <= WIDTH));
        let many = (0..60)
            .map(|i| finding(&format!("novo.{i}"), &long, Severity::Medium, "e"))
            .map(|mut f| {
                f.title = format!("Achado {}", f.id);
                f
            })
            .collect();
        let (p, s) = scan(many);
        let doc = Document::load_mem(&render(&p, &s, None).unwrap()).unwrap();
        assert!(doc.get_pages().len() > 5);
    }
}
