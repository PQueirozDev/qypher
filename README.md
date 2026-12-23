<p align="center">
  <img src="site/public/assets/qypher-wordmark.png" width="300" alt="Logo do Qypher em pixel art: escudo em forma de Q com prompt de terminal e o nome qypher" />
</p>

# Qypher

**De VibeCoders para VibeCoders.**

**Auditoria de segurança do seu site pelo terminal.** O Qypher encontra arquivos expostos, chaves vazadas no front-end, banco aberto, falhas de configuração e riscos para quem visita o site, e explica em português como corrigir. Roda no seu computador: sem conta, sem telemetria, sem servidor e sem nenhuma IA conectada.

- **Site:** https://qypher.pqueirozdev.com.br
- **Versões:** https://github.com/PQueirozDev/qypher/releases

![Sessão real do qypher no PowerShell auditando a fixture local](docs/images/terminal.png)

_Captura real: `qypher` contra a fixture local incluída no repositório (`examples/fixture-server.mjs`)._

## Instalar

**Windows (PowerShell):**

```powershell
irm https://qypher.pqueirozdev.com.br/install.ps1 | iex
```

**Linux e macOS:**

```sh
curl -fsSL https://qypher.pqueirozdev.com.br/install.sh | sh
```

O instalador baixa o executável da última release do GitHub, confere o SHA-256 publicado junto e instala só para o seu usuário, sem administrador. No Windows ele vai para `%LOCALAPPDATA%\Programs\Qypher\bin`, entra no PATH do usuário e ativa o Tab no perfil do PowerShell (`$env:QYPHER_NO_PATH = 1` e `$env:QYPHER_NO_COMPLETION = 1` pulam cada parte). No Linux e no macOS ele vai para `~/.local/bin` e não altera arquivos do shell. Leia os scripts antes, se quiser: [install.ps1](site/public/install.ps1) e [install.sh](site/public/install.sh).

Para desinstalar no Windows:

```powershell
& ([scriptblock]::Create((irm https://qypher.pqueirozdev.com.br/install.ps1))) -Uninstall
```

No Linux e no macOS, basta `rm ~/.local/bin/qypher`.

Também dá para baixar à mão na página de [releases](https://github.com/PQueirozDev/qypher/releases): `qypher-windows-x64.exe`, `qypher-linux-x64` e `qypher-macos-universal`, cada um com um `.sha256` ao lado. No macOS, um arquivo baixado pelo navegador precisa de `xattr -d com.apple.quarantine qypher-macos-universal`.

## Usar

Abra o terminal em qualquer pasta e digite:

```powershell
qypher
```

Para a auditoria completa de um site em uma única chamada:

```powershell
qypher auditar meu-site.com
```

Ela procura arquivos expostos e chaves vazadas, confere a segurança do servidor, dos cookies e do e-mail, faz os testes ativos, consulta falhas conhecidas das bibliotecas (OSV) e aponta melhorias de busca, celular e acessibilidade, em até 250 requisições. No fim, pergunta se você quer o **PDF para o cliente**.

### PDF para o cliente

Explica em linguagem comum o que precisa melhorar, em ordem de prioridade, com o que já está bom e os próximos passos. Problemas com a mesma causa viram um item só, e cada item traz uma linha técnica para quem vai corrigir. Chaves saem mascaradas.

```powershell
qypher auditar meu-site.com --cliente auditoria.pdf --por "Seu nome ou empresa"
qypher view relatorio.json --cliente auditoria.pdf      # de um relatório salvo
```

Na sessão interativa, `/cliente` gera o PDF da última auditoria e lembra a sua assinatura. Diferente dos outros relatórios, ele mostra o endereço do site. O `--pdf` continua sendo o relatório técnico.

### Atalho `derrube`

`qypher derrube https://meu-site.com` liga a varredura profunda e os testes ativos, sem o OSV (o nome é um atalho de auditoria, não um ataque). Ele mantém a confirmação de autorização, o escopo, os limites de requisições e as proteções de rede. Não tenta derrubar o serviço, não faz flood/DDoS, não força login e não extrai dados. Também aceita as opções de relatório (`--html`, `--json`, `--pdf`, `--sarif`) e de escopo (`--path`).

### Sessão interativa

Cole o endereço do site e confirme que você tem autorização para auditá-lo. Os comandos começam com `/`, e a lista aparece enquanto você digita (↑↓ escolhe, Tab completa):

| Comando | O que faz |
|---|---|
| `meusite.com.br` | auditoria rápida: página e cabeçalhos (5 requisições) |
| `/auditar meusite.com.br` | auditoria completa; no fim, oferece o PDF para o cliente |
| `/cliente` | PDF da última auditoria para enviar ao cliente |
| `/profunda meusite.com.br` | arquivos expostos, segredos em bundles JS e source maps (até 200 requisições) |
| `/achados`, `/detalhe 3` | lista os achados e explica um deles: evidência, impacto e correção |
| `/prompt claude` | copia um prompt de correção para colar no seu assistente de código (ou `codex`) |
| `/relatorio html` | salva o relatório (também `pdf`, `json`, `sarif`); `/abrir` abre o último |
| `/historico` | auditorias anteriores; a próxima do mesmo site mostra o que é novo e o que foi resolvido |
| `/ajuda` | todos os comandos e atalhos |

Ctrl+C cancela a auditoria em andamento e, duas vezes no prompt, sai.

O `/prompt` só copia texto: o Qypher não envia nada a nenhuma IA. Você cola onde quiser.

### Sem a sessão interativa

```powershell
qypher auditar meu-site.com --authorized --cliente auditoria.pdf        # completa, com PDF do cliente
qypher scan https://meu-site.com --authorized                          # rápida
qypher scan https://meu-site.com --authorized --deep --html relatorio.html
qypher scan https://meu-site.com --authorized --deep --allow-host abcdefghijklmnopqrst.supabase.co
qypher scan http://127.0.0.1:8877/ --authorized --private --deep --active --json -
qypher source . --authorized --sarif codigo.sarif                       # código antes do deploy
qypher history                                                          # auditorias salvas
qypher prompt --for claude --copy                                       # prompt da última auditoria
qypher view relatorio.json --html relatorio.html                        # reabre e converte
qypher diff antes.json depois.json                                      # novos, resolvidos e presentes
qypher doctor                                                           # PATH, cores, ícones e Tab
qypher help
```

Os comandos também aceitam nomes em português: `codigo`, `ver`, `comparar`, `historico`, `diagnostico`, `ajuda`, e as opções também (`--autorizado`, `--profundo`, `--ativo`, `--permitir-host`).

- Sem `--authorized`, o terminal pergunta; fora de um terminal (CI), recusa.
- `--deep` usa até 200 requisições (teto de 250 com `--max-requests`). Com respostas 429, o Qypher respeita o `Retry-After` e reduz o ritmo.
- `--allow-host` autoriza testar só aquele projeto Supabase/Firebase, só com leitura, e só se ele aparecer no site.
- `--allow-osv` (com `--deep`) consulta a base pública OSV com o nome e a versão das bibliotecas JS identificadas.
- `qypher atualizar` baixa a versão nova, confere o SHA-256 e troca o executável (`--check` só verifica). Uma vez por dia, no terminal, o qypher avisa quando há versão nova; `QYPHER_NO_UPDATE_CHECK=1` desliga.
- `qypher triagem <ID> falso-positivo` (ou `confirmado`, `corrigido`, `aberto`) marca um achado; o ID aparece em cada achado e no relatório.
- Relatórios nunca sobrescrevem arquivos e saem com URLs ocultadas (`--no-redact` mantém).
- Códigos de saída do `scan`: `0` ok, `2` achado no nível de `--fail-on` (padrão `high`) ou acima, `1` erro, `130` cancelado com Ctrl+C (o relatório parcial é gravado).

## O que o Qypher encontra

A análise é feita sobre a resposta real do site, dentro do escopo autorizado: sem força bruta, sem exploração destrutiva e sem resultados simulados.

- **Exposição:** `.git`, `.env` e variantes (`.env.local`, `.env.production`…), backups (`www.zip`, `<site>.zip`, `backup.sql.gz`), bancos SQLite, `appsettings.json`, `application.yml`, `terraform.tfstate`, chave de service account, kubeconfig, credenciais (AWS, npm, SSH), `.htpasswd`, painéis de debug (Actuator, Ignition, Horizon, métricas) e logs acessíveis. Páginas que respondem 200 para qualquer caminho (SPA) não viram falso positivo. O conteúdo vazado aparece **mascarado**, para você avisar o responsável sem que o segredo inteiro fique guardado.
- **Segredos no front-end:** chaves de mais de 30 provedores (Stripe, Mercado Pago, Asaas, Supabase `service_role`, OpenAI, Anthropic, Groq, Resend, GitHub, Slack, SendGrid, Google, AWS…) no HTML, em até 15 bundles JavaScript (incluindo os carregados sob demanda) e nos source maps.
- **Supabase e Firebase:** detecta o projeto usado pelo site e, **só com sua autorização para aquele host**, testa como visitante anônimo e só com leitura se há tabelas legíveis sem login, buckets listáveis, cadastro sem confirmação, Realtime Database aberto ou Storage listável. Guarda só nomes de tabela e contagens, nunca os dados.
- **HTTP/TLS:** HTTPS, certificado inválido (expirado, autoassinado ou de outro nome), validade, versões de TLS obsoletas, HSTS e software de servidor sem suporte.
- **Cabeçalhos:** CSP, HSTS, clickjacking, cookies sem atributos seguros, CORS permissivo (quando a resposta cria sessão) e divulgação de versões.
- **Riscos para quem visita o site:** bibliotecas JavaScript vulneráveis, scripts de CDNs comprometidos (polyfill.io e afins), scripts de domínios que não existem mais (qualquer um poderia registrá-los), mineradores de criptomoeda, formulário de senha que envia para outro domínio, conteúdo misto e rastreadores carregados antes do consentimento (LGPD).
- **Riscos para o dono do site:** SPF e DMARC ausentes ou frouxos, que deixam golpistas mandarem e-mail em nome do domínio (boleto falso, troca de PIX), consultados só no DNS; redirecionamento aberto nos testes ativos.
- **Vazamento de informação:** erros detalhados (SQL, rastro de pilha), `X-Debug-Token`, hosts internos em cabeçalhos e comentários HTML com senhas ou endereços internos.
- **Melhorias do site** (fora do índice de segurança): título, descrição, prévia no WhatsApp, `noindex` esquecido, adaptação para celular, idioma, imagens sem descrição, links internos quebrados e servidor lento. Vale o HTML que o servidor envia, sem executar JavaScript.
- **Testes ativos não destrutivos** (`--active`): reflexão de origem no CORS, métodos HTTP anunciados, TRACE, introspecção GraphQL e sondas limitadas de SQLi/XSS em até dois parâmetros GET não sensíveis já descobertos. SQLi envia apenas uma aspa isolada e procura mensagens de erro; XSS usa um marcador HTML customizado inerte, sem JavaScript. Esses sinais não comprovam exploração e exigem validação manual. O Qypher também observa cabeçalhos de CDN/WAF/rate limit e reduz o ritmo ao receber HTTP 429; não executa carga, flood ou DDoS.
- **Código local** (`qypher source`): padrões perigosos, segredos no repositório e no que o build entrega ao navegador (`dist/`, `build/`, `out/`, `.next/static/`) e inventário de dependências com consulta OSV opcional, sem executar o código.

Para evitar alarme falso, o Qypher não cobra SRI de serviços em que ele é impossível (Google Fonts, Stripe, Tag Manager…), não aponta `Server: Vercel` sem versão e ignora exemplos de documentação e placeholders de chave. Cada achado traz **evidência, impacto e correção**, com CWE e OWASP Top 10. No terminal e no relatório HTML, possíveis segredos aparecem destacados por tipo, arquivo e prévia mascarada; chaves públicas ficam separadas porque não são vazamentos por si só. O valor completo nunca é mostrado.

## No PowerShell

```powershell
$r = qypher scan https://meu-site.com --authorized --deep --json - | ConvertFrom-Json
$r.scan.findings | Where-Object severity -eq 'high' | Select-Object title, location
```

O JSON no stdout sai em ASCII (acentos como `ç`), então `ConvertFrom-Json` funciona em qualquer página de código. As cores aparecem no console do Windows 10+ e no Windows Terminal: `$env:NO_COLOR = 1` desliga, `$env:QYPHER_COLORS = '16'` usa só as 16 cores do terminal e `$env:QYPHER_ICONS = 'ascii'`, `'basic'` ou `'rich'` escolhe os ícones. Para ativar o Tab à mão: `qypher completion powershell | Out-String | Invoke-Expression`.

## Em CI

`qypher scan` com `--fail-on` e `--sarif` bloqueia um deploy com achado grave e manda o resultado para o GitHub code scanning. O workflow [predeploy.yml](.github/workflows/predeploy.yml) mostra o gate de código (`qypher-check`). Fora de um terminal, o histórico nunca é gravado.

## Segurança e privacidade

- **Local:** tudo roda no seu computador. Sem conta, sem telemetria e sem IA. As únicas conexões são com o site que você mandou auditar, com o DNS do sistema (SPF, DMARC e domínios de scripts) e, só com `--allow-host`, com o Supabase/Firebase do próprio site e, só no `auditar` ou com `--allow-osv`, com a api.osv.dev (nome e versão de bibliotecas). Uma vez por dia, no terminal, lê no GitHub o nome da última versão para avisar de atualização.
- **Somente com autorização:** cada auditoria exige a confirmação de que você pode testar o alvo, e o escopo fica preso à origem e ao prefixo informados.
- **Fronteira de rede:** DNS validado a cada salto, bloqueio de metadados de nuvem e faixas reservadas, sem seguir variáveis de proxy. Rede local só com `--private`. Redirecionamento para outra origem exige nova autorização (exceto o canônico `http→https`/`www`).
- **Sem exploração destrutiva:** só leitura e testes não destrutivos. O teste de redirecionamento aberto usa um domínio que nunca existe (`.invalid`).
- **Histórico:** as auditorias ficam em `%APPDATA%\qypher\historico` (Windows), `~/Library/Application Support/qypher/historico` (macOS) ou `~/.local/share/qypher/historico` (Linux). `/historico limpar` ou `qypher history --clear` apagam; `--no-history` ou `QYPHER_NO_HISTORY=1` não gravam. Amostras de conteúdo exposto nunca saem nos relatórios.

Detalhes em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) e [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Para relatar uma vulnerabilidade, veja [SECURITY.md](SECURITY.md).

## Desenvolvimento

Pré-requisito: Rust stable (1.88 ou mais novo).

```powershell
cargo build --release -p qypher-cli          # target/release/qypher(.exe)
cargo test                                   # testes do motor e do CLI
cargo clippy --all-targets -- -D warnings
.\scripts\install-cli.ps1                    # compila e instala para o seu usuário (-WhatIf mostra, -Uninstall desfaz)
```

Para uma primeira auditoria segura, suba a fixture local, que escuta só em loopback e tem configurações propositalmente incompletas:

```powershell
node examples/fixture-server.mjs
qypher scan http://127.0.0.1:8877/ --authorized --private --deep
```

O site fica em `site/` (Vite + TypeScript, publicado na Vercel); veja [site/README.md](site/README.md). Uma release sai ao enviar uma tag `vX.Y.Z`: o workflow [release.yml](.github/workflows/release.yml) compila os três executáveis e cria a release em rascunho, para revisão antes de publicar.

## Estrutura

```text
crates/qypher-cli/      CLI qypher: sessão interativa, comandos, histórico e prompt de correção
crates/scanner-core/    Contratos, autorização, política de rede, taxonomia e índice de risco
crates/scanner-http/    Transporte HTTP/TLS, detectores, DNS, descoberta e testes ativos
crates/scanner-source/  Análise de código local (padrões, segredos, dependências)
crates/scanner-report/  Relatórios JSON, HTML, PDF e SARIF
site/                   Site público e instaladores (install.ps1, install.sh)
examples/               Fixture HTTP local para testar o motor
docs/                   Arquitetura, modelo de ameaças e imagens
```

## Licença

[Apache-2.0](LICENSE). Avisos de terceiros em [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Desenvolvido por [Pedro Queiroz](https://pqueirozdev.com.br/).
