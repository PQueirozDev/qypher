# Changelog

## 0.1.13

- **`qypher rede` (e `/rede` na sessão):** inventário da rede local. Descobre os aparelhos conectados, identifica cada um (fabricante pelo MAC via base OUI embarcada, tipo provável pelas portas) e lê os riscos — Telnet aberto, RDP/SMB expostos, aparelho desconhecido. Roda sem privilégio de administrador e **sem nenhuma técnica de ataque**: só uma varredura TCP comum (igual às sondas do `scan`) e a leitura da tabela ARP do próprio sistema. O Qypher nunca derruba, bloqueia ou falsifica nada na rede; para remover um aparelho, o relatório explica bloquear o MAC no painel do roteador. Exige a declaração de autorização, como as auditorias, e só roda na sua rede privada (RFC 1918). `--json` exporta o inventário; MAC administrado localmente é apontado como provável endereço de privacidade. Suposição: rede IPv4 /24.

## 0.1.12

- **`qypher auditar <site>` faz a auditoria completa:** varredura profunda, testes ativos e consulta ao OSV, em até 250 requisições. Antes era outro nome do `scan` rápido, que continua igual em `qypher scan`. A confirmação de autorização continua obrigatória. Na sessão, `/auditar` faz o mesmo (antes seguia o modo da sessão) e há `/modo completa`.
- **PDF para o cliente:** no fim do `auditar`, com `--cliente <arquivo>` ou com `/cliente`. Explica em linguagem comum o que corrigir, em ordem de prioridade, o que já está bom e os próximos passos. `--por` ou a pergunta na sessão definem quem assina. Também sai de um relatório salvo, com `qypher view`.
- **Melhorias do site:** título, descrição, prévia nas redes, `noindex` na página inicial, celular, idioma, título principal, imagens sem descrição, links internos quebrados e servidor lento. Aparecem como "Melhoria" e não mudam o índice de segurança.
- **Mais chaves vazadas reconhecidas:** Mercado Pago (access token, sem confundir com a Public Key), Asaas, OpenRouter, Groq, xAI, Replicate, Resend, Brevo, Linear e Notion.
- **`/abrir`** abre também o último PDF do cliente.
- **Bibliotecas atualizadas:** DNS (`hickory` 0.26), PDF (`lopdf` 0.42), `serde_json` e `url`, sem as falhas conhecidas das versões anteriores.

## 0.1.11

- **`/atualizar` reabre sozinho:** na sessão interativa, depois de baixar, conferir e instalar a versão nova, o qypher reabre já atualizado, sem precisar fechar e abrir o terminal.

## 0.1.10

- **`qypher derrube <URL>`:** atalho para a auditoria profunda com testes ativos (`scan --deep --active`). Não derruba o alvo e continua exigindo a declaração de autorização.
- **Sinais de SQLi e XSS nos testes ativos:** em até dois parâmetros GET não sensíveis já descobertos, envia uma aspa isolada (procura mensagens de erro SQL) e um marcador HTML inerte (procura reflexão sem escape). Não executa JavaScript nem lê ou altera dados; o achado é um sinal a validar, não prova de exploração.
- **Chaves e segredos em destaque:** no terminal e no relatório HTML, segredos potenciais aparecem em bloco próprio com o valor mascarado, e chaves públicas ficam separadas, sem serem tratadas como vazamento. No relatório com dados ocultos, o caminho do arquivo onde o segredo foi achado continua visível.
- **Infraestrutura (detecção):** identifica a borda na frente do site — CDN/WAF (Cloudflare, CloudFront, Fastly, Sucuri, Imperva, Azure Front Door, Vercel, Netlify, Akamai) e rate limiting — pela presença de cabeçalhos de resposta, nunca pelo valor. É informativo e só leitura: não testa a proteção nem tenta alcançar a origem direto. O achado lembra de garantir que a origem só aceite tráfego da borda.

## 0.1.9

- **Aviso de atualização:** no terminal, o qypher confere uma vez por dia se saiu versão nova e avisa ao abrir a sessão e ao fim das auditorias. `qypher atualizar` (ou `/atualizar`) baixa a versão, confere o SHA-256, testa o executável novo e só então troca o atual; `--check` só verifica. `QYPHER_NO_UPDATE_CHECK=1` desliga o aviso.
- **Achados mais completos:** severidade Crítica, confiança (confirmado, observado, suspeita), parâmetro afetado, categoria real (Exposição, Segredos, API, Cabeçalhos, TLS…), explicação do risco e CVSS 3.1 calculado onde o vetor é justificável (arquivos sensíveis expostos). Relatórios antigos continuam legíveis e a comparação com o histórico não muda.
- **Triagem:** `qypher triagem <ID> falso-positivo|confirmado|corrigido|aberto` marca um achado neste computador. Falsos positivos e corrigidos saem da nota e do plano de correção nas próximas auditorias e em `qypher view`.
- **Rastreamento controlado na varredura profunda:** segue links da própria origem (profundidade 2, até 20 páginas), pula links que mudam estado (logout, excluir, comprar) e arquivos estáticos, nunca envia formulários. Monta um inventário de páginas, endpoints, formulários (sem valores) e parâmetros, visível em `/inventario`.
- **APIs:** a especificação OpenAPI/Swagger exposta é lida; aponta API sem esquema de segurança, rotas que parecem protegidas respondendo dados sem credencial (só GET) e respostas com campos sensíveis, sempre sem mostrar valores.
- **Tecnologias:** versões pelos banners dos bundles (jQuery, Bootstrap, Vue, React, AngularJS, Lodash, Moment, Handlebars, DOMPurify), CMS e frameworks (WordPress, Next.js, Nuxt, Drupal, Joomla, Shopify, Laravel, Django, ASP.NET). Com `--allow-osv`, consulta a base pública OSV enviando só nome e versão.
- **Segredos:** `client_secret`, segredo de JWT, senha de SMTP e URL `smtp://` com credencial. Chaves públicas (Google `AIza`, Stripe `pk_live`) viram aviso informativo para restringir, não segredo vazado. A confiança do achado segue a da regra.
- **Ritmo e ruído:** pausa global depois de um 429 em qualquer fase (Retry-After em segundos ou data, até 10 s); achados não se repetem a cada redirecionamento; TLS testado uma vez por host; certificado vencido é Alta e perto de vencer sobe de Baixa para Média em 7 dias; números de versão deixam de parecer IP interno.
- **Relatórios HTML e PDF em 10 seções:** resumo executivo, ativo, escopo e autorização (como e quando foi declarada), metodologia, achados, classificação de riscos, evidências, recomendações, plano de remediação priorizado com prazos e limitações. A declaração de autorização fica registrada no relatório e em `autorizacoes.jsonl` na pasta de dados.
- **Rotas lidas nos bundles:** chamadas `fetch`/axios, rotas de React Router e Vue Router e o `_buildManifest.js` do Next.js entram no inventário (sem serem visitadas), e as que parecem protegidas passam pelo teste de API. Rotas administrativas citadas no código público viram aviso informativo.
- **Mais cobertura na varredura profunda:** cookies avaliados em todas as páginas rastreadas (não só na inicial), credencial em URL (`?token=`, formulário de senha por GET), versões pelos endereços de CDN (cdnjs, jsdelivr, unpkg) e pelo nome do arquivo, configuração do Firebase Hosting e novos arquivos expostos (Swagger do ASP.NET, `/api-docs`, GraphiQL, `master.key` e `database.yml` do Rails, `sftp-config.json`, backups do `wp-config.php`, lockfiles e logs de erro). Com `--active`, o teste de CORS também roda em até 3 endpoints de API.
- **OSV com gravidade:** um achado por biblioteca, com a gravidade publicada mais alta (Crítica, Alta, Média ou Baixa) e a lista de advisories.
- **Terminal mais claro:** o indicador mostra a fase em andamento (página, rastreamento, arquivos, bundles, APIs, tecnologias, testes ativos) e os achados por severidade em cores. O resumo numera os achados (os mesmos números de `/achados` e `/detalhe`), conta os críticos, mostra informativos em uma linha e separa os que você marcou. Novos `/triagem <n> falso-positivo` e `/achados alta` (filtro por severidade ou categoria); `/detalhe` mostra por que importa e o vetor CVSS.

## 0.1.8

- **O Qypher passa a ser só terminal.** O aplicativo desktop deixa de ser distribuído: as releases trazem apenas o CLI `qypher`. Quem usa o app continua na 0.1.7, que não recebe esta versão pela atualização automática; para seguir, instale o CLI.
- **Instalação em uma linha:** `irm https://qypher.pqueirozdev.com.br/install.ps1 | iex` no Windows e `curl -fsSL https://qypher.pqueirozdev.com.br/install.sh | sh` no Linux e no macOS. Os instaladores baixam da última release, conferem o SHA-256, não pedem administrador e desinstalam com `-Uninstall`. Os arquivos têm nomes fixos (`qypher-windows-x64.exe`, `qypher-linux-x64`, `qypher-macos-universal`, cada um com `.sha256`), e o executável do Windows não depende mais do Visual C++ Redistributable.
- **Qypher pelo terminal:** binário `qypher` com `scan` (rápida ou `--deep`, testes ativos, rede local, prefixo, orçamento) e `source` (gate pré-deploy), relatórios JSON, HTML, PDF e SARIF que nunca sobrescrevem arquivos, `--fail-on` para CI, Ctrl+C com relatório parcial.
- **Sessão interativa:** `qypher` sem argumentos abre uma sessão no terminal com caixa de entrada, comandos `/` com sugestões enquanto você digita, logo em pixel art, cores da marca (creme e dourado), indicador animado com tempo decorrido e comandos sobre a última auditoria (`/achados`, `/detalhe`, `/relatorio`, `/abrir`). Novos comandos `view`, `diff` e `doctor`, ícones adaptados ao terminal e resumo agrupado por severidade com CWE/OWASP.
- **Histórico e prompt de correção:** cada auditoria fica salva só no seu computador (`/historico`, `qypher history`), e a próxima do mesmo site mostra o que é novo e o que foi resolvido. `/prompt claude` (ou `codex`) copia um prompt com a correção para você colar onde quiser; o Qypher não se conecta a nenhuma IA.
- **Feito para o PowerShell:** `qypher completion powershell` completa comandos e opções com Tab no 5.1 e no 7; JSON no stdout em ASCII para `ConvertFrom-Json` funcionar em qualquer página de código; cores no console do Windows e resumo que quebra na largura da janela. `scripts/install-cli.ps1` instala um executável compilado localmente.
- **Site novo:** comando de instalação com botão de copiar e sistema detectado, demo do terminal com a saída real do CLI, política de privacidade do CLI e página 404. Sem fontes, scripts ou rastreadores de terceiros, com CSP restrita.
- **SARIF também para a auditoria web**, com regras por detector, CWE/OWASP e severidade para o GitHub code scanning.
- **Orçamento maior:** teto de 250 requisições, varredura profunda com 200. Respostas 429 respeitam `Retry-After` e reduzem o ritmo.
- **Mais segredos reconhecidos:** catálogo único para site e código, com Supabase `service_role` e `sb_secret_`, Stripe restrita e webhooks, OpenAI, Anthropic, GitHub, GitLab, Slack, Discord, Telegram, SendGrid, Mailgun, Shopify, Google OAuth e service account, Azure, Hugging Face, DigitalOcean e variáveis `NEXT_PUBLIC_`/`VITE_` com nome de segredo. Exemplos de documentação e placeholders são ignorados.
- **Bundle inteiro:** chunks carregados sob demanda, `modulepreload` e `.mjs` entram na busca (até 15 arquivos); source maps achados pelo comentário, pelo cabeçalho ou embutidos no bundle.
- **Mais arquivos expostos:** variantes de `.env`, `appsettings.json`, `application.yml`, `terraform.tfstate`, service account, kubeconfig, backups com o nome do site, bancos SQLite, Swagger/OpenAPI, métricas, Actuator, Ignition, Horizon, usuários do WordPress e `xmlrpc.php`.
- **Menos falso positivo em SPA:** resposta igual à de um caminho inexistente não vira achado.
- **Riscos para quem visita o site:** scripts de CDNs comprometidos (polyfill.io, bootcdn, staticfile…), mineradores de criptomoeda, formulário de senha que envia para outro domínio e rastreadores carregados antes do consentimento (LGPD).
- **Riscos para o dono do site:** SPF e DMARC ausentes ou frouxos (e-mails falsos em nome do domínio), scripts de domínios que não existem mais e, nos testes ativos, redirecionamento aberto. As consultas de DNS não tocam o servidor do site.
- **Menos alarmes falsos:** SRI deixa de ser cobrado de serviços em que ele é impossível (Google Fonts, Stripe, Tag Manager, reCAPTCHA…); `Server: Vercel` sem versão não vira aviso; CORS `*` só é apontado quando a resposta cria sessão.
- **Vazamento de informação:** erros SQL e rastros de pilha, `X-Debug-Token`, hosts internos em `Location`/`Via`, comentários HTML com senha ou host interno; introspecção GraphQL nos testes ativos.
- **Supabase e Firebase:** o projeto usado pelo site é detectado; com autorização por host (`--allow-host`), o Qypher testa só com leitura se tabelas, buckets, cadastro, Realtime Database e Storage estão abertos, sem guardar dados.
- **Código que vai para o navegador:** `qypher source` varre `dist/`, `build/`, `out/` e `.next/static/` com as regras de segredo.

## 0.1.7

- **Análises que terminavam em falha agora concluem.** Um redirecionamento que não pode ser seguido (tela de login com `?next=`, outro site, fora do caminho) encerra com cobertura parcial e o motivo, e a busca por arquivos expostos ainda roda no site autorizado. Certificado inválido vira achado Alto com o motivo (expirado, autoassinado, nome errado).
- **Varredura profunda completa:** 100 requisições em todos os pontos de entrada, com orçamento reservado para segredos em bundles JS, source maps, robots/sitemap/security.txt e testes ativos.
- **Source maps reais passam a ser detectados** (antes só mapas com menos de 8 KiB); páginas 404 grandes e o fallback de SPAs deixam de aparecer como "erro".
- **Escopo explícito:** link com caminho analisa o site inteiro por padrão, com opção "só este caminho", e o escopo aparece no texto de autorização. O terminal só liga testes ativos e rede local com `--ativo` e `--local`.
- **Cobertura que explica:** o aviso de cobertura parcial só aparece quando algo deixou de rodar e lista os motivos.
- **Privacidade:** a prévia do conteúdo exposto oculta valores em PHP, XML, SQL e JSON (antes só em `CHAVE=valor`); o relatório redigido oculta também o nome do projeto, URLs nos logs e o destino de redirecionamentos; botão para apagar as prévias guardadas.
- **Menos falsos positivos:** chave privada em bibliotecas de criptografia, `<link rel="profile">` como conteúdo misto, CVE de JavaScript aplicado ao CSS, `Apache/2` tratado como 2.2, cabeçalhos avaliados em respostas de redirecionamento, `Vary` repetido. Sites do WordPress.com (192.0.x) voltam a ser analisáveis; tabela de fim de suporte atualizada (OpenSSL abaixo da 3.5, Python 3.10).
- **Lab** funciona em páginas reais (antes falhava acima de 64 KiB).
- **Atualização sem susto:** a versão nova é baixada em segundo plano e instalada ao fechar o app ou pelo botão na barra de status, nunca no meio de uma análise.
- **Confiabilidade:** erro ao abrir o banco mostra uma mensagem em vez de o app não abrir; um registro danificado não esconde o histórico; uma falha interna não trava mais o app; fechar a janela durante uma análise cancela e encerra direito; duplo clique na barra de título maximiza.
- **Interface:** a análise em andamento não some ao trocar de página; textos em inglês traduzidos; estilos antigos que alteravam os textos do app inteiro removidos (~2.500 linhas de CSS morto); terminal mais leve; foco devolvido ao fechar diálogos e a paleta.
- **Projeto:** conferência automática de versão no CI e no release (tag derivada da versão), auditoria do `Cargo.lock` publicado, cache no CI.

## 0.1.6

- Visual novo no app e no site, no estilo de um tiling window manager: fundo preto, janelas com borda e barra de título (`[~/findings]`), tudo em fonte monoespaçada, cantos retos, destaques em creme, títulos como prompt (`$ `) com cursor piscando, botões entre colchetes e barra de status com o modo `NORMAL` do vim. Cores roxas e azuis substituídas em todas as folhas de estilo.
- Logo novo em pixel art (escudo em Q com o prompt `>_`) no topo e na abertura do app, no cabeçalho e no rodapé do site, no favicon, na imagem de compartilhamento, nos ícones do app e nas imagens do instalador.
- Prefixos e colchetes decorativos não entram no nome acessível de títulos e botões.
- README e capturas do site atualizados; caminhos das imagens do README corrigidos para `site/public/`.

## 0.1.5

- Abertura do app volta a tocar quando o sistema pede menos movimento (por exemplo, Windows com "Efeitos de animação" desligados): antes virava cerca de 2 s de tela preta. Agora toca uma versão calma, só com fades em sequência; no modo normal, a versão completa.
- "Ativadas" em Configuração → Animações da interface passa a valer sobre a preferência do sistema no app inteiro, com aviso na tela quando o sistema está reduzindo o movimento.
- Testes automáticos para o modo calmo e para a opção "Ativadas".

## 0.1.4

- Resultado da análise (página "analisar") redesenhado: medidor do índice com contagem animada, distribuição por severidade com filtros, achados em acordeão com passos numerados (o que está errado, evidência com cópia, por que importa, como corrigir, como verificar), prompt de IA por achado e em lote, exportação e estado limpo. Corrige o corpo do achado, que usava a classe de layout `t-body` e quebrava em colunas.
- Análise em andamento: radar animado, progresso com brilho, contadores de requisições, tempo e eventos, e log que acompanha o fim sem roubar a leitura.
- Painel: estilos restaurados e redesenhados (as regras estavam em `theme.css`, que não é carregado), métricas com contagem, barra de severidades e evolução animada.
- Animações do app: transição entre páginas com entrada escalonada, pílula deslizante na barra lateral, entrada da tela inicial, foco do campo de URL, botão de análise com brilho, paleta de comandos redesenhada com fundo desfocado (a busca recebe o foco), avisos deslizando e hover nos cartões. Tudo desliga com "reduzir movimento" ou em Configuração.
- Site: barra de progresso de leitura no menu, botão de voltar ao topo, inclinação 3D nos cartões de recursos, linha dos passos de "Como funciona" desenhada na rolagem, marcadores dos princípios em sequência e destaque do download para o seu sistema.

## 0.1.3

- Desinstalador remove o registro do host da extensão em todos os navegadores (atualizações automáticas preservam a integração).
- Site: página de política de privacidade (`/privacidade`) cobrindo app e extensão, exigida pelas lojas de extensões; link no rodapé.
- `package-lock.json` versionado: instalações de CI e release passam a usar `npm ci` reprodutível.
- Testes de acessibilidade aguardam o fim das animações de entrada antes de medir contraste (falhavam no runner macOS, mais lento).

## 0.1.2

- Extensão para navegadores (Chrome, Edge, Brave e Firefox): analisa a aba aberta de forma passiva com o motor local, sem requisições novas, mostra achados por severidade e abre a análise completa no app com a URL preenchida (a autorização continua no app). Código em `extensions/browser/`.
- App: o executável atua como host de Native Messaging; integração ativada e desativada em Configuração, somente para o usuário atual.
- Motor: `scanner-http::passive` analisa cabeçalhos e HTML já recebidos pelo navegador, com limites de entrada e TLS/descoberta marcados como não executados.
- Site: imagens (logo, favicon e captura) voltam a ser publicadas; estavam fora de `site/public/` e o build não as copiava.

## 0.1.1

- Abertura animada do aplicativo: escudo desenhado, wordmark e status reais (interface, motor local, telemetria). Exibida uma vez por abertura, pulável com clique ou Esc, desligável em Configuração e reduzida quando o sistema pede menos movimento. Aguarda o motor responder (com limite) e o workspace entra junto com a saída.
- Tela de achados redesenhada: medidor do índice de postura, barra de severidades clicável, abas com contagem, filtros em uma linha com "Limpar filtros", lista fixa ao rolar, detalhe em passos numerados, cópia da evidência e prompt em lote recolhido. Corrige abas e filtros sem estilo (as regras estavam em um CSS não importado).
- Tipografia: Geist e Geist Mono embarcadas no app desktop (antes Inter e fallback do sistema para monoespaçada).
- Acabamento: fundo plano, foco visível consistente, feedback ao clicar e transições na mesma curva.
- Versão exibida em "Sobre" e no User-Agent do OSV passa a vir da versão do pacote.
- Proposta de extensão para navegadores em docs/BROWSER_EXTENSION.md.

## 0.1.0 — em desenvolvimento

- Instalador: Linux (.deb, .rpm, AppImage) e macOS (.dmg universal) voltam a ser gerados no release; NSIS com página de licença, imagens próprias, pasta no menu Iniciar, metadados de publisher/copyright e compressão LZMA.
- Website: botão de download direto que detecta o sistema e baixa o instalador do último release, com links diretos por plataforma e fallback para a página de releases.

- Evolução integrada sobre o aplicativo existente: identidade para vibe coders, terminal real com filtros/cópia/limpeza visual, dashboard e AI Fix Studio local para Codex, Claude Code e outros assistentes.
- Quick por padrão e Deep com autorização própria; rede privada e sondagens ativas explícitas, sem ampliação automática de origem ou prefixo.
- Lab GET para contas e recursos fictícios: acesso anônimo, isolamento entre usuários, privilégio insuficiente e token previamente revogado, com baseline/marcador, cancelamento e histórico sanitizado.
- Leak Hunter contextual, auditoria estática Supabase/Firebase e inventário pnpm/Yarn/Poetry/manifestos, com cobertura conservadora e distinção de versões declaradas.
- Revisões reversíveis de falsos positivos, comparação de código por identidade de escopo e CLI/workflow manual pré-deploy com estados de bloqueio/revisão.
- Migration 003 remove amostras brutas antigas, cria histórico Lab/revisões e recupera execuções fora dos limites visuais do histórico. Credenciais e corpos não cruzam armazenamento/IPC.

- Source Lab: exportação SARIF 2.1.0 integrada ao diálogo nativo, JSON preservado e controle de ocultação de caminhos habilitado por padrão.
- Paginação de todos os achados e dependências persistidos; filtros combinados por busca, categoria e severidade.
- Correções no scanner de código: segredos em comentários, limite da fila de diretórios e cobertura parcial para binários.
- Testes nativos dos relatórios e regressões de segurança; testes de interface para paginação, exportação, falhas e acessibilidade.

- Nova experiência de workbench desktop: controles Tauri, abas, console persistente, comandos internos, paleta Ctrl+K e animações com redução de movimento.
- Source lab nativo com SAST lexical, possíveis segredos, indicadores suspeitos e inventário de dependências; OSV e ClamAV opcionais com consentimento e limites.
- Migration 002 para histórico de código, exportação JSON redigida, leitura confinada por capability e fechamento normal aguardando cancelamento.

- Workspace Rust/Tauri 2 + React/TypeScript; design system local-first escuro.
- Política de autorização, escopo, DNS/IP, orçamento, timeout e cancelamento.
- Motor HTTP/TLS observacional, registry de 10 detectores e evidências sanitizadas.
- Projetos, migrations SQLite, histórico e comparação conservadora.
- JSON, HTML escapado e PDF com redação padrão.
- Seis utilitários locais e documentação de integrações futuras.
- Testes unitários, testes web e workflows de CI/artefatos manuais.

A versão ainda não foi lançada. Testes Rust e checagem Tauri passaram; validação do WebView e diálogos nativos, lockfile npm, revisão visual do PDF e instalador continuam pendentes. Consulte docs/DELIVERY.md.
