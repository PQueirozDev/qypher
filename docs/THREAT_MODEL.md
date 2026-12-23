# Modelo de ameaças do MVP

## Só terminal (10/12/2026)

O Qypher é distribuído só como o CLI `qypher`; menções a Tauri, WebView, IPC, banco SQLite, Lab e extensão de navegador abaixo valem para o aplicativo desktop descontinuado. No CLI, os ativos são a máquina do auditor, o histórico (um JSON por auditoria na pasta de dados do usuário, sem criptografia) e os relatórios. Ameaças próprias do terminal e como são tratadas:

- **Saída do alvo no terminal:** textos vindos do site (títulos, cabeçalhos, evidências) têm sequências de controle removidas antes de serem impressos, para que um site não injete comandos ANSI no terminal de quem audita.
- **Instalação:** `install.ps1` e `install.sh` baixam só de `github.com/PQueirozDev/qypher/releases` por HTTPS, conferem o SHA-256 publicado junto e não pedem administrador. Quem controla a conta do GitHub ou o domínio do site controla o que é instalado; os executáveis ainda não são assinados.
- **CI:** fora de um terminal o CLI não pergunta nada, recusa auditar sem `--authorized` e não grava histórico.
- **PDF do cliente:** é feito para sair da máquina e mostra o endereço do site auditado. Não leva query string, amostra de conteúdo nem valor de segredo (só tipo, prefixo e tamanho), e só é gerado de auditoria concluída. Quem recebe vê as falhas ainda abertas: envie só ao responsável pelo site. A assinatura fica em `assinatura.txt` na pasta de dados, sem criptografia.
- **Prompt de correção:** `/prompt` só copia texto para a área de transferência; nada é enviado a serviços de IA.

## Evolução atual

Os controles do incremento atual estão descritos em [EVOLUTION.md](EVOLUTION.md) e [LAB_MODE.md](LAB_MODE.md). O transporte HTTP aceita até 250 operações limitadas por execução; Quick e Deep exigem escopo e consentimentos explícitos. Corpos são processados somente em memória limitada e amostras brutas são descartadas no modelo/IPC/relatórios; a migration 003 remove campos legados de todo o histórico. Leituras incompletas não produzem cobertura completa. Bundles próprios (página e chunks citados neles) são limitados a 15 arquivos de 4 MiB, 16 MiB no total, sempre na mesma origem. A sonda HTTP em outra origem e heapdump não são executados. A única exceção à mesma origem são back-ends Supabase/Firebase autorizados um a um, detectados no próprio site, com sufixo em allowlist, DNS validado e somente GET; a chave pública usada fica só em memória e nenhum conteúdo é guardado.

O Lab recebe credenciais de teste apenas na entrada e as mantém em memória da execução. Não as grava no banco, logs, eventos ou relatórios. Requer recursos fictícios, marcador sintético e baseline válida, permite apenas GET e não segue redirecionamentos. Em homologação exige HTTPS; no ambiente local exige loopback e consentimento de rede privada. Cancelamento é compartilhado com as demais análises. GET ainda pode ter efeitos em um servidor mal implementado; nenhum cenário deve apontar a recursos reais para demonstrar falhas.

O pré-deploy conserva resultados inconclusivos quando há exclusões, limites, falta de resolução de versões ou módulos não executados. Sugestões cloud e prompts são texto para revisão; nunca são aplicados ao banco ou executados como instruções. Identificadores de pacotes com padrão reconhecido de credencial são recusados, inclusive antes do OSV. Backups e remanescentes do sistema de arquivos estão fora da garantia de remoção lógica de amostras. O banco continua sem criptografia.

As tabelas abaixo registram o modelo inicial do MVP; onde diferirem, prevalecem os controles atuais acima.

## Ativos e confiança

Ativos: máquina do auditor, banco local, histórico e relatórios. O frontend empacotado e os crates são confiáveis após revisão. Sites, cabeçalhos, certificados, arquivos SARIF, tokens colados e dados importados são sempre não confiáveis. Não existe servidor local exposto por Tauri em produção.

## Controles

| Ameaça                          | Controle                                                                                       | Limite residual                                                                                                                       |
| ------------------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| SSRF / DNS rebinding            | resolução por salto, validação de todos os IPs conectados, DNS override, sem proxy de ambiente | roteamento/VPN/hosts e configuração do SO são responsabilidade do ambiente; escopo é autorização do usuário, não prova de propriedade |
| Redirecionamento fora do escopo | origem exata e prefixo de segmento antes de resolver/conectar                                  | upgrades HTTP → HTTPS exigem configurar o projeto com a URL HTTPS; cross-origin não é permitido                                       |
| Metadados                       | bloqueio permanente link-local/CGNAT/reservados/endereços especiais                            | serviços internos dentro de RFC1918 ficam alcançáveis apenas quando explicitamente autorizados                                        |
| DoS do alvo                     | uma execução por vez; na descoberta, no máximo 4 conexões simultâneas (GETs de leitura em caminhos estáticos); orçamento e timeout por operação                  | um GET pode ter efeitos em aplicações mal construídas; não há garantia de ausência de efeitos                                         |
| DoS do auditor                  | não coletar corpo, limites de entradas, cookies, logs e arquivos locais                        | processamento de certificados e bibliotecas de protocolo depende de atualizações de dependências                                      |
| XSS nos resultados/relatórios   | React como texto, escape de HTML, CSP, PDF sem scripts, SARIF sem recursos externos            | um comprometimento dos assets empacotados pode acessar os comandos permitidos                                                         |
| Segredos nos dados              | nenhuma credencial/body/cookie value; URL sem query/usuário/senha; redação na exportação       | nomes de projeto/URLs/certificados podem conter informações internas; revisar manualmente                                             |
| Escrita de arquivo indevida     | destino escolhido pelo diálogo nativo dentro do backend; sem parâmetro de caminho no IPC       | usuário pode sobrescrever arquivo selecionado; respeitar confirmação do diálogo                                                       |
| Falsa conclusão de correção     | mesma origem/escopo/versão e cobertura concluída; falhas viram inconclusivas                   | uma observação distinta ainda não é prova de correção permanente                                                                      |
| Cadeia de suprimentos           | lockfiles a gerar, CI, audit, permissões mínimas e sem plugins executáveis                     | release está bloqueada até resolução/validação; assinatura e revisão externas pendentes                                               |

## Motor avançado (rastreamento, APIs, tecnologias)

- **Rastreamento:** só na varredura profunda, só na origem e no prefixo autorizados, profundidade 2, até 20 páginas e no máximo uma fração do orçamento. URLs com query string não são buscadas; links com palavras de mudança de estado (logout, excluir, cancelar, comprar…) e arquivos estáticos são ignorados. Formulários são descritos, nunca enviados, e valores de campo não são guardados.
- **APIs:** a especificação é lida com limite de 2 MiB. Rotas são testadas só com GET, sem credenciais, sem parâmetros de caminho e no máximo 8; respostas viram contagens e nomes de chave, nunca valores. Não há troca de IDs nem tentativa de contornar controle de acesso.
- **OSV:** desligado por padrão no `scan`. No `auditar` ou com `--allow-osv`, sai só nome e versão de bibliotecas; DNS fixado e validado, timeouts e limite de 4 MiB, como no gate de código.
- **Autorização:** a declaração (opção ou confirmação), o momento e o escopo vão para o relatório e para `autorizacoes.jsonl`; o registro não libera auditorias futuras. A redação oculta escopo e hosts externos.
- **Triagem:** `triagem.json` guarda só prefixos de ID e a situação.
- **Sondas de injeção (SQLi/XSS):** somente até dois parâmetros GET não sensíveis já presentes no inventário. SQLi usa uma aspa isolada e só procura assinaturas de erro; XSS usa um marcador de elemento HTML customizado sem script, evento ou URL executável. Não há POST de formulário, brute force, bypass de autenticação, exploração de stored XSS, time-delay, UNION, leitura/alteração de dados ou execução de JavaScript. Achados são sinais tentativos e exigem validação manual em homologação.
- **DoS/DDoS e carga:** não há gerador de tráfego, flood, concorrência distribuída ou tentativa de indisponibilizar o alvo. O motor apenas observa sinais já presentes de CDN/WAF/rate limit e reage a HTTP 429 reduzindo o ritmo. Resiliência a volumetria exige um teste de carga separado, agendado pelo dono em ambiente de homologação, com limites e monitoramento próprios.

## Exclusões deliberadas

Os prefixos IPv6 `fd00:ec2::/32` e `fd20:ce::/32` são bloqueados conservadoramente mesmo com autorização de rede privada, cobrindo os endpoints de metadados documentados por [AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html) e [Google Cloud](https://docs.cloud.google.com/compute/docs/metadata/overview). O endereço de plataforma Azure `168.63.129.16` também é negado. Novos endpoints de plataforma exigem atualizar a política e as regressões.

Sem autenticação web, exploração destrutiva, brute force, persistência, evasão, auto-update ou download automático de scanner. A única integração de subprocesso acrescentada é o ClamAV opcional em localização conhecida: entrada TAR limitada por stdin, argumentos fixos e nenhum código/argumento executável vindo do repositório. OSV usa endpoint fixo público e consentimento específico. A leitura estática usa `cap-std` para confinar aberturas ao diretório selecionado. Sem criptografia do banco. Sem sandbox de navegador porque o motor não renderiza páginas. Integrar um navegador ou ZAP exige nova análise de ameaças e processos isolados, nunca renderizar o alvo na WebView privilegiada.

## Checklist para mudanças de rede

Não adicionar novos protocolos ou métodos sem rever a autorização e os testes. Não desabilitar validação TLS. Todo salto passa pela allowlist. Endereços especiais e IPv4 mapeado devem ter regressões. Não obedecer variáveis de proxy do ambiente no transporte protegido. A autorização de rede privada nunca deve liberar link-local ou metadados.

Extensão de navegador (0.1.2): análise passiva via Native Messaging, sem rede nova, sem renderizar o alvo no app e com host restrito ao ID da extensão. Ameaças e mitigações em BROWSER_EXTENSION.md (removido com o app desktop).
