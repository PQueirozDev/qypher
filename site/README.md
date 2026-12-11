# Site público do Qypher

Página de apresentação e de instalação do CLI. Três páginas estáticas (`index.html`,
`privacidade.html` e `404.html`), um CSS e módulos TypeScript pequenos, sem framework e sem
dependência de runtime. O site não executa nada do scanner: a demo do terminal reproduz a saída
real do CLI com um site fictício (`loja.example`).

## Comandos

Na raiz do repositório, com as dependências instaladas:

```powershell
npm --prefix site run dev            # http://127.0.0.1:4173/
npm --prefix site run build          # typecheck e build em site/dist/
npm --prefix site test               # lógica pura (comandos, sistema, progresso, frase)
npm --prefix site run test:browser   # Chrome real contra site/dist/ (rode o build antes)
npm --prefix site run og             # regera public/og.png, a imagem de compartilhamento
```

O teste de navegador sobe um servidor local que aplica os cabeçalhos do `vercel.json`, inclusive
a CSP, e falha com qualquer erro de script ou de console, pedido para outro domínio, violação de
acessibilidade (axe, WCAG A e AA) ou rolagem horizontal. Ele cobre copiar o comando (e a falha ao
copiar), abas pelo teclado, sistema detectado, demo do terminal, revelações, frase de destaque,
menu do celular, movimento reduzido, privacidade e 404. As capturas vão para a pasta temporária
do sistema, ou para `SITE_SHOTS`. `SITE_BASE_URL` testa um endereço já publicado e
`PLAYWRIGHT_CHANNEL` escolhe outro canal do Chrome.

## Estrutura

```
index.html, privacidade.html, 404.html   páginas (cabeçalho e rodapé iguais nas três)
styles.css                               todo o visual
src/main.ts                              entrada: liga os módulos abaixo
src/install.ts                           comandos de instalação e sistema do visitante (puro)
src/demo.ts, src/tagline.ts              roteiro da demo e da frase de destaque (puros)
src/ui-*.ts                              comportamento na página (DOM)
icons/                                   ícones Phosphor (MIT) usados no sprite SVG
public/install.ps1, public/install.sh    instaladores de uma linha
public/fonts/                            Geist e Geist Mono (OFL), servidas pelo próprio site
```

O `vite.config.ts` monta, em cada página, um sprite SVG só com os ícones que ela usa
(`<use href="#i-nome">`). Para um ícone novo, copie o SVG do Phosphor para `icons/`.

## Publicação

Na Vercel, o diretório do projeto é `site/`; o `vercel.json` declara o build e a saída `dist`.
Ele também define a CSP (só recursos do próprio domínio, sem script ou estilo inline),
`Permissions-Policy`, `X-Frame-Options` e serve `install.ps1` e `install.sh` como texto UTF-8.
Servido por HTTPS, o site monta os comandos de instalação com o próprio endereço; fora disso,
usa `https://qypher.pqueirozdev.com.br`.

## Instaladores

`install.ps1` (Windows) e `install.sh` (Linux e macOS) baixam o executável da última versão do
GitHub, conferem o SHA-256 e instalam sem administrador. Eles dependem de uma release com estes
arquivos: `qypher-windows-x64.exe`, `qypher-linux-x64` e `qypher-macos-universal`, cada um com o
seu `.sha256`.
