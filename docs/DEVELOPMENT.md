# Desenvolvimento

## Requisitos

- Rust stable (1.88 ou mais novo), rustfmt e Clippy (`rustup component add rustfmt clippy`). No Windows, a toolchain `stable-x86_64-pc-windows-msvc` com as C++ Build Tools.
- Node.js 24 LTS e npm, só para o site (`site/`) e para o script de versão.

Não é necessário Python, Docker ou servidor externo. O CLI usa rustls: não depende de OpenSSL nem de bibliotecas do sistema.

## Comandos

```powershell
cargo build --release -p qypher-cli      # target/release/qypher(.exe)
cargo run -p qypher-cli --               # abre a sessão interativa
npm run check:rust                       # fmt, clippy -D warnings e testes
npm run check:version                    # mesma versão no Cargo.toml e no package.json
.\scripts\install-cli.ps1                # compila e instala para o seu usuário (-WhatIf, -Uninstall)
```

O site tem os próprios comandos (`npm run site:dev`, `npm run site:build`, `npm run site:test`); veja [site/README.md](../site/README.md). O teste do site usa o Chrome instalado (`PLAYWRIGHT_CHANNEL` escolhe outro).

Para testar o motor sem tocar em sites reais, use a fixture local, que escuta só em loopback:

```powershell
node examples/fixture-server.mjs
cargo run -p qypher-cli -- scan http://127.0.0.1:8877/ --authorized --private --deep
```

O relatório de `qypher source` (JSON e SARIF) e seus contratos estão em [SOURCE_REPORTS.md](SOURCE_REPORTS.md).

## Adicionar um detector

Implemente `scanner_core::Detector` e registre em `scanner_http::detectors::registry()`. O detector analisa uma `HttpObservation` imutável, sem poder de rede próprio. Deve fornecer ID, versão, cobertura (`passed/finding/not_run/error`) e evidência sem segredos. Uma mudança semântica na regra exige incrementar sua versão. Não use `passed` para sinalizar sucesso de uma verificação não realizada.

Uma nova requisição deve passar pelo transporte protegido, nunca por um cliente criado diretamente pelo detector. Não aceite comandos, URLs ou scripts retornados pelo alvo para execução automática. Não classifique cabeçalhos ausentes como exploração confirmada. CVE/CVSS requerem validação específica. Texto vindo do alvo é impresso no terminal só depois de `ui::printable`, que remove caracteres de controle.

## Dados

O histórico fica em `QYPHER_HOME/historico` quando definido; senão em `%APPDATA%\qypher\historico` (Windows), `~/Library/Application Support/qypher/historico` (macOS) ou `$XDG_DATA_HOME/qypher/historico` (Linux). Um JSON por auditoria, sem criptografia: trate como sensível. Em testes, defina `QYPHER_HOME` numa pasta temporária para não misturar com o seu histórico.

## Release

1. Atualize a versão em `Cargo.toml` (`[workspace.package]`) e em `package.json`, rode `cargo update --workspace --offline` e `npm install --package-lock-only`, e escreva a seção da versão no `CHANGELOG.md`.
2. Envie a tag `vX.Y.Z`. O workflow `release.yml` compila Windows, Linux e macOS e cria a release em rascunho, com as notas tiradas do CHANGELOG.
3. Baixe os executáveis do rascunho, teste em cada sistema e publique. A partir daí os instaladores do site passam a baixar essa versão.

## Dependências

Faça auditoria (`npm audit`, `cargo audit`) após atualizar dependências e trate alertas com análise de impacto. O workflow `dependencies.yml` roda as duas toda semana. `cargo audit` precisa ser instalado explicitamente (`cargo install cargo-audit --locked`).
