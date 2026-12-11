# Dependências de terceiros

O Qypher usa dependências open source com suas próprias licenças. Este inventário cobre as principais; antes de cada release, gere o inventário completo do grafo (por exemplo, com `cargo about` ou `cargo deny`) e preserve os avisos exigidos pelas dependências transitivas.

## CLI `qypher` (executável distribuído)

| Componente         | Uso                                                | Licença                                   |
| ------------------ | -------------------------------------------------- | ----------------------------------------- |
| tokio              | Execução assíncrona                                | MIT                                       |
| reqwest / rustls   | HTTP e TLS                                         | MIT / Apache-2.0 / ISC, conforme o pacote |
| hickory-resolver   | Consultas de DNS (SPF, DMARC, domínios de scripts) | MIT / Apache-2.0                          |
| crossterm          | Teclado e tela da sessão interativa                | MIT                                       |
| lopdf              | Escrita e leitura de PDF                           | MIT                                       |
| serde / serde_json | Relatórios JSON e SARIF                            | MIT / Apache-2.0                          |

## Site (`site/`)

| Componente         | Uso                                     | Licença                   |
| ------------------ | --------------------------------------- | ------------------------- |
| Geist / Geist Mono | Fontes servidas pelo próprio site       | SIL Open Font License 1.1 |
| Phosphor Icons     | Ícones do site (SVG embutidos no build) | MIT                       |

As fontes Geist e Geist Mono mantêm o copyright dos Geist Project Authors; os textos de licença estão em `licenses/Geist-OFL.txt`, `licenses/GeistMono-OFL.txt` e, junto das fontes publicadas, em `site/public/fonts/`. A licença do Phosphor está em `site/icons/LICENSE`.
