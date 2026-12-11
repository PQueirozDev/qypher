# Contribuir com Qypher

Leia [arquitetura](docs/ARCHITECTURE.md), [desenvolvimento](docs/DEVELOPMENT.md) e [modelo de ameaças](docs/THREAT_MODEL.md). Discuta mudanças de protocolo, credenciais e scanners ativos antes de implementá-las. Pequenas correções podem ir diretamente para revisão.

Use branch por mudança e commits descritivos. Não reescreva módulos funcionais fora do escopo. Rust: rustfmt e Clippy sem avisos; site: TypeScript strict, HTML semântico e CSP sem script ou estilo inline. Não introduza dependências sem justificar manutenção, licença e custo de distribuição.

Inclua evidência de validação: `npm run check:rust` (fmt, Clippy e testes), `npm run check:version` e, se mexer no site, `npm run site:test`, conforme o alcance da mudança. Registre qualquer bloqueio; não descreva um teste não executado como aprovado. Código de rede exige fixtures locais e regressões para escopo, timeout, cancelamento e destinos especiais.

Não envie segredos, dados de clientes ou alvos não autorizados em fixtures, screenshots, issues ou relatórios. Use domínios reservados e loopback. Detectores precisam de cobertura e recomendações, sem CVE/CVSS presumido. Versões de detectores devem mudar quando sua semântica mudar. Atualize contratos dos relatórios, changelog e documentação juntos.

Pull requests devem explicar o problema, comportamento resultante, testes executados e limites. Ao trabalhar em paralelo, divida por módulos ou worktrees e não edite os mesmos arquivos simultaneamente. Alterações em fronteiras de confiança exigem revisão de segurança de outro mantenedor antes de release.

Ao contribuir, você disponibiliza suas alterações sob Apache-2.0 e concorda com o [código de conduta](CODE_OF_CONDUCT.md). Não há CLA adicional nesta etapa.
