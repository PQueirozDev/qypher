# Segurança e divulgação responsável

Só a versão mais recente do Qypher recebe correções. Nenhum resultado garante segurança: não use o Qypher como única barreira nem como prova de conformidade.

Use apenas alvos próprios ou explicitamente autorizados. O Qypher não faz exploração, força bruta, persistência, evasão nem varreduras autenticadas, e pedidos de recursos destrutivos ou de execução arbitrária de comandos não serão aceitos.

## Reportar falhas do Qypher

Use o relato privado do GitHub: aba **Security → Report a vulnerability** do repositório. Se ele não estiver disponível, procure o mantenedor pelo contato em https://pqueirozdev.com.br antes de enviar detalhes. Não publique segredos, payloads com dados reais ou detalhes exploráveis em issues públicas.

Inclua a versão (`qypher version`), o sistema operacional e o terminal, os passos mínimos usando a fixture local (`examples/fixture-server.mjs`), o impacto e evidência sanitizada. Não teste sistemas de terceiros para demonstrar uma falha. Aguarde a coordenação antes de divulgar detalhes sensíveis. Ainda não há SLA nem programa de recompensa.

## Dados locais

O histórico de auditorias e os relatórios podem conter endereços e detalhes do seu site e ficam sem criptografia na pasta do usuário: proteja sua conta e seu disco. Os instaladores conferem o SHA-256 de cada executável antes de instalar; os executáveis ainda não têm assinatura de código, então o Windows e o macOS podem avisar na primeira execução.
