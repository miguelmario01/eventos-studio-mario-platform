# Estado do projeto — Eventos Studio Mário

Última revisão do repositório: 13/12/2026.

## Implementado no código

- Website React responsivo e formulário de pedidos.
- Worker Cloudflare com ligação configurada à D1 `eventos_studio` e R2 `eventomg`.
- Autenticação por sessão, hash PBKDF2 e bootstrap inicial de administrador.
- Gestão inicial de pedidos, eventos e secções do convite.
- Gestão de convidados, importação/exportação CSV e links individuais RSVP.
- RSVP público e resumo de respostas.
- Check-in manual.
- Upload e leitura de fotografias em R2.
- Verificações de build e TypeScript no CI.

## Correções recentes

- A documentação deixa de instruir a criação de recursos duplicados ou a aplicação das migrações incompatíveis na D1 existente.
- Rotas administrativas e gestão de fotografias limitadas às funções `admin` e `staff`.
- RSVP bloqueado quando o evento não está publicado.
- Datas e horas do evento passam a ser separadas na resposta da API e combinadas sem sobrescrever uma à outra na persistência.
- Secções públicas passam a expor o título guardado no JSON de conteúdo.

## Ainda não concluído

- Testes de integração reais contra a D1 existente e o R2.
- Deploy e smoke tests no domínio final.
- Rate limiting abrangente, monitorização e backups.
- Bilhética e pagamentos reais com verificação server-side.
- Gestão completa de mesas e atribuição de lugares.
- Check-in QR com leitura na interface.
- Moderação/colaboração de galerias, mensagens, certificados e relatórios.
- Revisão de segurança completa e testes automatizados de API.

## Atenção operacional

Não executar as migrações atuais em `apps/worker/migrations` na base existente. Não afirmar que a plataforma está pronta para produção até validar os bindings, secrets, CORS, URL da API e fluxos reais no Cloudflare.
