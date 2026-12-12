# Configuração Cloudflare — recursos existentes

Este repositório já está ligado aos recursos Cloudflare criados pelo proprietário. **Não crie uma nova D1 ou um novo bucket R2.**

| Recurso | Configuração |
|---|---|
| Worker | `eventos-studio-mario-api` |
| D1 binding | `DB` → `eventos_studio` |
| R2 binding | `MEDIA` → `eventomg` |
| Configuração | `apps/worker/wrangler.toml` |

## Deploy da API

Para Cloudflare Workers Builds, configure a raiz do repositório e:

- Deploy command: `npm run deploy:worker`
- Build command: instalação de dependências do workspace (o ambiente atual executa `bun install` com sucesso).
- Não mantenha `npx wrangler deploy` como deploy command no root. O Wrangler está instalado no workspace `@esm/worker`.

Se estiver a usar Cloudflare Pages, não use o projeto Pages para publicar o Worker: publique o frontend com `npm run build`, output `apps/web/dist`, e publique a API separadamente como Worker.

## Variáveis e secrets obrigatórios

1. Defina `PUBLIC_APP_ORIGIN` como a origem HTTPS exata do frontend publicado, sem barra final (ex.: `https://convites.seudominio.ao`). Não deixe `http://localhost:5173` em produção.
2. Defina `ADMIN_SETUP_KEY` como secret do Worker antes de criar o primeiro administrador.
3. No projeto de frontend, defina `VITE_API_BASE_URL` como o URL HTTPS público do Worker.
4. Confirme no painel do Worker que os bindings D1 `DB` e R2 `MEDIA` continuam associados aos recursos acima.

Nunca coloque secrets no frontend, no Git ou em mensagens. Não é necessário publicar o bucket R2 diretamente: o Worker serve os ficheiros aprovados pela rota `/media/:key`.

## Proteção dos dados D1

A base D1 existente possui um esquema próprio (por exemplo, `clients`, `orders`, `events`, `event_sections`, `guests`, `rsvps`, `checkins`, `photos` e `sessions`). As migrações em `apps/worker/migrations` descrevem um esquema antigo e incompatível.

**Não execute `wrangler d1 migrations apply` contra `eventos_studio`.** Não apague tabelas nem recrie a base. Qualquer evolução futura deve ser feita com migrações incrementais compatíveis, depois de backup e validação do esquema real.

## Verificações depois do deploy

- Abrir `GET /api/health` e confirmar `status: ok` e `database: connected`.
- Confirmar que o frontend consegue chamar a API (CORS e `VITE_API_BASE_URL`).
- Confirmar login, criação de rascunho, edição e publicação de evento.
- Confirmar upload e leitura de fotografia em R2.
- Testar RSVP apenas num evento publicado.
- Não considerar produção validada até estes testes serem concluídos.
