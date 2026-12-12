# Eventos Studio Mário

Plataforma independente de convites digitais e gestão de eventos, preparada para Angola (pt-AO, Africa/Luanda, AOA/Kz e telefone +244).

## Estado atual

O repositório contém website React, API Cloudflare Worker, autenticação por sessão, gestão inicial de pedidos/eventos/convidados, RSVP individual, check-in manual e uploads de fotografias para Cloudflare R2.

A implementação continua incremental. Bilhética e pagamentos com confirmação no servidor, gestão completa de mesas, QR check-in, galerias colaborativas, mensagens, certificados e relatórios ainda precisam de implementação e testes de integração.

## Recursos Cloudflare já existentes

Este projeto está configurado para os recursos já criados pelo proprietário:

- D1: `eventos_studio` (binding `DB`)
- R2: `eventomg` (binding `MEDIA`)
- Worker: `eventos-studio-mario-api`

Os identificadores estão configurados em `apps/worker/wrangler.toml`. **Não crie recursos duplicados e não aplique as migrações incluídas neste repositório à base D1 existente.** As migrações SQL antigas descrevem um modelo diferente do esquema real já existente e são apenas referência histórica para desenvolvimento isolado.

## Desenvolvimento local

Requisitos: Node.js 20+ e npm 10+.

```bash
npm install
npm run dev
```

Frontend: http://localhost:5173

Noutro terminal:

```bash
npm run dev:worker
```

API: http://localhost:8787

Copie `apps/web/.env.example` para `apps/web/.env.local`. Para o Worker local, configure `apps/worker/.dev.vars` com valores locais. Nunca faça commit de secrets.

## Deploy

### Frontend (Cloudflare Pages)

- Root directory: raiz do repositório.
- Build command: `npm run build`.
- Build output directory: `apps/web/dist`.
- Defina a variável de build `VITE_API_BASE_URL` para o URL HTTPS público do Worker (por exemplo, `https://eventos-studio-mario-api.<subdominio>.workers.dev`). Substitua pelo URL real do seu Worker.

### API (Cloudflare Workers Builds)

- Root directory: raiz do repositório.
- Build command: `npm install` (ou comando de instalação já usado pelo ambiente).
- Deploy command: `npm run deploy:worker`.
- Não use `npx wrangler deploy` no root: o Wrangler é dependência do workspace `apps/worker`.
- Confirme que os bindings D1 `DB` e R2 `MEDIA` estão associados ao Worker.
- Configure `PUBLIC_APP_ORIGIN` com a origem HTTPS exata do frontend publicado, sem barra final. O valor local em `wrangler.toml` é apenas para desenvolvimento.
- Configure `ADMIN_SETUP_KEY` como secret do Worker antes do primeiro bootstrap de administrador.

**Não execute** `wrangler d1 migrations apply` na base `eventos_studio`. Preserve os dados e o esquema existentes.

## Primeiro administrador

Depois de configurar `ADMIN_SETUP_KEY`, envie uma única vez POST para `/api/setup` com JSON contendo `setupKey`, `email`, `password` (mínimo 12 caracteres) e `name`. Use um cliente HTTP seguro. Nunca partilhe a chave ou palavra-passe no chat nem as guarde no Git. O endpoint bloqueia novos registos quando já existe utilizador.

## Endpoints implementados nesta etapa

- `GET /api/health`
- `POST /api/setup`
- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `POST /api/requests`
- `GET /api/admin/overview`
- `GET/PATCH /api/admin/requests`
- `GET/POST /api/admin/events`
- `GET/PATCH /api/admin/events/:id`
- `GET/PUT /api/admin/events/:id/sections`
- `GET/POST /api/admin/events/:id/guests`
- `GET/POST /api/admin/events/:id/photos`
- `POST /api/admin/events/:id/checkin`
- `GET /api/public/events/:slug` e `GET /api/public/events/:slug/photos`
- `GET/POST /api/public/rsvp/:token`

## Verificação e segurança

Execute `npm run build` e `npm run typecheck`. Faça testes de integração numa base isolada com o esquema correto antes de qualquer alteração de dados. A API exige sessão para rotas administrativas e limita a administração às funções `admin` e `staff`. Antes de produção, ainda são necessários testes reais de deploy, CORS com os domínios finais, rate limiting abrangente, monitorização, backups e revisão de segurança.

Consulte `docs/CLOUDFLARE.md` e `docs/PROJECT-STATUS.md` para os passos e limitações atuais.
