# Eventos Studio Mário

Plataforma independente de convites digitais e gestão de eventos, preparada para Angola (pt-AO, Africa/Luanda, AOA/Kz e telefone +244).

## Estado da entrega incremental

Já estão no repositório: website React responsivo, formulário de pedidos, painel administrativo inicial em `/admin`, autenticação por sessão com hash PBKDF2, gestão inicial de eventos e pedidos, gestão inicial de convidados, RSVP individual por token, check-in com proteção contra duplicação, endpoint de consulta de eventos publicados, esquema D1 e configuração base para R2.

**Não é ainda a plataforma integral.** Editor visual completo, experiência pública de convite, uploads R2, leitura QR, mesas, bilhetes/pagamentos reais, galerias, conferências, certificados, comunicação e relatórios continuam por implementar. Não declarar produção nem testes completos antes de executar build, typecheck e testes reais.

## Requisitos e desenvolvimento local

- Node.js 20+
- npm 10+
- Conta Cloudflare para deploy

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

Copie `apps/web/.env.example` para `apps/web/.env.local`. Para desenvolvimento local, configure D1 e R2 no Wrangler e copie `apps/worker/.dev.vars.example` para `apps/worker/.dev.vars`. Nunca faça commit destes ficheiros locais.

## Cloudflare: criar recursos novos

Não reutilize IDs, buckets, tokens ou credenciais de projetos antigos.

1. Cloudflare → **Workers & Pages → D1 SQL Database → Create**: crie uma base nova chamada `eventos-studio-mario-db`.
2. Copie o Database ID e substitua `REPLACE_WITH_NEW_D1_DATABASE_ID` em `apps/worker/wrangler.toml`.
3. Cloudflare → **R2 Object Storage → Create bucket**: crie um bucket novo e substitua `REPLACE_WITH_NEW_R2_BUCKET_NAME`.
4. Confirme bindings `DB` (D1) e `MEDIA` (R2).
5. Aplique migrações: `npx wrangler d1 migrations apply eventos-studio-mario-db --remote`.
6. Defina `ADMIN_SETUP_KEY` como secret do Worker: `npx wrangler secret put ADMIN_SETUP_KEY`.
7. Defina `PUBLIC_APP_ORIGIN` com a origem HTTPS final do website.

Para D1 local: `npx wrangler d1 migrations apply eventos-studio-mario-db --local`.

## Criar o primeiro administrador

Depois de aplicar as migrações e definir `ADMIN_SETUP_KEY`, envie uma única vez um POST para `/api/setup` com JSON:

```json
{"setupKey":"CHAVE_CONFIGURADA_NO_WORKER","email":"admin@seudominio.ao","password":"PASSWORD_FORTE_COM_12_OU_MAIS_CARACTERES","name":"Administrador"}
```

Use um cliente HTTP seguro. Não partilhe chave ou password na conversa nem as guarde no repositório. O endpoint bloqueia novos registos quando já existe um utilizador. Aceda a `/admin` para iniciar sessão.

## Endpoints desta etapa

- `GET /api/health`
- `POST /api/setup`
- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `POST /api/requests`
- `GET /api/admin/overview`
- `GET/PATCH /api/admin/requests`
- `GET/POST /api/admin/events`
- `GET/PATCH /api/admin/events/:id`
- `GET/POST /api/admin/events/:id/guests`
- `POST /api/admin/events/:id/checkin`
- `GET /api/public/events/:slug` (eventos publicados)
- `POST /api/public/rsvp/:token`

## Verificação

Execute `npm run build` e `npm run typecheck` localmente após instalar dependências. Teste as duas migrações numa base D1 nova antes de usar dados reais. Ainda não foi executado um build/teste de integração nesta sessão; não interprete commits como validação funcional.

## Documentação

- `docs/ARCHITECTURE.md`
- `docs/DATA_MODEL.md`
- `docs/CLOUDFLARE.md`

Nunca confirme pagamentos sem verificação do fornecedor no servidor. Antes de produção, acrescentar rate limiting, proteção anti-abuso, revisão de segurança, backups, limites de uploads, política de retenção e testes abrangentes.
