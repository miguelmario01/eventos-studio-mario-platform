# Eventos Studio Mário

Plataforma independente de convites digitais e gestão de eventos, preparada para Angola (pt-AO, Africa/Luanda, AOA/Kz, telefone +244).

## Estado desta entrega

Esta é a primeira base executável do produto: website público React, formulário de solicitação, API Cloudflare Worker, migração inicial D1 e configuração preparada para R2. Não representa ainda a plataforma integral descrita no caderno de requisitos. Autenticação administrativa, editor visual persistente, RSVP individual, QR check-in, pagamentos e restantes módulos ainda precisam de implementação e testes.

## Requisitos locais

- Node.js 20 ou superior
- npm 10 ou superior
- Conta Cloudflare para deploy posterior

## Desenvolvimento

```bash
npm install
npm run dev
```

Frontend: http://localhost:5173

Para executar a API localmente, configure primeiro D1/R2 no `apps/worker/wrangler.toml` conforme `docs/CLOUDFLARE.md`, depois:

```bash
npm run dev:worker
```

Defina `VITE_API_BASE_URL=http://localhost:8787` no `.env` da raiz para ligar o formulário à API local. Sem API configurada, o formulário abre uma conversa WhatsApp como alternativa e não afirma que guardou o pedido.

## Build e verificação

```bash
npm run build
npm run typecheck
```

## Estrutura

- `apps/web`: frontend React + TypeScript + Vite
- `apps/worker`: API Cloudflare Workers
- `apps/worker/migrations`: migrações SQL D1
- `assets/reference`: imagens de referência fornecidas pelo utilizador
- `docs`: arquitetura, dados e configuração Cloudflare

## Segurança

Não adicionar tokens, passwords, `.dev.vars`, `.env` nem IDs privados a commits públicos. O endpoint de pedidos é uma primeira implementação e precisa de rate limiting e protecção anti-abuso antes de produção. Não há endpoint de login implementado nesta fase.
