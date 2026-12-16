# Envelope fotográfico de casamento

A implementação ativa está integrada em `src/InvitePage.tsx` e `src/styles.css`.

## Ficheiros de imagem

Os três recursos usados pelo convite público ficam em `public/assets/envelopes/`:
- `wedding-envelope-base.jpg` — imagem frontal fixa do envelope.
- `wedding-envelope-flap-crop.png` — aba superior, animada na abertura.
- `wedding-envelope-seal-crop.png` — lacre fotográfico imóvel, usado como botão.

## Comportamento

- A camada fotográfica é aplicada apenas quando o estilo do envelope é `romantic` (casamento).
- Os outros estilos continuam a usar a ilustração e o lacre SVG existentes, evitando mostrar o envelope de casamento em aniversários, eventos infantis, formaturas ou eventos empresariais.
- O cartão do convite continua a ser conteúdo React dinâmico, alimentado pelos dados públicos do evento.
- A abertura inicia ao tocar no lacre e respeita a preferência de movimento reduzido do dispositivo.

## Verificação

Executar na raiz do repositório:

```sh
npm install --no-audit --no-fund
npm run build
npm run typecheck
```

A branch de desenvolvimento deve ser validada em preview antes de integrar na branch principal.
