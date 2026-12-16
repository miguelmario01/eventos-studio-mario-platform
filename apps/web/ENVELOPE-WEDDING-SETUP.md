# Envelope fotográfico de casamento

Esta branch adiciona o componente React `WeddingEnvelope` e os estilos da abertura em camadas.

## Assets necessários
Copiar os três ficheiros do pacote de preparação para `apps/web/public/assets/envelopes/`:
- `wedding-envelope-base.jpg`
- `wedding-envelope-flap-crop.png`
- `wedding-envelope-seal-crop.png`

## Integração
O componente está em `apps/web/src/WeddingEnvelope.tsx`. O conteúdo do convite deve ser passado em `children`, para continuar a usar os dados reais do evento. O lacre é uma imagem independente num botão transparente e não tem animação; só a aba superior roda.

Esta branch ainda não altera a página pública `InvitePage` nem deve ser publicada antes de adicionar os três assets e testar a abertura em telemóvel e desktop.
