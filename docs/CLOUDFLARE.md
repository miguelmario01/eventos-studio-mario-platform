# Configuração Cloudflare

O projeto deve usar recursos Cloudflare novos e independentes. Não reutilize IDs de D1, buckets, Workers ou tokens de projetos anteriores.

1. Criar uma nova base D1 no painel Cloudflare.
2. Copiar o identificador real da base para a associação D1 em `apps/worker/wrangler.toml`.
3. Criar um bucket R2 novo e definir o nome real no binding R2.
4. Instalar dependências e aplicar a migração com Wrangler, depois de configurar o binding.
5. Testar a API e uploads antes de publicar.

Nunca guardar tokens, passwords ou credenciais no frontend ou no Git. Usar secrets do Wrangler para segredos de runtime.

Os valores de D1 e R2 permanecem placeholders até à criação dos recursos.
