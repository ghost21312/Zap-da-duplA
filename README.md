# Zap da dupla

Chat privado estilo WhatsApp, rodando de graça no Cloudflare Workers.

- Contas com usuário e senha
- Texto e links clicáveis
- Áudio gravado na hora (botão do microfone)
- Fotos, vídeos, áudios e qualquer arquivo (até 25 MB cada)
- Apagar mensagem pra todos, contador de não lidas, notificações no navegador

## Publicar (1 clique)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ghost21312/zap-da-dupla)

O Cloudflare cria sozinho o banco (D1) e o armazenamento de arquivos (KV), tudo no plano gratuito.

## Opcional: travar cadastro com código de convite

No painel do Cloudflare → Workers → zap-da-dupla → Settings → Variables, crie a variável
`INVITE_CODE` com um código. Depois disso só cria conta quem souber o código.

## Rodar no computador

```
npm install
npm run dev
```
