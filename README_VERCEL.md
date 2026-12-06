# Galego Inframe — Site & Chaves (Vercel)

Esta pasta contem **apenas** o necessario para subir na Vercel:
- `public/index.html` — Portal do cliente (consulta de chave, login, cadastro)
- `public/admin.html` — Painel administrativo para gerar/revogar/resetar HWID
- `api/index.py` — Backend Python serverless (WSGI)
- `requirements.txt` — Driver PostgreSQL puro Python (`pg8000`)
- `vercel.json` — Rotas da Vercel

## Passo a passo para subir na Vercel

1. **Banco de dados (obrigatorio na Vercel):**
   Na Vercel o SQLite em disco apaga quando a funcao reinicia. No painel do seu projeto na Vercel, va em **Storage -> Connect Database -> Neon (Postgres)** (plano gratuito). Ele ja cria a variavel `POSTGRES_URL` / `DATABASE_URL` automaticamente.
2. **Segredo de assinatura e pacote criptografado:**
   Em **Settings -> Environment Variables**, adicione:
   - `GALEGO_AUTH_SECRET`: qualquer frase longa aleatoria (ex.: 64 caracteres).
   - *(Para instalacao apos ativar a key)* Suba o arquivo `galego_core.enc` gerado pelo `portal/packager.py` no Vercel Blob / Cloudflare R2 / Release e adicione:
     - `GALEGO_CORE_URL`: link direto do arquivo `.enc`
     - `GALEGO_CORE_KEY`: chave AES-256 gerada pelo `packager.py` (nunca vai dentro do `.exe`)
     - `GALEGO_CORE_SHA256`: hash SHA-256 gerado pelo `packager.py`
3. **Deploy:**
   Suba esta pasta (`galego-site-vercel`) por GitHub ou `npx vercel --prod`.
4. **Primeiro acesso:**
   Acesse `https://seu-site.vercel.app/admin` e crie a senha do administrador.
5. **Conectar o launcher:**
   Em `GALEGO INFRAME/portal/auth_config.json`, coloque:
   ```json
   {
     "auth_url": "https://seu-site.vercel.app",
     "require_key": true
   }
   ```
