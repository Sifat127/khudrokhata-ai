# KhudroKhata Backend (Cloudflare Worker + D1)

Single-file Worker, no dependencies. Frontend: Vercel / GitHub Pages.

## API
- `GET /api/health`
- `POST /api/register` {name, address, phone (mandatory, unique username), gmail?, shop_name?, password} → {token, user}
- `POST /api/login` {phone, password} → {token, user}  (no OTP)
- `GET|PUT /api/me`, `POST /api/logout`  (Bearer token)
- `GET|PUT /api/state` — whole app-state JSON per user (frontend migration path)
- CRUD `GET|POST /api/transactions|customers|inventory`, `GET|PUT|PATCH|DELETE /api/<table>/<id>` — all scoped by user_id
- `GET /api/export.csv`

Security: PBKDF2-SHA256 (100k iterations) password hash + per-user salt; session token random, only SHA-256 hash stored, 30-day expiry. CORS: khudrokhata-ai.vercel.app, *.vercel.app, sifat127.github.io, localhost.

## Deploy (needs Cloudflare auth)
Wrangler needs authentication — either `npx wrangler login` (browser, account owner) or
`CLOUDFLARE_API_TOKEN=<token with Workers Scripts + D1 edit>` + `CLOUDFLARE_ACCOUNT_ID=1af86460fef65beb9f63b68fb15eb875`.

```bash
cd backend
npm install
npm run deploy   # applies D1 migrations (migrations/0001_init.sql) then deploys
```

D1 database `khudrokhata-db` id `fc9889e4-b511-47ab-be35-2209adcf1d20` is already in wrangler.toml.
After deploy, point the frontend API base to the Worker URL (https://khudrokhata-api.<subdomain>.workers.dev).

## Local test
Tested with Node + in-memory SQLite mock of the D1 API: health, register, duplicate phone 409,
bad login 401, login, me, transaction create, state PUT/GET, CSV export, cross-user isolation,
unauthorized 401, logout invalidation — all pass.

## Cloudflare Workers Builds (GitHub)
- Root directory: `backend`
- Build command: `npm install`
- Deploy command: `npm run deploy`

Deploy note: Workers Builds deploys backend/ on push to main (2026-12-25).
