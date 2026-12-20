# Passarch Edge Router (`https://passforai.org/passarch/`)

This Cloudflare Worker mounts the independent Cloudflare Pages project (`passforai-passarch.pages.dev`) under `https://passforai.org/passarch/` with 1:1 path parity (`dist/passarch/`).

## Deployment & Zone Checklist
1. Deploy `packages/web/dist` (containing `passarch/index.html`, `passarch/zh/index.html`, and `passarch/assets/*`) to Cloudflare Pages project `passforai-passarch`.
2. Deploy `edge-router/worker.js` with `wrangler deploy`.
3. In Cloudflare Dashboard → `passforai.org` → **Rules → Configuration Rules**, add a rule matching `URI Path starts with /passarch` and disable:
   - Email Address Obfuscation
   - Rocket Loader
   - Zaraz
   - Automatic Cloudflare Web Analytics injection
4. Verify in Chrome DevTools:
   - `GET https://passforai.org/passarch/` and `/passarch/zh/` return HTTP 200
   - Response headers include `Content-Security-Policy` with `connect-src 'none'`, `Permissions-Policy` with `browsing-topics=()`, and ZERO `Set-Cookie`
   - Zero `securitypolicyviolation` console events and zero third-party network requests
