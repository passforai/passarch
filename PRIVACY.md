# Privacy Policy

## Local CLI & Core Library (`@passforai/passarch`, `@passforai/passarch-core`)
- **Zero telemetry, zero cloud scanning, zero accounts**: `audit`, `pin`, `verify`, `hook`, `wrap`, `approve`, and `log` execute 100% locally on your device. No tool schemas, configs, or audit logs are ever transmitted to PassForAI servers.
- **Redacted local logs**: Runtime JSONL logs under `~/.passarch/logs/` mask detected secrets and rotate automatically (default 14 days).
- **Optional `eval` command**: Connects only to the standard model API endpoint you explicitly configure via CLI flags or environment variables.

## Web Experience (`https://passforai.org/passarch/`)
- The Offline Inspector executes `@passforai/passarch-core` 100% inside your browser.
- The response enforces `Content-Security-Policy: ... connect-src 'none'`, blocking outbound `fetch`, XHR, and WebSockets at the browser layer.
- Zero third-party analytics (no GA4, no Clarity, no external font CDNs).
- **Same-origin transparency**: Because `/passarch/` is mounted under `passforai.org`, the Cloudflare Edge Router strips incoming `Cookie` headers before forwarding requests to the static upstream and never emits `Set-Cookie`.
