/**
 * Passarch Edge Router (Cloudflare Worker)
 * Mounts independent Cloudflare Pages (`passforai-passarch.pages.dev`) under
 * `https://passforai.org/passarch/` with 1:1 path parity (dist/passarch/),
 * cookie stripping, zero Set-Cookie, and strict CSP (`connect-src 'none'`).
 *
 * Pair with Cloudflare Zone Configuration Rules on `/passarch/*` disabling:
 * Email Obfuscation, Rocket Loader, Zaraz, and automatic Web Analytics injection.
 */

const UPSTREAM_ORIGIN = 'https://passforai-passarch.pages.dev';

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'",
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), browsing-topics=()',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
};

export default {
  async fetch(request) {
    const url = new URL(request.url);

    // Redirect `/zh/passarch` or `/zh/passarch/*` cleanly to `/passarch/zh/` (preserving query)
    if (url.pathname === '/zh/passarch' || url.pathname.startsWith('/zh/passarch/')) {
      const suffix = url.pathname.slice('/zh/passarch'.length).replace(/^\/+/, '');
      const dest = `https://${url.host}/passarch/zh/${suffix}${url.search}`;
      return Response.redirect(dest, 301);
    }

    // Redirect bare `/passarch` -> `/passarch/` (preserving query)
    if (url.pathname === '/passarch') {
      return Response.redirect(`https://${url.host}/passarch/${url.search}`, 301);
    }

    // Strip all incoming request Cookies before forwarding to static upstream (P0-8)
    const cleanHeaders = new Headers();
    for (const [k, v] of request.headers.entries()) {
      const lower = k.toLowerCase();
      if (lower === 'cookie' || lower === 'authorization') continue;
      if (['accept', 'accept-encoding', 'accept-language', 'if-none-match', 'if-modified-since'].includes(lower)) {
        cleanHeaders.set(k, v);
      }
    }

    // 1:1 path forwarding (no prefix stripping, preserves `_headers` and asset paths)
    const upstreamUrl = `${UPSTREAM_ORIGIN}${url.pathname}${url.search}`;
    const upstreamRes = await fetch(upstreamUrl, {
      method: request.method === 'HEAD' ? 'HEAD' : 'GET',
      headers: cleanHeaders,
      redirect: 'manual',
    });

    const outHeaders = new Headers(upstreamRes.headers);
    outHeaders.delete('set-cookie');

    // Rewrite any upstream Pages redirect Location back onto passforai.org (preserving directory, query, and hash)
    const loc = outHeaders.get('location');
    if (loc) {
      try {
        const parsedLoc = new URL(loc, upstreamUrl);
        if (parsedLoc.origin === UPSTREAM_ORIGIN) {
          outHeaders.set('location', `https://${url.host}${parsedLoc.pathname}${parsedLoc.search}${parsedLoc.hash}`);
        }
      } catch {
        // leave relative Location intact
      }
    }

    for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
      outHeaders.set(k, v);
    }

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: outHeaders,
    });
  },
};
