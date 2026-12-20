import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, type Plugin } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/**
 * Injects real build-time benchmark JSON into `<script id="passarch-bench-data" type="application/json">`
 * so the scorecard works under strict `CSP: connect-src 'none'; script-src 'self'` with ZERO runtime fetch (P0-7).
 */
function embedBenchmarkDataPlugin(): Plugin {
  return {
    name: 'passarch-embed-benchmark-data',
    transformIndexHtml(html) {
      const dataPath = path.resolve(__dirname, 'src/data/benchmark-results.json');
      const raw = fs.existsSync(dataPath) ? fs.readFileSync(dataPath, 'utf8') : '{"models":[]}';
      // Escape `</script>` defensively inside JSON script tag
      const safeJson = raw.replace(/<\/script/gi, '<\\/script');
      return html.replace('__PASSARCH_BENCHMARK_JSON__', safeJson);
    },
  };
}

export default defineConfig({
  base: '/passarch/',
  plugins: [embedBenchmarkDataPlugin()],
  build: {
    // Output to dist/passarch/ for 1:1 path parity on Cloudflare Pages + Edge Router (P0-8)
    outDir: path.resolve(__dirname, 'dist/passarch'),
    emptyOutDir: true,
    assetsInlineLimit: 0,
    rollupOptions: {
      input: {
        en: path.resolve(__dirname, 'index.html'),
        zh: path.resolve(__dirname, 'zh/index.html'),
      },
    },
  },
});
