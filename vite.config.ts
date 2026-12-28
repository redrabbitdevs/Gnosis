import { readFileSync } from 'node:fs';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

// GitHub Pages sends no headers of its own, so the same content policy goes into the page
const policy = "default-src 'self'; img-src 'self' data:; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https:; object-src 'none'; base-uri 'none'; form-action 'self'";
const pages: Plugin = { name: 'pages-policy', generateBundle() { this.emitFile({ type: 'asset', fileName: 'gnosis.user.js', source: readFileSync('addon/gnosis.user.js') }); }, transformIndexHtml: () => [{ tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: policy }, injectTo: 'head-prepend' }] };

export default defineConfig(({ mode }) => ({
  // relative paths, so the Pages build works under /<repository>/
  base: './',
  plugins: [react(), ...(mode === 'pages' ? [pages] : [])],
  // fonts stay as files, because the server's content policy does not allow inline ones
  build: { assetsInlineLimit: 0 },
  worker: { format: 'es' },
  optimizeDeps: { exclude: ['@sqlite.org/sqlite-wasm'] },
  server: { proxy: { '/api': 'http://127.0.0.1:8080', '/auth': 'http://127.0.0.1:8080' } },
}));
