import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  // relative paths, so the Pages build works under /<repository>/
  base: './',
  plugins: [react()],
  // fonts stay as files, because the server's content policy does not allow inline ones
  build: { assetsInlineLimit: 0 },
  server: { proxy: { '/api': 'http://127.0.0.1:8080', '/auth': 'http://127.0.0.1:8080' } },
});
