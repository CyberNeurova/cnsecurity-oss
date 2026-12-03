import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The engine host (`cnsecurity serve` or cn_web) serves the API; in dev, Vite
// forwards to it so the page and the API share an origin, as in production.
const engine = process.env.CN_ENGINE_URL ?? 'http://127.0.0.1:7711';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { '/v1': { target: engine, changeOrigin: false }, '/health': engine },
  },
  build: { outDir: 'dist', emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 1500 },
});
