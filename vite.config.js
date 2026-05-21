import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  base: '/',
  build: {
    outDir: 'dist_web',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      // Forward tất cả /api/* HTTP requests sang Flask (port 5000)
      '/api': {
        target: 'http://localhost:5000',
        changeOrigin: true,
        // WebSocket upgrade cho /api/ws
        ws: true,
      },
    },
  },
});