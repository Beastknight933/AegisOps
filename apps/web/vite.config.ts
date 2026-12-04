import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const tfgUrl = process.env.TRUEFORGE_BASE_URL || 'http://127.0.0.1:8790';
const obsUrl = process.env.OBSERVABILITY_URL || 'http://127.0.0.1:8792';
const gitUrl = process.env.GIT_DEPLOY_URL || 'http://127.0.0.1:8793';
const zepUrl = process.env.ZEP_SERVER_URL || 'http://127.0.0.1:8794';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: Number(process.env.WEB_UI_PORT || 5173),
    proxy: {
      '/api': {
        target: tfgUrl,
        changeOrigin: true,
      },
      '/healthz': {
        target: tfgUrl,
        changeOrigin: true,
      },
      '/obs-api': {
        target: obsUrl,
        changeOrigin: true,
        rewrite: path => path.replace(/^\/obs-api/, ''),
      },
      '/git-api': {
        target: gitUrl,
        changeOrigin: true,
        rewrite: path => path.replace(/^\/git-api/, ''),
      },
      '/zep-api': {
        target: zepUrl,
        changeOrigin: true,
        rewrite: path => path.replace(/^\/zep-api/, ''),
      },
    },
  },
});
