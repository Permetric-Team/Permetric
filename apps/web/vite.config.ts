/// <reference types="vitest" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { fileURLToPath } from 'node:url';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    // Bind IPv4 loopback explicitly: on hosts where "localhost" resolves to ::1
    // first, the default binds IPv6-only and browsers reaching 127.0.0.1 fail.
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/v1': {
        // 127.0.0.1 (not "localhost") for the same reason on the proxy target.
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: 'jsdom',
    globals: false,
    setupFiles: ['./src/test/setup.ts'],
  },
});
