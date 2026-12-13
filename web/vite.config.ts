import { defineConfig } from 'vitest/config';
import { loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  return {
    plugins: [react()],
    optimizeDeps: {
      include: ['monaco-editor', 'monaco-yaml', 'monaco-yaml/yaml.worker.js', 'yaml'],
    },
    server: {
      host: '0.0.0.0',
      proxy: {
        '/api': {
          target: env.HANABI_API_PROXY || 'http://127.0.0.1:8080',
          changeOrigin: true,
        },
      },
    },
    build: {
      rollupOptions: {
        output: {
          manualChunks(id) {
            if (id.includes('/node_modules/@mantine/')) return 'mantine';
            if (id.includes('/node_modules/@tabler/icons-react/')) return 'icons';
            if (/\/node_modules\/(react|react-dom|scheduler)\//.test(id)) return 'react';
          },
        },
      },
    },
    test: {
      environment: 'node',
    },
  };
});
