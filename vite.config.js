// vite.config.js — builds the site into dist/ for GitHub Pages.
import { defineConfig } from 'vite';
import { resolve } from 'node:path';

export default defineConfig({
  base: './', // relative paths, so the site works at any GitHub Pages address
  build: {
    target: 'es2022',
    // the self-test page bundles all three compiled circuits (about 1.2 MB); that is expected
    chunkSizeWarningLimit: 1600,
    rollupOptions: {
      input: {
        main: resolve(import.meta.dirname, 'index.html'),
        tests: resolve(import.meta.dirname, 'tests.html'),
      },
    },
  },
  resolve: {
    alias: { 'node-seal-dist': resolve(import.meta.dirname, 'node_modules/node-seal/dist') },
  },
  worker: { format: 'es' },
  optimizeDeps: {
    // these load their own WebAssembly files; pre-bundling them breaks the paths
    exclude: ['@aztec/bb.js', '@noir-lang/noir_js', '@noir-lang/acvm_js', '@noir-lang/noirc_abi'],
  },
});
