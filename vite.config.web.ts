import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath, URL } from 'node:url'

const r = (p: string) => fileURLToPath(new URL(p, import.meta.url))

/**
 * Browser-only build of the renderer (npm run dev:web).
 *
 * Same React app and same scanner rules as the Electron desktop tool, served over
 * http://localhost so it can be opened in a browser: the `window.scanner` contract is
 * fulfilled by src/renderer/browserBridge.ts instead of the preload/IPC layer, so this
 * config deliberately has no `main`/`preload` entries.
 */
export default defineConfig({
  root: r('./src/renderer'),
  plugins: [react()],
  resolve: {
    alias: {
      '@shared': r('./src/shared'),
      '@scanner': r('./src/scanner')
    }
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    // The bundled sample fixtures under samples/ are imported outside the renderer root.
    fs: { allow: [r('.')] }
  },
  build: {
    outDir: r('./dist-web'),
    emptyOutDir: true
  }
})
