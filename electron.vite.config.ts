import { defineConfig, externalizeDepsPlugin } from 'electron-vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath, URL } from 'node:url'

const r = (p: string) => fileURLToPath(new URL(p, import.meta.url))

export default defineConfig({
  main: {
    plugins: [externalizeDepsPlugin()],
    resolve: {
      alias: {
        '@scanner': r('./src/scanner'),
        '@shared': r('./src/shared')
      }
    },
    build: {
      outDir: 'dist-electron/main',
      rollupOptions: {
        input: { index: r('./electron/main.ts') }
      }
    }
  },
  preload: {
    plugins: [externalizeDepsPlugin()],
    resolve: {
      alias: {
        '@scanner': r('./src/scanner'),
        '@shared': r('./src/shared')
      }
    },
    build: {
      outDir: 'dist-electron/preload',
      rollupOptions: {
        input: { index: r('./electron/preload.ts') }
      }
    }
  },
  renderer: {
    root: r('./src/renderer'),
    plugins: [react()],
    resolve: {
      alias: {
        // @scanner is used by the browser bridge, which lets the same renderer run
        // outside Electron; the desktop path still scans through the main process.
        '@shared': r('./src/shared'),
        '@scanner': r('./src/scanner')
      }
    },
    build: {
      outDir: r('./dist-electron/renderer'),
      emptyOutDir: true
    }
  }
})
