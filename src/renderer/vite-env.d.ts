/// <reference types="vite/client" />

import type { ScanConfig } from '@shared/types'

/** Shape installed by electron/preload.ts via contextBridge.exposeInMainWorld('scanner', …). */
export interface ScannerBridgeApi {
  pickDirectory(): Promise<string | null>
  samplesDirectory(): Promise<string>
  validateDirectory(dir: string): Promise<boolean>
  start(config: ScanConfig): Promise<{ ok: boolean; error: string | null }>
  cancel(): Promise<boolean>
  exportReport(
    format: 'json' | 'csv' | 'html',
    result: unknown
  ): Promise<{ saved: boolean; filePath?: string }>
  reveal(filePath: string): Promise<boolean>
  onProgress(handler: (p: unknown) => void): () => void
  onFindings(handler: (f: unknown) => void): () => void
  onComplete(handler: (r: unknown) => void): () => void
}

declare global {
  interface Window {
    scanner: ScannerBridgeApi
  }
}

export {}
