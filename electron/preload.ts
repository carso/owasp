import { contextBridge, ipcRenderer } from 'electron'
import type { ScanConfig } from '@shared/types'

// Channel names mirrored from electron/ipc/scan.ts (kept literal: preload is
// sandboxed and cannot import main-process modules).
const CHANNELS = {
  pickDirectory: 'scanner:pick-directory',
  samplesDirectory: 'scanner:samples-directory',
  validateDirectory: 'scanner:validate-directory',
  start: 'scanner:start',
  cancel: 'scanner:cancel',
  progress: 'scanner:progress',
  findings: 'scanner:findings',
  complete: 'scanner:complete',
  export: 'scanner:export',
  reveal: 'scanner:reveal'
} as const

/** Minimal subscription wrapper: only the fixed payload channel reaches the renderer. */
function subscribe(channel: string, handler: (payload: unknown) => void): () => void {
  const listener = (_event: Electron.IpcRendererEvent, payload: unknown) => handler(payload)
  ipcRenderer.on(channel, listener)
  return () => ipcRenderer.removeListener(channel, listener)
}

const api = {
  pickDirectory: (): Promise<string | null> => ipcRenderer.invoke(CHANNELS.pickDirectory),
  samplesDirectory: (): Promise<string> => ipcRenderer.invoke(CHANNELS.samplesDirectory),
  validateDirectory: (dir: string): Promise<boolean> =>
    ipcRenderer.invoke(CHANNELS.validateDirectory, dir),
  start: (config: ScanConfig): Promise<{ ok: boolean; error: string | null }> =>
    ipcRenderer.invoke(CHANNELS.start, config),
  cancel: (): Promise<boolean> => ipcRenderer.invoke(CHANNELS.cancel),
  exportReport: (
    format: 'json' | 'csv' | 'html',
    result: unknown
  ): Promise<{ saved: boolean; filePath?: string }> =>
    ipcRenderer.invoke(CHANNELS.export, { format, result }),
  reveal: (filePath: string): Promise<boolean> => ipcRenderer.invoke(CHANNELS.reveal, filePath),
  onProgress: (handler: (p: unknown) => void) => subscribe(CHANNELS.progress, handler),
  onFindings: (handler: (f: unknown) => void) => subscribe(CHANNELS.findings, handler),
  onComplete: (handler: (r: unknown) => void) => subscribe(CHANNELS.complete, handler)
}

contextBridge.exposeInMainWorld('scanner', api)

export type ScannerApi = typeof api
