import { BrowserWindow, dialog, ipcMain, shell } from 'electron'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { app } from 'electron'
import type { ScanConfig } from '@shared/types'
import { runScan, type ScanHandle } from '@scanner/orchestrator'
import { buildReportContent, validateScanConfig } from './exporter'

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

let activeHandle: ScanHandle | null = null

export function registerIpcHandlers(win: BrowserWindow): void {
  ipcMain.handle(CHANNELS.pickDirectory, async () => {
    const result = await dialog.showOpenDialog(win, {
      title: 'Select source code directory',
      properties: ['openDirectory']
    })
    return result.canceled ? null : result.filePaths[0]
  })

  ipcMain.handle(CHANNELS.samplesDirectory, () => {
    // In dev the project root holds samples/; packaged builds resolve inside the app path.
    return path.join(app.getAppPath(), 'samples', 'vulnerable-app')
  })

  ipcMain.handle(CHANNELS.validateDirectory, (_e, dir: unknown) => {
    if (typeof dir !== 'string' || dir.length === 0) return false
    try {
      return fs.statSync(dir).isDirectory()
    } catch {
      return false
    }
  })

  ipcMain.handle(CHANNELS.start, async (_e, config: unknown) => {
    // Harden against a hostile/buggy renderer: absolute, existing directory only.
    const scanned = validateScanConfig(config)
    if (!path.isAbsolute(scanned.rootDir)) throw new Error('rootDir must be an absolute path')
    if (!fs.existsSync(scanned.rootDir)) throw new Error('Directory does not exist')

    if (activeHandle) throw new Error('A scan is already running')

    const send = (channel: string, payload: unknown) => {
      if (!win.isDestroyed()) win.webContents.send(channel, payload)
    }

    const handle = runScan(scanned, {
      onProgress: (p) => send(CHANNELS.progress, p),
      onFindings: (f) => send(CHANNELS.findings, f)
    })
    activeHandle = handle
    try {
      const result = await handle.result
      send(CHANNELS.complete, result)
      return { ok: true, error: null }
    } catch (err) {
      send(CHANNELS.complete, { error: err instanceof Error ? err.message : String(err) })
      return { ok: false, error: err instanceof Error ? err.message : String(err) }
    } finally {
      activeHandle = null
    }
  })

  ipcMain.handle(CHANNELS.cancel, () => {
    activeHandle?.cancel()
    return true
  })

  ipcMain.handle(CHANNELS.export, async (_e, payload: unknown) => {
    const { format, result } = (payload ?? {}) as { format?: string; result?: unknown }
    if (!result || typeof result !== 'object') throw new Error('No scan result to export')
    if (!['json', 'csv', 'html'].includes(String(format))) throw new Error('Unsupported export format')
    const built = buildReportContent(String(format), result as never)
    const extension = String(format)
    const { canceled, filePath } = await dialog.showSaveDialog(win, {
      title: `Save ${extension.toUpperCase()} report`,
      defaultPath: `owasp-scan-report.${extension}`,
      filters: [{ name: built.filterName, extensions: [extension] }]
    })
    if (canceled || !filePath) return { saved: false as const }
    await fs.promises.writeFile(filePath, built.content, 'utf8')
    return { saved: true as const, filePath }
  })

  ipcMain.handle(CHANNELS.reveal, (_e, filePath: unknown) => {
    if (typeof filePath !== 'string' || !path.isAbsolute(filePath)) throw new Error('Invalid path')
    if (!fs.existsSync(filePath)) return false
    shell.showItemInFolder(filePath)
    return true
  })
}

export const SCAN_CHANNELS = CHANNELS

/** Typed shape exposed on window via the preload bridge. */
export interface ScannerBridge {
  pickDirectory(): Promise<string | null>
  samplesDirectory(): Promise<string>
  validateDirectory(dir: string): Promise<boolean>
  start(config: ScanConfig): Promise<{ ok: boolean; error: string | null }>
  cancel(): Promise<boolean>
  exportReport(format: 'json' | 'csv' | 'html', result: unknown): Promise<{ saved: boolean; filePath?: string }>
  reveal(filePath: string): Promise<boolean>
  onProgress(handler: (p: unknown) => void): () => void
  onFindings(handler: (f: unknown) => void): () => void
  onComplete(handler: (r: unknown) => void): () => void
}

export function installPreloadBridge(): void {
  // The preload process registers its own ipcRenderer listeners; this function
  // exists so main.ts can be imported in tests without touching electron APIs.
}
