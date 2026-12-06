import type { LanguageKey, ScanConfig, ScanResult, Severity } from '@shared/types'
import { buildReportContent } from '@shared/reports'
import { detectLanguage } from '@scanner/languages'
import { defaultIgnoredDirSet, isExcludedFileName, isHiddenEntry, isHiddenFileSkipped, isIgnoredDirName } from '@scanner/ignoreRules'
import { runScanOnSource, type ScanFileEntry, type ScanHandle } from '@scanner/scanCore'
import { bundledSampleFiles } from './browserSamples'
import type { ScannerBridgeApi } from './vite-env'

/**
 * Browser build of the `window.scanner` contract (electron/preload.ts is absent here).
 *
 * The contract is implemented with the File System Access API plus the shared,
 * dependency-free scan core (src/scanner/scanCore.ts), so detection matches the desktop
 * app file for file. Two properties differ by necessity:
 *   - the scan target is a folder the user granted in this tab, labelled `local:<name>`;
 *   - nothing is written to disk — exports become a save dialog or a browser download,
 *     and "reveal in folder" is unavailable. Files never leave the page.
 */

/** Structural subset of FileSystemDirectoryHandle / FileSystemFileHandle. */
interface DirectoryHandle {
  kind: 'directory'
  name: string
  entries(): AsyncIterableIterator<[string, FileHandle | DirectoryHandle]>
}
interface FileHandle {
  kind: 'file'
  name: string
  getFile(): Promise<{ size: number; text(): Promise<string> }>
}
type DirectoryPicker = (options?: { mode?: 'read' | 'readwrite'; id?: string }) => Promise<DirectoryHandle>
type FileSaver = (options?: {
  suggestedName?: string
  types?: { description: string; accept: Record<string, string[]> }[]
}) => Promise<{ createWritable(): Promise<{ write(data: string | Blob): Promise<void>; close(): Promise<void> }> }>

type Source =
  | { kind: 'directory'; label: string; handle: DirectoryHandle }
  | { kind: 'bundled'; label: string; files: { relativePath: string; content: string }[] }

const SAMPLE_LABEL = 'bundled:samples/vulnerable-app'
const IGNORED_DIRS = defaultIgnoredDirSet()
/** Guards so a huge tree cannot exhaust the tab (the desktop count is capped too). */
const MAX_ENTRIES = 50000
const MAX_DEPTH = 40

let source: Source | null = null
let activeHandle: ScanHandle | null = null

const listeners = {
  progress: new Set<(payload: unknown) => void>(),
  findings: new Set<(payload: unknown) => void>(),
  complete: new Set<(payload: unknown) => void>()
}

function emit(kind: keyof typeof listeners, payload: unknown): void {
  for (const handler of [...listeners[kind]]) handler(payload)
}

function subscribe(kind: keyof typeof listeners, handler: (payload: unknown) => void): () => void {
  listeners[kind].add(handler)
  return () => listeners[kind].delete(handler)
}

/** true when the preload bridge is present, i.e. we are running inside Electron. */
export function hasNativeBridge(): boolean {
  return typeof window.scanner?.start === 'function'
}

/** Install the browser bridge unless Electron already exposed one. */
export function installBrowserScannerBridge(): boolean {
  if (hasNativeBridge()) return false
  window.scanner = createBrowserBridge()
  return true
}

function supportsFolderAccess(): boolean {
  return typeof (window as unknown as { showDirectoryPicker?: DirectoryPicker }).showDirectoryPicker === 'function'
}

/** Whether this browser can grant the scanner read access to a folder. */
export function canPickFolder(): boolean {
  return supportsFolderAccess()
}

function byteLength(text: string): number {
  return new TextEncoder().encode(text).length
}

function fileNameOf(relativePath: string): string {
  const slash = relativePath.lastIndexOf('/')
  return slash === -1 ? relativePath : relativePath.slice(slash + 1)
}

/** The same name-based filters the Node walker applies, so both front-ends agree. */
function scannableLanguage(fileName: string, config: ScanConfig): LanguageKey | null {
  if (isHiddenFileSkipped(fileName, config.includeHidden)) return null
  if (isExcludedFileName(fileName)) return null
  const language = detectLanguage(fileName)
  return language && config.languages.includes(language) ? language : null
}

function entry(rootLabel: string, relativePath: string, language: LanguageKey, size: number, read: () => Promise<string>): ScanFileEntry {
  return {
    absolutePath: `${rootLabel}/${relativePath}`,
    relativePath,
    fileName: fileNameOf(relativePath),
    size,
    language,
    read
  }
}

async function walkDirectory(
  dir: DirectoryHandle,
  prefix: string,
  depth: number,
  config: ScanConfig,
  rootLabel: string,
  out: ScanFileEntry[]
): Promise<void> {
  if (depth > MAX_DEPTH || out.length >= MAX_ENTRIES) return
  try {
    for await (const [name, child] of dir.entries()) {
      if (out.length >= MAX_ENTRIES) return
      if (child.kind === 'directory') {
        if (isIgnoredDirName(name, IGNORED_DIRS)) continue
        if (isHiddenEntry(name) && !config.includeHidden) continue
        await walkDirectory(child, `${prefix}${name}/`, depth + 1, config, rootLabel, out)
        continue
      }
      const language = scannableLanguage(name, config)
      if (!language) continue
      try {
        const file = await child.getFile()
        if (file.size > config.maxFileBytes) continue
        out.push(entry(rootLabel, `${prefix}${name}`, language, file.size, () => file.text()))
      } catch {
        // unreadable file: skip silently, exactly like the fs walker
      }
    }
  } catch {
    // directory lost access mid-scan: stop descending this branch
  }
}

/** Enumerate the granted tree (or the bundled samples) honouring the scan options. */
async function collectEntries(config: ScanConfig): Promise<ScanFileEntry[]> {
  if (!source) return []
  const rootLabel = source.label
  if (source.kind === 'bundled') {
    const bundled: ScanFileEntry[] = []
    for (const file of source.files) {
      const language = scannableLanguage(fileNameOf(file.relativePath), config)
      if (!language) continue
      const content = file.content
      bundled.push(entry(rootLabel, file.relativePath, language, byteLength(content), async () => content))
    }
    return bundled
  }
  const entries: ScanFileEntry[] = []
  await walkDirectory(source.handle, '', 0, config, rootLabel, entries)
  return entries
}

/** Persist through the browser's own save dialog when the API allows it. */
async function saveWithPicker(fileName: string, content: string, format: string): Promise<boolean> {
  const saver = (window as unknown as { showSaveFilePicker?: FileSaver }).showSaveFilePicker
  if (typeof saver !== 'function') return false
  try {
    const handle = await saver({
      suggestedName: fileName,
      types: [{ description: `${format.toUpperCase()} report`, accept: { [mimeFor(format)]: [fileName.slice(fileName.lastIndexOf('.'))] } }]
    })
    const writable = await handle.createWritable()
    await writable.write(content)
    await writable.close()
    return true
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err // user cancelled: report "not saved"
    return false // any other failure: fall back to a download
  }
}

function mimeFor(format: string): string {
  if (format === 'csv') return 'text/csv'
  if (format === 'html') return 'text/html'
  return 'application/json'
}

function download(fileName: string, content: string, format: string): void {
  const url = URL.createObjectURL(new Blob([content], { type: `${mimeFor(format)};charset=utf-8` }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = fileName
  anchor.rel = 'noopener'
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10000)
}

function createBrowserBridge(): ScannerBridgeApi {
  return {
    async pickDirectory() {
      if (!supportsFolderAccess()) {
        throw new Error('This browser cannot grant folder access. Use Chrome or Edge, or run the Electron desktop app.')
      }
      const picker = (window as unknown as { showDirectoryPicker: DirectoryPicker }).showDirectoryPicker
      try {
        const handle = await picker({ mode: 'read', id: 'owasp-scanner-root' })
        source = { kind: 'directory', label: `local:${handle.name}`, handle }
        return source.label
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return null // dialog dismissed
        throw err
      }
    },

    async samplesDirectory() {
      const files = bundledSampleFiles()
      if (files.length === 0) return ''
      source = { kind: 'bundled', label: SAMPLE_LABEL, files }
      return SAMPLE_LABEL
    },

    async validateDirectory(dir: string) {
      return typeof dir === 'string' && dir.length > 0 && source?.label === dir
    },

    async start(config: ScanConfig) {
      if (!source) {
        return { ok: false, error: 'Browser mode scans a folder you grant in this tab: click Browse… (or Load sample) first.' }
      }
      if (config.rootDir.trim() !== source.label) {
        return { ok: false, error: `Typing a path does not grant access. Re-select the folder so the source reads "${source.label}".` }
      }
      if (config.languages.length === 0) {
        return { ok: false, error: 'Enable at least one language to scan.' }
      }

      const scanned: ScanConfig = {
        ...config,
        rootDir: source.label,
        minSeverity: (config.minSeverity ?? 'Low') as Severity,
        maxFileBytes: Math.max(1, Math.min(config.maxFileBytes || 1024 * 1024, 5 * 1024 * 1024))
      }

      try {
        const files = await collectEntries(scanned)
        const handle = runScanOnSource(
          { rootDir: scanned.rootDir, totalFiles: files.length, files },
          scanned,
          {
            onProgress: (p) => emit('progress', p),
            onFindings: (batch) => emit('findings', batch)
          }
        )
        activeHandle = handle
        const result = await handle.result
        emit('complete', result)
        return result.error ? { ok: false, error: result.error } : { ok: true, error: null }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        emit('complete', { error: message })
        return { ok: false, error: message }
      } finally {
        activeHandle = null
      }
    },

    async cancel() {
      activeHandle?.cancel()
      return true
    },

    async exportReport(format, result) {
      const scanResult = result as ScanResult
      if (!scanResult || !Array.isArray(scanResult.findings)) throw new Error('No scan result to export')
      const built = buildReportContent(format, scanResult)
      const fileName = `owasp-scan-report.${format}`
      try {
        // Real save dialog where the browser offers one; otherwise fall back to a download.
        if (await saveWithPicker(fileName, built.content, format)) return { saved: true, filePath: fileName }
      } catch {
        return { saved: false } // save dialog cancelled
      }
      download(fileName, built.content, format)
      return { saved: true, filePath: `${fileName} (browser download)` }
    },

    async reveal() {
      return false // a browser tab cannot open Explorer
    },

    onProgress: (handler) => subscribe('progress', handler),
    onFindings: (handler) => subscribe('findings', handler),
    onComplete: (handler) => subscribe('complete', handler)
  }
}
