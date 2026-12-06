import type { Finding, LanguageKey, ScanConfig, ScanProgress, ScanResult } from '@shared/types'
import { severityAtLeast } from '@shared/types'
import { scanContent, type ScanTarget } from './ruleEngine'
import { LINE_RULES } from './rules'
import { scanManifestFile } from './rules/supplyChain'

/**
 * The scan driver, independent of where files come from. The Electron main process
 * feeds it a Node `fs` walk; the browser bridge feeds it a File System Access walk.
 * Detection semantics (skip counting, id de-duplication, progress throttling,
 * cancellation) live here so both front-ends report exactly the same result.
 */

export interface ScanCallbacks {
  onProgress?: (progress: ScanProgress) => void
  onFindings?: (findings: Finding[]) => void
}

export interface ScanHandle {
  result: Promise<ScanResult>
  cancel: () => void
}

/** One candidate file, with its content read lazily so huge trees stay responsive. */
export interface ScanFileEntry {
  absolutePath: string
  relativePath: string
  fileName: string
  size: number
  language: LanguageKey
  read: () => Promise<string>
}

export interface FileSource {
  /** What the UI and reports show as the scan target. */
  rootDir: string
  totalFiles: number | Promise<number>
  files: Iterable<ScanFileEntry> | AsyncIterable<ScanFileEntry>
}

const YIELD_EVERY = 25
const PROGRESS_THROTTLE_MS = 120

/** setImmediate exists only in Node; browsers need a macrotask fallback. */
const yieldToEventLoop: () => Promise<void> = () =>
  new Promise((resolve) => {
    if (typeof setImmediate === 'function') setImmediate(() => resolve())
    else setTimeout(() => resolve(), 0)
  })

export function runScanOnSource(source: FileSource, config: ScanConfig, callbacks: ScanCallbacks = {}): ScanHandle {
  let cancelled = false
  const cancel = () => {
    cancelled = true
  }

  const result = execute(source, config, callbacks, () => cancelled).catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err)
    return {
      rootDir: config.rootDir,
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      durationMs: 0,
      filesScanned: 0,
      filesSkipped: 0,
      totalBytes: 0,
      findings: [],
      cancelled,
      error: message
    } satisfies ScanResult
  })

  return { result, cancel }
}

async function execute(source: FileSource, config: ScanConfig, cb: ScanCallbacks, isCancelled: () => boolean): Promise<ScanResult> {
  const startedAt = Date.now()

  cb.onProgress?.({ phase: 'enumerating', currentFile: '', filesScanned: 0, totalFiles: 0, findingsSoFar: 0, percent: 0 })
  const totalFiles = await source.totalFiles

  const findings: Finding[] = []
  let filesScanned = 0
  let filesSkipped = 0
  let totalBytes = 0
  let lastProgressAt = 0
  let processed = 0
  const seenIds = new Map<string, number>()

  const makeId = (scope: string, ruleId: string, line: number) => {
    const key = `${scope}::${ruleId}::${line}`
    const n = (seenIds.get(key) ?? 0) + 1
    seenIds.set(key, n)
    return n === 1 ? key : `${key}#${n}`
  }

  const emitProgress = (currentFile: string, phase: ScanProgress['phase'] = 'scanning') => {
    const percent = totalFiles === 0 ? 100 : Math.min(99, Math.round((filesScanned / totalFiles) * 100))
    cb.onProgress?.({
      phase,
      currentFile,
      filesScanned,
      totalFiles,
      findingsSoFar: findings.length,
      percent
    })
    lastProgressAt = Date.now()
  }

  for await (const entry of source.files) {
    if (isCancelled()) break
    if (processed % YIELD_EVERY === 0) await yieldToEventLoop()
    processed++

    let content: string
    try {
      content = await entry.read()
    } catch {
      filesSkipped++
      filesScanned++
      continue
    }
    if (content.includes('\u0000')) {
      filesSkipped++
      continue // binary content despite a text extension
    }
    totalBytes += entry.size
    filesScanned++

    const target: ScanTarget = {
      absolutePath: entry.absolutePath,
      relativePath: entry.relativePath,
      fileName: entry.fileName,
      language: entry.language,
      content
    }

    const fileFindings = scanContent(target, LINE_RULES, (ruleId, line) => makeId(entry.relativePath, ruleId, line))
    const manifestFindings = scanManifestFile(target, (ruleId, line) => makeId(entry.relativePath, ruleId, line))
    const accepted = [...fileFindings, ...manifestFindings].filter((f) => severityAtLeast(f.severity, config.minSeverity))
    if (accepted.length > 0) {
      findings.push(...accepted)
      cb.onFindings?.(accepted)
    }

    const now = Date.now()
    if (now - lastProgressAt >= PROGRESS_THROTTLE_MS) emitProgress(entry.relativePath)
  }

  const finished = !isCancelled()
  emitProgress('', 'finishing')
  const result: ScanResult = {
    rootDir: source.rootDir,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    filesScanned,
    filesSkipped,
    totalBytes,
    findings,
    cancelled: !finished
  }
  cb.onProgress?.({
    phase: finished ? 'done' : 'cancelled',
    currentFile: '',
    filesScanned,
    totalFiles,
    findingsSoFar: findings.length,
    percent: 100
  })
  return result
}
