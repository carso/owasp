import { randomUUID } from 'node:crypto'
import type { ScanConfig } from '@shared/types'

// Report serialisation is shared with the browser front-end (src/shared/reports.ts);
// this module keeps the Electron-side helpers and re-exports the builders unchanged.
export { buildCsvReport, buildHtmlReport, buildJsonReport, buildReportContent } from '@shared/reports'

export function newScanId(): string {
  return randomUUID()
}

export function validateScanConfig(config: unknown): ScanConfig {
  if (typeof config !== 'object' || config === null) throw new Error('Invalid scan configuration')
  const c = config as Partial<ScanConfig>
  if (typeof c.rootDir !== 'string' || c.rootDir.length === 0) throw new Error('rootDir is required')
  return {
    rootDir: c.rootDir,
    languages: Array.isArray(c.languages) && c.languages.length > 0 ? c.languages : ['javascript', 'python', 'java', 'csharp', 'config'],
    minSeverity: c.minSeverity ?? 'Low',
    followSymlinks: Boolean(c.followSymlinks),
    includeHidden: Boolean(c.includeHidden),
    maxFileBytes: typeof c.maxFileBytes === 'number' && c.maxFileBytes > 0 ? Math.min(c.maxFileBytes, 5 * 1024 * 1024) : 1024 * 1024
  }
}
