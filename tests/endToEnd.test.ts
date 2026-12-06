import * as path from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { runScan } from '@scanner/orchestrator'
import { buildCsvReport, buildHtmlReport, buildJsonReport } from '../electron/ipc/exporter'
import { OWASP_2025_CATEGORIES, defaultScanConfig } from '@shared/types'
import type { ScanResult } from '@shared/types'

const SAMPLES_DIR = path.resolve(__dirname, '..', 'samples', 'vulnerable-app')

let result: ScanResult

beforeAll(async () => {
  const handle = runScan(defaultScanConfig(SAMPLES_DIR))
  result = await handle.result
})

describe('end-to-end scan of samples/vulnerable-app', () => {
  it('completes without engine errors and scans the fixture files', () => {
    expect(result.error).toBeUndefined()
    expect(result.filesScanned).toBeGreaterThanOrEqual(10)
    expect(result.findings.length).toBeGreaterThan(0)
    expect(result.durationMs).toBeGreaterThanOrEqual(0)
  })

  it('detects seeded vulnerabilities in every OWASP Top 10:2025 category', () => {
    const present = new Set(result.findings.map((f) => f.owaspCategory))
    for (const category of OWASP_2025_CATEGORIES) {
      expect(present.has(category.id), `expected findings for ${category.id} ${category.title}`).toBe(true)
    }
  })

  it('covers all four target programming languages plus config files', () => {
    const langs = new Set(result.findings.map((f) => f.language))
    for (const lang of ['javascript', 'python', 'java', 'csharp', 'config'] as const) {
      expect(langs.has(lang), `expected findings in ${lang}`).toBe(true)
    }
  })

  it('reports supply-chain CVE findings from every ecosystem manifest', () => {
    const rules = result.findings.map((f) => f.ruleId).join(',')
    expect(rules).toContain('CVE-2021-23337') // npm lodash
    expect(rules).toContain('CVE-2023-36053') // pypi Django
    expect(rules).toContain('CVE-2021-44228') // maven log4j
    expect(rules).toContain('CVE-2024-21907') // nuget Newtonsoft.Json
  })

  it('never reports commented-out code (suppression fixture lines stay silent)', () => {
    // Every fixture file ends with commented "MUST NOT be reported" lines; masked-comment
    // semantics mean no finding may originate from a pure comment line.
    const commentLines = result.findings.filter((f) => /^\s*(\/\/|#|\/\*|<!--)/.test(f.snippet))
    expect(commentLines.map((f) => `${f.relativePath}:${f.line} ${f.ruleId}`)).toEqual([])

    // Specific vulnerable-looking strings that exist ONLY inside comments must not be reported.
    const js = result.findings.filter((f) => f.relativePath === 'javascript/app.js')
    expect(js.some((f) => f.snippet.includes("crypto.createHash('sha1')") && f.snippet.trim().startsWith('//'))).toBe(false)
    const py = result.findings.filter((f) => f.relativePath === 'python/api.py')
    expect(py.some((f) => f.snippet.includes('admin123') && /^\s*#/.test(f.snippet))).toBe(false)
  })

  it('attaches full rule metadata to every finding', () => {
    for (const f of result.findings) {
      expect(f.ruleId).toMatch(/^A\d{2}-/)
      expect(['Critical', 'High', 'Medium', 'Low']).toContain(f.severity)
      expect(['High', 'Medium', 'Low']).toContain(f.confidence)
      expect(f.cwe).toMatch(/^CWE-\d+$/)
      expect(f.remediation.length).toBeGreaterThan(10)
      expect(f.line).toBeGreaterThanOrEqual(1)
      expect(f.snippet.length).toBeGreaterThan(0)
      expect(f.id.split('::')[0]).toBe(f.relativePath)
    }
  })

  it('findings span multiple severities including Critical', () => {
    const severities = new Set(result.findings.map((f) => f.severity))
    expect(severities.has('Critical')).toBe(true)
    expect(severities.size).toBeGreaterThanOrEqual(3)
  })

  it('supports cooperative cancellation', async () => {
    const handle = runScan(defaultScanConfig(SAMPLES_DIR))
    handle.cancel()
    const partial = await handle.result
    expect(partial.cancelled).toBe(true)
  })
})

describe('threshold + exporter behaviour', () => {
  let strict: ScanResult

  beforeAll(async () => {
    const config = defaultScanConfig(SAMPLES_DIR)
    config.minSeverity = 'High'
    strict = await runScan(config).result
  })

  it('filters out Medium/Low findings when minSeverity is High', () => {
    for (const f of strict.findings) {
      expect(['Critical', 'High']).toContain(f.severity)
    }
    expect(strict.findings.length).toBeLessThanOrEqual(result.findings.length)
    expect(strict.findings.length).toBeGreaterThan(0)
  })

  it('JSON report round-trips the full result', () => {
    const parsed = JSON.parse(buildJsonReport(result))
    expect(parsed.rootDir).toBe(SAMPLES_DIR)
    expect(parsed.findings.length).toBe(result.findings.length)
  })

  it('CSV report is one header + one row per finding with escaping', () => {
    const csv = buildCsvReport(result)
    const lines = csv.trim().split(/\r?\n/)
    expect(lines.length).toBe(result.findings.length + 1)
    expect(lines[0]).toContain('OWASP')
    expect(lines[0]).toContain('Severity')
  })

  it('HTML report is self-contained and summarises categories', () => {
    const html = buildHtmlReport(result)
    expect(html).toContain('<!DOCTYPE html>')
    expect(html).not.toMatch(/<script\b/i) // offline, no external JS
    for (const category of OWASP_2025_CATEGORIES) {
      expect(html.includes(category.title), `HTML mentions ${category.id}`).toBe(true)
    }
  })
})
