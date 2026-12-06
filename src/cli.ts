/**
 * Headless CLI entry: scans a directory and writes JSON/CSV/HTML reports.
 * Reuses the scanner engine (src/scanner) and the report builders from
 * electron/ipc/exporter.ts, which are plain Node modules with no Electron APIs,
 * so this bundle runs on a bare node:20-slim base image.
 *
 * Usage: node dist-cli/cli.js [options] [<targetDir>]
 *   (in Docker the default target is /scan, see Dockerfile)
 */
import * as fs from 'node:fs'
import { basename, resolve } from 'node:path'
import { runScan } from '@scanner/orchestrator'
import { defaultScanConfig, severityAtLeast, SEVERITY_ORDER } from '@shared/types'
import type { LanguageKey, ScanConfig, ScanProgress, ScanResult, Severity } from '@shared/types'
import { buildCsvReport, buildHtmlReport, buildJsonReport } from '../electron/ipc/exporter'

const ALL_FORMATS = ['json', 'csv', 'html'] as const
type ReportFormat = (typeof ALL_FORMATS)[number]
const DEFAULT_LANGUAGES: LanguageKey[] = ['javascript', 'python', 'java', 'csharp', 'config']

interface CliOptions {
  rootDir: string
  formats: ReportFormat[]
  outDir: string | null
  languages: LanguageKey[]
  minSeverity: Severity
  includeHidden: boolean
  followSymlinks: boolean
  maxFileBytes: number
  quiet: boolean
  failOn: Severity | null
}

const USAGE = `OWASP Top 10 (2025) static security scanner - headless CLI

Usage: owasp-scan [options] [<targetDir>]

Options:
  --format <list>        Report formats: json,csv,html or all (default: all)
  --out <dir>            Write reports to <dir>/<basename>.<ext>
                         Without --out, reports print to stdout (first format only)
  --languages <list>     Comma-separated: ${DEFAULT_LANGUAGES.join(',')} (default: all)
  --min-severity <sev>   Minimum severity to report: Critical|High|Medium|Low (default: Low)
  --fail-on <sev>        Exit code 1 when a finding is at or above <sev> (CI gate)
  --include-hidden       Scan hidden files/directories
  --follow-symlinks      Follow symlinked directories
  --max-file-bytes <n>   Skip files larger than n bytes (default: 1048576, max 5242880)
  --quiet                Suppress progress output on stderr
  -h, --help             Show this help

Exit codes: 0 = scan completed, 1 = --fail-on threshold met, 2 = usage/scan error
Docker: scans /scan by default, so 'docker run -v <repo>:/scan <image>' works out of the box.`

function fail(message: string): never {
  process.stderr.write(`error: ${message}\n`)
  process.exit(2)
}

function failUsage(message: string, usage = false): never {
  process.stderr.write(`error: ${message}\n`)
  if (usage) process.stderr.write(`\n${USAGE}\n`)
  process.exit(2)
}

function valueOf(raw: string | undefined, flag: string): string {
  if (raw === undefined || raw.startsWith('--')) fail(`missing value for ${flag}`)
  return raw as string
}

function parseSeverity(raw: string, flag: string): Severity {
  const match = SEVERITY_ORDER.find((s) => s.toLowerCase() === raw.toLowerCase())
  if (!match) fail(`${flag} must be one of ${SEVERITY_ORDER.join('|')} (got "${raw}")`)
  return match
}

function parseFormats(raw: string): ReportFormat[] {
  if (raw.toLowerCase() === 'all') return [...ALL_FORMATS]
  const seen: ReportFormat[] = []
  for (const part of raw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
    const match = ALL_FORMATS.find((f) => f === part)
    if (!match) fail(`--format must be one of json|csv|html|all (got "${part}")`)
    if (!seen.includes(match)) seen.push(match)
  }
  if (seen.length === 0) fail('--format requires at least one of json|csv|html|all')
  return seen
}

function parseLanguages(raw: string): LanguageKey[] {
  const result: LanguageKey[] = []
  for (const part of raw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
    const match = DEFAULT_LANGUAGES.find((l) => l === part)
    if (!match) fail(`--languages must be one of ${DEFAULT_LANGUAGES.join(',')} (got "${part}")`)
    if (!result.includes(match)) result.push(match)
  }
  if (result.length === 0) fail(`--languages requires at least one of ${DEFAULT_LANGUAGES.join(',')}`)
  return result
}

export function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = {
    rootDir: '',
    formats: [...ALL_FORMATS],
    outDir: null,
    languages: [...DEFAULT_LANGUAGES],
    minSeverity: 'Low',
    includeHidden: false,
    followSymlinks: false,
    maxFileBytes: 1024 * 1024,
    quiet: false,
    failOn: null
  }
  let formatSet = false
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    switch (arg) {
      case '-h':
      case '--help':
        process.stdout.write(`${USAGE}\n`)
        process.exit(0)
        break
      case '--format': {
        options.formats = parseFormats(valueOf(argv[++i], arg))
        formatSet = true
        break
      }
      case '--out':
        options.outDir = resolve(valueOf(argv[++i], arg))
        break
      case '--languages':
        options.languages = parseLanguages(valueOf(argv[++i], arg))
        break
      case '--min-severity':
        options.minSeverity = parseSeverity(valueOf(argv[++i], arg), arg)
        break
      case '--fail-on':
        options.failOn = parseSeverity(valueOf(argv[++i], arg), arg)
        break
      case '--include-hidden':
        options.includeHidden = true
        break
      case '--follow-symlinks':
        options.followSymlinks = true
        break
      case '--max-file-bytes': {
        const raw = Number(valueOf(argv[++i], arg))
        if (!Number.isFinite(raw) || raw <= 0) fail('--max-file-bytes must be a positive number')
        options.maxFileBytes = Math.min(Math.trunc(raw), 5 * 1024 * 1024)
        break
      }
      case '--quiet':
        options.quiet = true
        break
      default:
        if (arg.startsWith('-')) failUsage(`unknown option ${arg}`, true)
        if (options.rootDir !== '') fail('multiple target directories given')
        options.rootDir = resolve(arg)
    }
  }
  if (options.rootDir === '') options.rootDir = resolve(process.env.OWASP_SCAN_DIR || '/scan')
  if (!formatSet && options.outDir === null && options.formats.length > 1) {
    // stdout mode with the default "all" formats: emit the JSON report only,
    // file mode still writes every requested format.
    options.formats = ['json']
  }
  return options
}

function formatReport(format: ReportFormat, result: ScanResult): string {
  switch (format) {
    case 'csv':
      return buildCsvReport(result)
    case 'html':
      return buildHtmlReport(result)
    default:
      return buildJsonReport(result)
  }
}

function renderProgress(p: ScanProgress): string {
  if (p.phase === 'enumerating') return 'enumerating files...'
  if (p.phase === 'finishing') return `finishing... ${p.filesScanned} files, ${p.findingsSoFar} findings`
  return `${String(p.percent).padStart(3)}%  ${p.filesScanned}/${p.totalFiles} files  ${p.findingsSoFar} findings  ${p.currentFile}`
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const opts = parseArgs(argv)

  const stat = fs.existsSync(opts.rootDir) ? fs.statSync(opts.rootDir) : null
  if (!stat) fail(`target directory not found: ${opts.rootDir}`)
  if (!stat.isDirectory()) fail(`target is not a directory: ${opts.rootDir}`)

  const config: ScanConfig = {
    ...defaultScanConfig(opts.rootDir),
    languages: opts.languages,
    minSeverity: opts.minSeverity,
    includeHidden: opts.includeHidden,
    followSymlinks: opts.followSymlinks,
    maxFileBytes: opts.maxFileBytes
  }

  let lastLineLen = 0
  const clearProgress = () => {
    if (lastLineLen > 0) {
      process.stderr.write('\r\u001b[2K')
      lastLineLen = 0
    }
  }
  const onProgress = opts.quiet
    ? undefined
    : (p: ScanProgress) => {
        if (p.phase === 'done' || p.phase === 'cancelled') return
        const line = renderProgress(p)
        process.stderr.write(`\r${line}${' '.repeat(Math.max(0, lastLineLen - line.length))}`)
        lastLineLen = line.length
      }

  const handle = runScan(config, { onProgress })
  const sigint = () => {
    clearProgress()
    process.stderr.write('received SIGINT, cancelling scan...\n')
    handle.cancel()
  }
  process.on('SIGINT', sigint)

  const result = await handle.result
  clearProgress()
  process.removeListener('SIGINT', sigint)

  if (result.error) {
    process.stderr.write(`\nscan error: ${result.error}\n`)
    return 2
  }

  const stem = basename(opts.rootDir).replace(/[^a-zA-Z0-9._-]+/g, '-') || 'scan'
  if (opts.outDir) {
    fs.mkdirSync(opts.outDir, { recursive: true })
    for (const format of opts.formats) {
      const file = `${stem}.${format}`
      fs.writeFileSync(resolve(opts.outDir, file), formatReport(format, result), 'utf8')
    }
  } else {
    process.stdout.write(formatReport(opts.formats[0], result) + '\n')
  }

  const counts: Record<string, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 }
  for (const f of result.findings) counts[f.severity]++
  process.stderr.write(
    `\n${opts.rootDir}: ${result.filesScanned} files scanned (${result.filesSkipped} skipped) in ${(result.durationMs / 1000).toFixed(1)}s\n` +
      `findings: ${result.findings.length} (Critical: ${counts.Critical}, High: ${counts.High}, Medium: ${counts.Medium}, Low: ${counts.Low})` +
      (result.cancelled ? ' [CANCELLED]' : '') +
      (opts.outDir
        ? `\nreports written: ${opts.formats.map((f) => resolve(opts.outDir as string, `${stem}.${f}`)).join(', ')}\n`
        : '\n')
  )

  if (opts.failOn && result.findings.some((f) => severityAtLeast(f.severity, opts.failOn as Severity))) {
    process.stderr.write(`fail-on threshold met: findings at or above ${opts.failOn}\n`)
    return 1
  }
  return 0
}

if (require.main === module) {
  main().then((code) => process.exit(code))
}
