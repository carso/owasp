/**
 * Report serialisation for a completed scan. Dependency-free on purpose: Electron
 * writes the output to a file through a save dialog, while the browser build turns the
 * same string into a download — both must produce byte-identical reports.
 */
import type { Finding, ScanResult } from './types'

export function buildJsonReport(result: ScanResult): string {
  return JSON.stringify(result, null, 2)
}

function csvEscape(value: string): string {
  if (/[",\r\n]/.test(value)) return '"' + value.replace(/"/g, '""') + '"'
  return value
}

export function buildCsvReport(result: ScanResult): string {
  const header = [
    'Rule',
    'OWASP 2025 Category',
    'Severity',
    'Confidence',
    'CWE',
    'File',
    'Line',
    'Title',
    'Snippet',
    'Remediation'
  ]
  const rows = result.findings.map((f) => [
    f.ruleId,
    f.owaspCategory,
    f.severity,
    f.confidence,
    f.cwe,
    f.relativePath,
    String(f.line),
    f.title,
    f.snippet,
    f.remediation
  ])
  return [header, ...rows].map((cells) => cells.map(csvEscape).join(',')).join('\r\n')
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: '#dc2626',
  High: '#ea580c',
  Medium: '#ca8a04',
  Low: '#2563eb'
}

const CATEGORY_NAMES: Record<string, string> = {
  A01: 'Broken Access Control',
  A02: 'Security Misconfiguration',
  A03: 'Software Supply Chain Failures',
  A04: 'Cryptographic Failures',
  A05: 'Injection',
  A06: 'Insecure Design',
  A07: 'Authentication Failures',
  A08: 'Software or Data Integrity Failures',
  A09: 'Security Logging and Alerting Failures',
  A10: 'Mishandling of Exceptional Conditions'
}

function esc(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

/** Self-contained, offline-openable HTML report for stakeholders. */
export function buildHtmlReport(result: ScanResult): string {
  const byCategory = new Map<string, Finding[]>()
  for (const f of result.findings) {
    const list = byCategory.get(f.owaspCategory) ?? []
    list.push(f)
    byCategory.set(f.owaspCategory, list)
  }
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 } as Record<string, number>
  for (const f of result.findings) counts[f.severity]++

  const categoryRows = [...byCategory.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(
      ([cat, list]) =>
        `<tr><td class="cat">${esc(cat)}</td><td>${esc(list[0]?.owaspCategory ? CATEGORY_NAMES[cat] ?? cat : cat)}</td><td>${list.length}</td><td>${['Critical', 'High', 'Medium', 'Low']
          .map((s) => `<span class="chip" style="background:${SEVERITY_COLORS[s]}18;color:${SEVERITY_COLORS[s]}">${s}: ${list.filter((f) => f.severity === s).length}</span>`)
          .join(' ')}</td></tr>`
    )
    .join('\n')

  const findingRows = result.findings
    .map(
      (f) => `<tr>
        <td><span class="chip" style="background:${SEVERITY_COLORS[f.severity]}18;color:${SEVERITY_COLORS[f.severity]}">${f.severity}</span></td>
        <td>${esc(f.owaspCategory)}</td>
        <td>${esc(f.ruleId)}<div class="muted">${esc(f.cwe)} · ${esc(f.confidence)} confidence</div></td>
        <td><strong>${esc(f.title)}</strong><div class="muted">${esc(f.description)}</div>
            <div class="file">${esc(f.relativePath)}:${f.line}</div>
            <pre class="snippet">${esc(f.snippet)}</pre>
            <div class="fix">${esc(f.remediation)}</div></td>
      </tr>`
    )
    .join('\n')

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>OWASP Top 10 (2025) Scan Report — ${esc(result.rootDir)}</title>
<style>
  body{font-family:Segoe UI,system-ui,sans-serif;margin:2rem auto;max-width:1200px;color:#0f172a;padding:0 1rem}
  h1{font-size:1.5rem} .meta{color:#475569;font-size:.9rem}
  .cards{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}
  .card{border:1px solid #e2e8f0;border-radius:10px;padding:.8rem 1.2rem;min-width:120px}
  .card b{display:block;font-size:1.4rem}
  table{border-collapse:collapse;width:100%;margin:.5rem 0 2rem}
  th,td{border:1px solid #e2e8f0;padding:.5rem .7rem;text-align:left;vertical-align:top;font-size:.88rem}
  th{background:#f8fafc}
  .chip{border-radius:999px;padding:.1rem .6rem;font-size:.78rem;white-space:nowrap}
  .muted{color:#64748b;font-size:.82rem;margin-top:.15rem}
  .file{font-family:Consolas,monospace;font-size:.8rem;color:#334155;margin-top:.3rem}
  .snippet{background:#0f172a;color:#e2e8f0;padding:.4rem .6rem;border-radius:6px;font-size:.78rem;overflow-x:auto;white-space:pre-wrap;margin:.3rem 0}
  .fix{color:#166534;font-size:.82rem}
  .cat{font-weight:700}
</style></head><body>
<h1>OWASP Top 10 (2025) Security Scan Report</h1>
<p class="meta">Target: <code>${esc(result.rootDir)}</code> · Started ${esc(result.startedAt)} · Duration ${(result.durationMs / 1000).toFixed(1)}s ·
Files scanned: ${result.filesScanned} (${result.filesSkipped} skipped) · ${result.cancelled ? '<strong>CANCELLED</strong>' : 'Completed'}</p>
<div class="cards">
  <div class="card"><b>${result.findings.length}</b>Findings</div>
  <div class="card"><b style="color:${SEVERITY_COLORS.Critical}">${counts.Critical}</b>Critical</div>
  <div class="card"><b style="color:${SEVERITY_COLORS.High}">${counts.High}</b>High</div>
  <div class="card"><b style="color:${SEVERITY_COLORS.Medium}">${counts.Medium}</b>Medium</div>
  <div class="card"><b style="color:${SEVERITY_COLORS.Low}">${counts.Low}</b>Low</div>
</div>
<h2>Findings by OWASP 2025 category</h2>
<table><tr><th>ID</th><th>Category</th><th>Count</th><th>By severity</th></tr>${categoryRows || '<tr><td colspan="4">No findings</td></tr>'}</table>
<h2>All findings (${result.findings.length})</h2>
<table><tr><th>Severity</th><th>OWASP</th><th>Rule</th><th>Detail</th></tr>${findingRows || '<tr><td colspan="4">No findings</td></tr>'}</table>
<p class="meta">Generated by OWASP Top 10 (2025) Security Scanner · categories per <a href="https://top10.owasp.org/2025/">top10.owasp.org/2025</a> · Static analysis is advisory: validate every finding manually.</p>
</body></html>`
}

export function buildReportContent(format: string, result: ScanResult): { content: string; filterName: string } {
  switch (format) {
    case 'csv':
      return { content: buildCsvReport(result), filterName: 'CSV report' }
    case 'html':
      return { content: buildHtmlReport(result), filterName: 'HTML report' }
    default:
      return { content: buildJsonReport(result), filterName: 'JSON report' }
  }
}
