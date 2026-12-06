import { useMemo } from 'react'
import type { Finding, ScanResult, Severity } from '@shared/types'
import { OWASP_2025_CATEGORIES, SEVERITY_ORDER } from '@shared/types'

interface Props {
  findings: Finding[]
  result: ScanResult | null
}

export default function Dashboard({ findings, result }: Props) {
  const severityCounts = useMemo(() => {
    const counts: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 }
    for (const f of findings) counts[f.severity]++
    return counts
  }, [findings])

  const categoryCounts = useMemo(() => {
    const m = new Map<string, Record<Severity, number>>()
    for (const c of OWASP_2025_CATEGORIES) m.set(c.id, { Critical: 0, High: 0, Medium: 0, Low: 0 })
    for (const f of findings) {
      const row = m.get(f.owaspCategory)
      if (row) row[f.severity]++
    }
    return m
  }, [findings])

  const total = findings.length
  const worst = (s: Severity) => SEVERITY_ORDER.indexOf(s)
  const maxCategoryTotal = useMemo(() => {
    let max = 1
    for (const row of categoryCounts.values()) {
      max = Math.max(max, SEVERITY_ORDER.reduce((acc, s) => acc + row[s], 0))
    }
    return max
  }, [categoryCounts])

  return (
    <div className="dashboard">
      <div className="summary">
        <div className="summary-total">
          <span className="summary-count">{total}</span>
          <span className="summary-unit">findings</span>
        </div>
        <ul className="summary-sev">
          {SEVERITY_ORDER.map((s) => (
            <li className={`sev-item sev-${s}`} key={s}>
              <span className="sev-dot" aria-hidden />
              {s}
              <b>{severityCounts[s]}</b>
            </li>
          ))}
        </ul>
        {result && (
          <div className="summary-meta">
            <strong>{result.filesScanned}</strong> files in {(result.durationMs / 1000).toFixed(1)}s
            {result.filesSkipped > 0 && <> · {result.filesSkipped} skipped</>}
          </div>
        )}
      </div>

      <div className="dash-columns">
        <section className="panel">
          <h3 className="panel-title">Severity mix</h3>
          <SeverityDonut counts={severityCounts} total={total} />
          <ul className="legend">
            {SEVERITY_ORDER.map((s) => (
              <li key={s} className={`sev-${s}`}>
                <i aria-hidden />
                <span>{s}</span>
                <b>{severityCounts[s]}</b>
              </li>
            ))}
          </ul>
        </section>

        <section className="panel">
          <h3 className="panel-title">Findings by OWASP category</h3>
          <div className="cat-bars">
            {OWASP_2025_CATEGORIES.map((c) => {
              const row = categoryCounts.get(c.id)!
              const n = SEVERITY_ORDER.reduce((acc, s) => acc + row[s], 0)
              return (
                <div className="cat-bar-row" key={c.id} data-empty={n === 0} title={c.summary}>
                  <span className="cat-id">{c.id}</span>
                  <span className="cat-name">{c.title}</span>
                  <div className="cat-bar-track" aria-hidden>
                    {SEVERITY_ORDER.filter((s) => row[s] > 0)
                      .sort((a, b) => worst(b) - worst(a))
                      .map((s) => (
                        <div
                          key={s}
                          className={`cat-bar-seg sev-${s}`}
                          style={{ width: `${(row[s] / maxCategoryTotal) * 100}%` }}
                          title={`${s}: ${row[s]}`}
                        />
                      ))}
                  </div>
                  <span className="cat-count">{n}</span>
                </div>
              )
            })}
          </div>
        </section>
      </div>

      {total === 0 && !result && <p className="dash-note muted center">No findings yet — run a scan to populate the dashboard.</p>}
      {total === 0 && result && (
        <p className="dash-note dash-note-ok center">
          Nothing at or above the selected severity threshold in {result.filesScanned} files.
        </p>
      )}
    </div>
  )
}

function SeverityDonut({ counts, total }: { counts: Record<Severity, number>; total: number }) {
  const size = 160
  const stroke = 26
  const r = (size - stroke) / 2
  const circ = 2 * Math.PI * r
  let offset = 0
  const label = `${total} findings: ${SEVERITY_ORDER.map((s) => `${counts[s]} ${s}`).join(', ')}`

  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="donut" role="img" aria-label={label}>
      <circle className="donut-track" cx={size / 2} cy={size / 2} r={r} fill="none" strokeWidth={stroke} />
      {total > 0 &&
        SEVERITY_ORDER.map((s) => {
          const frac = counts[s] / total
          const dash = frac * circ
          const el = (
            <circle
              key={s}
              className={`donut-seg sev-${s}`}
              cx={size / 2}
              cy={size / 2}
              r={r}
              fill="none"
              strokeWidth={stroke}
              strokeDasharray={`${dash} ${circ - dash}`}
              strokeDashoffset={-offset}
              transform={`rotate(-90 ${size / 2} ${size / 2})`}
            />
          )
          offset += dash
          return el
        })}
      <text x="50%" y="47%" dominantBaseline="middle" textAnchor="middle" className="donut-total">
        {total}
      </text>
      <text x="50%" y="61%" dominantBaseline="middle" textAnchor="middle" className="donut-caption">
        FINDINGS
      </text>
    </svg>
  )
}
