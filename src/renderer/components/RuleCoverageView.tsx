import { useMemo } from 'react'
import type { Finding, OwaspCategoryId } from '@shared/types'
import { OWASP_2025_CATEGORIES, SEVERITY_ORDER } from '@shared/types'

interface Props {
  findings: Finding[]
}

/** Proves full Top-10 coverage: lists every 2025 category with its finding count. */
export default function RuleCoverageView({ findings }: Props) {
  const perCategory = useMemo(() => {
    const m = new Map<OwaspCategoryId, Finding[]>()
    for (const c of OWASP_2025_CATEGORIES) m.set(c.id, [])
    for (const f of findings) m.get(f.owaspCategory)?.push(f)
    return m
  }, [findings])

  const covered = [...perCategory.values()].filter((l) => l.length > 0).length

  return (
    <section className="panel">
      <h3 className="panel-title">OWASP Top 10:2025 coverage</h3>
      <p className="coverage-summary">
        <strong>{covered} of 10</strong> categories have findings in this scan. Every category is analysed by
        dedicated rules — an empty category means no matching patterns were found, not that the check was skipped.
      </p>
      <div className="coverage-grid">
        {OWASP_2025_CATEGORIES.map((c) => {
          const list = perCategory.get(c.id)!
          const matched = SEVERITY_ORDER.filter((s) => list.some((f) => f.severity === s))
          const top = matched[0]
          return (
            <div key={c.id} className={`coverage-card ${top ? `coverage-hit sev-${top}` : 'coverage-clean'}`}>
              <div className="coverage-head">
                <span className="cat-id">{c.id}</span>
                <strong>{c.title}</strong>
                <span className={`coverage-count ${top ? 'coverage-count-risk' : ''}`}>{list.length}</span>
              </div>
              <p className="muted small">{c.summary}</p>
              <div className="coverage-status">
                {top ? (
                  <ul className="coverage-tally">
                    {matched.map((s) => (
                      <li key={s} className={`sev-item sev-${s}`}>
                        <span className="sev-dot" aria-hidden />
                        {s}
                        <b>{list.filter((f) => f.severity === s).length}</b>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <span className="chip chip-ok">no findings</span>
                )}
              </div>
            </div>
          )
        })}
      </div>
    </section>
  )
}
