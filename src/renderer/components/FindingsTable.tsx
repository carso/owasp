import { Fragment, useMemo, useState } from 'react'
import type { Finding, OwaspCategoryId, Severity } from '@shared/types'
import { OWASP_2025_CATEGORIES, SEVERITY_ORDER } from '@shared/types'
import { SortIcon } from './icons'

type SortKey = 'severity' | 'category' | 'rule' | 'file' | 'line' | 'confidence'
type GroupBy = 'none' | 'category' | 'file'
const CONFIDENCE_ORDER = ['High', 'Medium', 'Low']

interface Props {
  findings: Finding[]
  busy: boolean
  onSelect: (f: Finding) => void
}

export default function FindingsTable({ findings, busy, onSelect }: Props) {
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState<OwaspCategoryId | 'all'>('all')
  const [severity, setSeverity] = useState<Severity | 'all'>('all')
  const [groupBy, setGroupBy] = useState<GroupBy>('none')
  const [sortKey, setSortKey] = useState<SortKey>('severity')
  const [sortAsc, setSortAsc] = useState(true)

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    let list = findings.filter(
      (f) =>
        (category === 'all' || f.owaspCategory === category) &&
        (severity === 'all' || f.severity === severity) &&
        (q.length === 0 ||
          f.title.toLowerCase().includes(q) ||
          f.ruleId.toLowerCase().includes(q) ||
          f.relativePath.toLowerCase().includes(q) ||
          f.snippet.toLowerCase().includes(q) ||
          f.cwe.toLowerCase().includes(q))
    )
    const dir = sortAsc ? 1 : -1
    list = [...list].sort((a, b) => {
      switch (sortKey) {
        case 'severity':
          return dir * (SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))
        case 'confidence':
          return dir * (CONFIDENCE_ORDER.indexOf(a.confidence) - CONFIDENCE_ORDER.indexOf(b.confidence))
        case 'category':
          return dir * a.owaspCategory.localeCompare(b.owaspCategory)
        case 'rule':
          return dir * a.ruleId.localeCompare(b.ruleId)
        case 'line':
          return dir * (a.line - b.line)
        default:
          return dir * (a.relativePath.localeCompare(b.relativePath) || a.line - b.line)
      }
    })
    return list
  }, [findings, query, category, severity, sortKey, sortAsc])

  const groups = useMemo(() => {
    if (groupBy === 'none') return null
    const m = new Map<string, Finding[]>()
    for (const f of filtered) {
      const key = groupBy === 'category' ? f.owaspCategory : f.relativePath
      const list = m.get(key) ?? []
      list.push(f)
      m.set(key, list)
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b))
  }, [filtered, groupBy])

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) setSortAsc((v) => !v)
    else {
      setSortKey(key)
      setSortAsc(true)
    }
  }

  /** One sortable column header: native sort state for AT, a quiet chevron for the eye. */
  const sortHeader = (label: string, key: SortKey, extraClass = '') => {
    const active = sortKey === key
    return (
      <th
        scope="col"
        aria-sort={active ? (sortAsc ? 'ascending' : 'descending') : 'none'}
        className={`sortable ${active ? 'sort-active' : ''} ${extraClass}`}
      >
        <button type="button" className="sort-btn" onClick={() => toggleSort(key)}>
          {label}
          <span className="sort-indicator" data-dir={active ? (sortAsc ? 'asc' : 'desc') : 'none'} aria-hidden>
            <SortIcon />
          </span>
        </button>
      </th>
    )
  }

  return (
    <section className="panel">
      <div className="filter-bar">
        <input
          className="input filter-search"
          type="search"
          placeholder="Filter by file, rule, CWE, text…"
          aria-label="Filter findings"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <label className="sr-only" htmlFor="f-category">OWASP category</label>
        <select id="f-category" className="input" value={category} onChange={(e) => setCategory(e.target.value as OwaspCategoryId | 'all')}>
          <option value="all">All OWASP categories</option>
          {OWASP_2025_CATEGORIES.map((c) => (
            <option key={c.id} value={c.id}>{c.id} — {c.title}</option>
          ))}
        </select>
        <label className="sr-only" htmlFor="f-severity">Severity</label>
        <select id="f-severity" className="input" value={severity} onChange={(e) => setSeverity(e.target.value as Severity | 'all')}>
          <option value="all">All severities</option>
          {SEVERITY_ORDER.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <label className="sr-only" htmlFor="f-group">Grouping</label>
        <select id="f-group" className="input" value={groupBy} onChange={(e) => setGroupBy(e.target.value as GroupBy)}>
          <option value="none">No grouping</option>
          <option value="category">Group by OWASP category</option>
          <option value="file">Group by file</option>
        </select>
        <span className="filter-count" role="status">
          {filtered.length} / {findings.length}
          {busy && <span className="busy"> · scanning</span>}
        </span>
      </div>

      <div className="table-scroll">
        <table className="findings-table">
          <caption className="sr-only">Findings, {filtered.length} of {findings.length} shown</caption>
          <thead>
            <tr>
              {sortHeader('Severity', 'severity')}
              {sortHeader('OWASP', 'category', 'col-cat')}
              {sortHeader('Rule', 'rule')}
              <th scope="col">Title</th>
              {sortHeader('File', 'file')}
              {sortHeader('Line', 'line', 'col-line')}
              {sortHeader('Conf.', 'confidence', 'col-conf')}
            </tr>
          </thead>
          <tbody>
            {groups
              ? groups.map(([key, list]) => (
                  <Fragment key={key}>
                    <tr className="group-row">
                      <th colSpan={7} scope="colgroup">
                        <strong>{key}</strong> <span className="muted">({list.length})</span>
                      </th>
                    </tr>
                    {list.map((f) => (
                      <FindingRow key={f.id} f={f} onSelect={onSelect} />
                    ))}
                  </Fragment>
                ))
              : filtered.map((f) => <FindingRow key={f.id} f={f} onSelect={onSelect} />)}
            {filtered.length === 0 && (
              <tr className="empty-row">
                <td colSpan={7}>No findings match the current filters.</td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  )
}

function FindingRow({ f, onSelect }: { f: Finding; onSelect: (f: Finding) => void }) {
  return (
    <tr
      className="clickable-row"
      onClick={() => onSelect(f)}
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onSelect(f)
        }
      }}
    >
      <td><span className={`chip sev-${f.severity}`}>{f.severity}</span></td>
      <td className="mono col-cat">{f.owaspCategory}</td>
      <td className="mono">{f.ruleId}<div className="muted small">{f.cwe}</div></td>
      <td className="title-cell">{f.title}</td>
      <td className="mono path-cell" title={f.file}>{f.relativePath}</td>
      <td className="mono line-cell col-line">{f.line}</td>
      <td className="muted col-conf">{f.confidence}</td>
    </tr>
  )
}
