import { useCallback, useEffect, useMemo, useState } from 'react'
import type { Finding, ScanConfig, ScanProgress, ScanResult } from '@shared/types'
import { defaultScanConfig, OWASP_2025_CATEGORIES } from '@shared/types'
import ScanPanel from './components/ScanPanel'
import Dashboard from './components/Dashboard'
import FindingsTable from './components/FindingsTable'
import RuleCoverageView from './components/RuleCoverageView'
import ExportBar from './components/ExportBar'
import { scannerRuntime } from './runtimeMode'
import { AlertIcon, CloseIcon, InfoIcon, ShieldIcon } from './components/icons'

type Status = 'idle' | 'running' | 'done'
type Tab = 'dashboard' | 'findings' | 'coverage'

export default function App() {
  const runtime = useMemo(() => scannerRuntime(), [])
  const [config, setConfig] = useState<ScanConfig>(defaultScanConfig())
  const [status, setStatus] = useState<Status>('idle')
  const [tab, setTab] = useState<Tab>('dashboard')
  const [progress, setProgress] = useState<ScanProgress | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [result, setResult] = useState<ScanResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<Finding | null>(null)

  // Subscribe to the preload bridge once; payloads are validated narrowly.
  useEffect(() => {
    const offProgress = window.scanner.onProgress((p) => setProgress(p as ScanProgress))
    const offFindings = window.scanner.onFindings((batch) => {
      if (Array.isArray(batch)) setFindings((prev) => prev.concat(batch as Finding[]))
    })
    const offComplete = window.scanner.onComplete((r) => {
      const payload = r as Partial<ScanResult> & { error?: string }
      if (payload && Array.isArray(payload.findings)) {
        setResult(payload as ScanResult)
        setFindings(payload.findings)
        setStatus('done')
      } else {
        setError(payload?.error ?? 'Scan failed with an unknown error')
        setStatus('idle')
      }
      setProgress(null)
    })
    return () => {
      offProgress()
      offFindings()
      offComplete()
    }
  }, [])

  const startScan = useCallback(async () => {
    setError(null)
    setResult(null)
    setFindings([])
    setSelected(null)
    setProgress({ phase: 'enumerating', currentFile: '', filesScanned: 0, totalFiles: 0, findingsSoFar: 0, percent: 0 })
    setStatus('running')
    const res = await window.scanner.start(config)
    if (!res.ok) {
      setError(res.error ?? 'Scan failed')
      setStatus('idle')
      setProgress(null)
    }
  }, [config])

  const cancelScan = useCallback(() => {
    void window.scanner.cancel()
  }, [])

  const pickDirectory = useCallback(async () => {
    const dir = await window.scanner.pickDirectory()
    if (dir) setConfig((c) => ({ ...c, rootDir: dir }))
  }, [])

  const loadSample = useCallback(async () => {
    const dir = await window.scanner.samplesDirectory()
    if (await window.scanner.validateDirectory(dir)) {
      setConfig((c) => ({ ...c, rootDir: dir }))
    } else {
      setError(`Sample directory not found at ${dir}`)
    }
  }, [])

  const byCategory = useMemo(() => {
    const m = new Map<string, number>()
    for (const f of findings) m.set(f.owaspCategory, (m.get(f.owaspCategory) ?? 0) + 1)
    return m
  }, [findings])

  return (
    <div className="app">
      <header className="app-header">
        <div className="brand">
          <span className="brand-mark" aria-hidden>
            <ShieldIcon />
          </span>
          <div className="brand-text">
            <h1>OWASP Top 10 (2025) Security Scanner</h1>
            <p className="brand-sub">Static analysis against top10.owasp.org/2025 — findings are advisory; validate manually.</p>
          </div>
        </div>
        <ExportBar result={result} busy={status === 'running'} />
      </header>

      <ScanPanel
        config={config}
        busy={status === 'running'}
        progress={progress}
        onChange={setConfig}
        onPickDirectory={pickDirectory}
        onLoadSample={loadSample}
        onStart={startScan}
        onCancel={cancelScan}
      />

      {runtime.mode === 'browser' && (
        <div className="banner banner-info" role="status">
          <InfoIcon />
          <span>
            {runtime.canPickFolder
              ? 'Browser mode — the scan runs inside this tab. Click Browse… to grant read access to a source folder, or Load sample. Nothing is uploaded; reports download locally.'
              : 'Browser mode — this browser cannot grant folder access. Use Chrome or Edge, or run the Electron desktop app with npm run dev.'}
          </span>
        </div>
      )}
      {error && (
        <div className="banner banner-error" role="alert">
          <AlertIcon />
          <span>{error}</span>
        </div>
      )}
      {result?.cancelled && (
        <div className="banner banner-warn" role="status">
          <AlertIcon />
          <span>Scan was cancelled — partial results below.</span>
        </div>
      )}

      {status !== 'idle' && findings.length >= 0 && (
        <nav className="tabs" role="tablist" aria-label="Scan results">
          {TAB_ORDER.map((t) => {
            const label = t === 'dashboard' ? 'Dashboard' : t === 'findings' ? 'Findings' : 'Top-10 Coverage'
            const count = t === 'coverage' ? `${byCategory.size}/10` : String(findings.length)
            return (
              <button
                key={t}
                id={`tab-${t}`}
                role="tab"
                type="button"
                aria-selected={tab === t}
                aria-controls="results-panel"
                tabIndex={tab === t ? 0 : -1}
                className={`tab ${tab === t ? 'tab-active' : ''}`}
                onClick={() => setTab(t)}
                onKeyDown={(e) => moveTabFocus(e, t, setTab)}
              >
                {label}
                <span className="tab-count">{count}</span>
              </button>
            )
          })}
        </nav>
      )}

      <main
        className="app-main"
        id="results-panel"
        role={status !== 'idle' ? 'tabpanel' : undefined}
        aria-labelledby={status !== 'idle' ? `tab-${tab}` : undefined}
        tabIndex={-1}
      >
        {status === 'idle' && findings.length === 0 && !error && (
          <div className="empty-state">
            <h2>Point the scanner at a source directory</h2>
            <p>
              The scanner analyses JavaScript/TypeScript, Python, Java, C# and configuration
              (package.json, pom.xml, requirements.txt, *.csproj, Dockerfile, …) against the ten
              OWASP Top 10:2025 categories and known-vulnerable dependencies.
            </p>
            <div className="empty-state-actions">
              <button className="btn btn-primary" onClick={loadSample}>Load sample vulnerable app</button>
              <button className="btn btn-ghost" onClick={pickDirectory}>Browse a directory…</button>
            </div>
            <p className="empty-state-note muted">Every category below has dedicated rules, whether or not the scan finds anything.</p>
            <div className="empty-state-tags" role="list" aria-label="OWASP Top 10 categories analysed">
              {OWASP_2025_CATEGORIES.map((c) => (
                <span key={c.id} className="chip chip-muted" role="listitem" title={c.title}>{c.id}</span>
              ))}
            </div>
          </div>
        )}
        {status !== 'idle' && tab === 'dashboard' && <Dashboard findings={findings} result={result} />}
        {status !== 'idle' && tab === 'findings' && (
          <FindingsTable findings={findings} busy={status === 'running'} onSelect={setSelected} />
        )}
        {status !== 'idle' && tab === 'coverage' && <RuleCoverageView findings={findings} />}
      </main>

      {selected && <FindingDrawer finding={selected} onClose={() => setSelected(null)} />}

      <footer className="app-footer">
        <p className="footer-note">
          Heuristic SAST — false positives are expected, so triage every finding against your own threat model.
        </p>
        <div className="footer-meta">
          <span className="footer-author">Created by Carso Leong</span>
          <span className="footer-sep" aria-hidden>·</span>
          <a className="footer-link" href="https://top10.owasp.org/2025/" target="_blank" rel="noreferrer">
            OWASP Top&nbsp;10:2025
          </a>
          <span className="footer-sep" aria-hidden>·</span>
          <a className="footer-link" href="https://www.apache.org/licenses/LICENSE-2.0" target="_blank" rel="noreferrer">
            Apache-2.0
          </a>
        </div>
      </footer>
    </div>
  )
}

const TAB_ORDER: Tab[] = ['dashboard', 'findings', 'coverage']

/** Roving-tab-index keyboard support: arrows move between tabs, Home/End jump to the ends. */
function moveTabFocus(e: { key: string; preventDefault: () => void }, current: Tab, setTab: (t: Tab) => void) {
  const keys = ['ArrowRight', 'ArrowLeft', 'ArrowUp', 'ArrowDown', 'Home', 'End']
  if (!keys.includes(e.key)) return
  e.preventDefault()
  const at = TAB_ORDER.indexOf(current)
  let next = at
  if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (at + 1) % TAB_ORDER.length
  else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (at - 1 + TAB_ORDER.length) % TAB_ORDER.length
  else if (e.key === 'Home') next = 0
  else if (e.key === 'End') next = TAB_ORDER.length - 1
  setTab(TAB_ORDER[next])
  requestAnimationFrame(() => document.getElementById(`tab-${TAB_ORDER[next]}`)?.focus())
}

function FindingDrawer({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  const reveal = useCallback(() => {
    void window.scanner.reveal(finding.file)
  }, [finding.file])

  // Escape dismisses, and focus lands inside the dialog so the drawer is keyboard-usable.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div className="drawer-backdrop" onClick={onClose} role="presentation">
      <aside
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-labelledby="finding-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-head">
          <span className={`chip sev-${finding.severity}`}>{finding.severity}</span>
          <span className="chip">{finding.owaspCategory}</span>
          <span className="chip chip-muted">{finding.confidence} confidence</span>
          <button className="drawer-close" onClick={onClose} aria-label="Close details">
            <CloseIcon />
          </button>
        </div>
        <h2 id="finding-title">{finding.title}</h2>
        <dl className="drawer-meta">
          <dt>Rule</dt><dd>{finding.ruleId}</dd>
          <dt>CWE</dt><dd>{finding.cwe}</dd>
          <dt>Location</dt>
          <dd>
            <code>{finding.relativePath}:{finding.line}</code>
            {' '}<button className="link-button" onClick={reveal}>reveal in folder</button>
          </dd>
        </dl>
        <h3>Code snippet</h3>
        <pre className="snippet">{finding.snippet}</pre>
        <h3>Why this matters</h3>
        <p>{finding.description}</p>
        <h3>Remediation</h3>
        <p className="fix">{finding.remediation}</p>
      </aside>
    </div>
  )
}
