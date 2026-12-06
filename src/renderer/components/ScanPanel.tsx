import type { LanguageKey, ScanConfig, ScanProgress, Severity } from '@shared/types'
import { SEVERITY_ORDER } from '@shared/types'
import { PlayIcon, StopIcon } from './icons'

const LANGUAGES: { key: LanguageKey; label: string }[] = [
  { key: 'javascript', label: 'JS / TS' },
  { key: 'python', label: 'Python' },
  { key: 'java', label: 'Java' },
  { key: 'csharp', label: 'C#' },
  { key: 'config', label: 'Configs / manifests' }
]

interface Props {
  config: ScanConfig
  busy: boolean
  progress: ScanProgress | null
  onChange: (c: ScanConfig) => void
  onPickDirectory: () => void
  onLoadSample: () => void
  onStart: () => void
  onCancel: () => void
}

export default function ScanPanel({ config, busy, progress, onChange, onPickDirectory, onLoadSample, onStart, onCancel }: Props) {
  const toggleLanguage = (key: LanguageKey) => {
    const has = config.languages.includes(key)
    const languages = has
      ? config.languages.filter((l) => l !== key)
      : [...config.languages, key]
    if (languages.length > 0) onChange({ ...config, languages })
  }

  const noLanguages = config.languages.length === 0
  const noDir = config.rootDir.trim().length === 0

  return (
    <section className="panel scan-panel" aria-label="Scan configuration">
      <div className="row">
        <label className="field-label" htmlFor="rootDir">Source directory</label>
        <div className="dir-row">
          <input
            id="rootDir"
            className="input dir-input"
            type="text"
            value={config.rootDir}
            placeholder="C:\path\to\project"
            spellCheck={false}
            disabled={busy}
            onChange={(e) => onChange({ ...config, rootDir: e.target.value })}
          />
          <button className="btn" disabled={busy} onClick={onPickDirectory}>Browse…</button>
          <button className="btn btn-ghost" disabled={busy} onClick={onLoadSample}>Load sample</button>
        </div>
      </div>

      <div className="row row-inline options-row">
        <div className="field">
          <span className="field-label">Languages</span>
          <div className="check-group" role="group" aria-label="Languages to analyse">
            {LANGUAGES.map((l) => (
              <label key={l.key} className="check">
                <input
                  type="checkbox"
                  checked={config.languages.includes(l.key)}
                  disabled={busy}
                  onChange={() => toggleLanguage(l.key)}
                />
                {l.label}
              </label>
            ))}
          </div>
        </div>

        <span className="options-divider" aria-hidden />

        <div className="field">
          <label className="field-label" htmlFor="minSeverity">Min severity</label>
          <select
            id="minSeverity"
            className="input"
            value={config.minSeverity}
            disabled={busy}
            onChange={(e) => onChange({ ...config, minSeverity: e.target.value as Severity })}
          >
            {SEVERITY_ORDER.map((s) => (
              <option key={s} value={s}>{s}+</option>
            ))}
          </select>
        </div>

        <div className="check-group" role="group" aria-label="Filesystem options">
          <label className="check">
            <input
              type="checkbox"
              checked={config.includeHidden}
              disabled={busy}
              onChange={(e) => onChange({ ...config, includeHidden: e.target.checked })}
            />
            Include hidden files
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={config.followSymlinks}
              disabled={busy}
              onChange={(e) => onChange({ ...config, followSymlinks: e.target.checked })}
            />
            Follow symlinks
          </label>
        </div>
      </div>

      <div className="row row-inline run-row">
        {!busy ? (
          <button
            className="btn btn-primary"
            onClick={onStart}
            disabled={noDir || noLanguages}
            aria-describedby={noDir || noLanguages ? 'run-hint' : undefined}
            title={noDir || noLanguages ? undefined : 'Scan the selected directory against the OWASP Top 10:2025 rules'}
          >
            <PlayIcon /> Run OWASP Scan
          </button>
        ) : (
          <button className="btn btn-danger" onClick={onCancel}>
            <StopIcon /> Cancel scan
          </button>
        )}
        {!busy && (noDir || noLanguages) && (
          <span className="run-hint muted" id="run-hint">
            {noDir ? 'Choose a source directory to start.' : 'Enable at least one language to start.'}
          </span>
        )}
        {busy && progress && (
          <div className="progress-wrap">
            <div className="progress-track" role="progressbar" aria-valuenow={Math.round(progress.percent)}>
              <div className="progress-fill" style={{ width: `${Math.min(100, Math.max(0, progress.percent))}%` }} />
            </div>
            <div className="progress-text">
              {progress.phase} · {progress.filesScanned}/{progress.totalFiles || '?'} files · {progress.findingsSoFar} findings
              <span className="progress-file" title={progress.currentFile}> · {truncate(progress.currentFile, 60)}</span>
            </div>
          </div>
        )}
      </div>
    </section>
  )
}

function truncate(value: string, max: number): string {
  return value.length <= max ? value : '…' + value.slice(value.length - max + 1)
}
