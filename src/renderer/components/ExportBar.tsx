import { useState } from 'react'
import type { ScanResult } from '@shared/types'
import { DownloadIcon, SpinnerIcon } from './icons'

interface Props {
  result: ScanResult | null
  busy: boolean
}

const FORMATS = [
  { key: 'json', label: 'JSON' },
  { key: 'csv', label: 'CSV' },
  { key: 'html', label: 'HTML' }
] as const

type Format = (typeof FORMATS)[number]['key']

export default function ExportBar({ result, busy }: Props) {
  const [saving, setSaving] = useState<Format | null>(null)
  const [savedPath, setSavedPath] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const exportReport = async (format: Format) => {
    if (!result) return
    setSaving(format)
    setError(null)
    setSavedPath(null)
    try {
      const res = await window.scanner.exportReport(format, result)
      if (res.saved && res.filePath) setSavedPath(res.filePath)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setSaving(null)
    }
  }

  return (
    <div className="export-bar">
      <span className="export-label">Export</span>
      {FORMATS.map((f) => (
        <button
          key={f.key}
          type="button"
          className="btn btn-export"
          disabled={!result || busy || saving !== null}
          aria-busy={saving === f.key}
          onClick={() => void exportReport(f.key)}
          title={!result ? 'Run a scan first' : `Export ${f.label} report`}
        >
          {saving === f.key ? <SpinnerIcon /> : <DownloadIcon />}
          {saving === f.key ? 'Saving…' : f.label}
        </button>
      ))}
      <span className="export-status" role="status">
        {savedPath && <span className="export-saved" title={savedPath}>Saved {shorten(savedPath)}</span>}
        {error && <span className="export-error">{error}</span>}
      </span>
    </div>
  )
}

/** Report paths are long; keep the tail, which is the part that identifies the file. */
function shorten(value: string): string {
  const sep = value.includes('\\') ? '\\' : '/'
  const parts = value.split(sep)
  return parts.length <= 2 ? value : `…${sep}${parts.slice(-2).join(sep)}`
}
