/**
 * The bundled sample vulnerable app for browser builds.
 *
 * A browser has no absolute path to hand the scanner, so the `samples/vulnerable-app`
 * fixtures that ship with the repository are inlined as raw strings at build time.
 * They run through the same rules as any other source, so "Load sample" in the browser
 * is a real scan, not a canned report.
 */
const rawFiles = import.meta.glob('../../samples/vulnerable-app/**/*', {
  query: '?raw',
  import: 'default',
  eager: true
}) as Record<string, string>

export interface BundledFile {
  relativePath: string
  content: string
}

/** Sample files as root-relative, forward-slash paths. Empty if the fixtures are absent. */
export function bundledSampleFiles(sampleRoot = 'vulnerable-app'): BundledFile[] {
  const marker = `/${sampleRoot}/`
  return Object.entries(rawFiles)
    .filter(([key]) => key.includes(marker))
    .map(([key, content]) => ({ relativePath: key.slice(key.lastIndexOf(marker) + marker.length), content }))
    .sort((a, b) => a.relativePath.localeCompare(b.relativePath))
}
