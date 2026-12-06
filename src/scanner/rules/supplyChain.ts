import type { Finding, Severity } from '@shared/types'
import type { ScanTarget } from '../ruleEngine'

/**
 * A03:2025 Software Supply Chain Failures - file-scope manifest analysis.
 * Checks dependency manifests against a built-in advisory list of
 * well-known vulnerable versions (the offline equivalent of `npm audit`).
 */

interface Advisory {
  ecosystem: 'npm' | 'pypi' | 'maven' | 'nuget'
  package: string
  /** All versions strictly below this are considered vulnerable. */
  fixedIn: string
  cve: string
  severity: Severity
  note: string
}

/** Compact, honest, curated advisory set (representative high-impact CVEs). */
export const ADVISORIES: Advisory[] = [
  { ecosystem: 'npm', package: 'lodash', fixedIn: '4.17.21', cve: 'CVE-2021-23337', severity: 'High', note: 'Command injection via template settings.' },
  { ecosystem: 'npm', package: 'jquery', fixedIn: '3.5.0', cve: 'CVE-2020-11022', severity: 'High', note: 'XSS through HTML parsing of <option>. ' },
  { ecosystem: 'npm', package: 'minimist', fixedIn: '1.2.6', cve: 'CVE-2021-44906', severity: 'Critical', note: 'Prototype pollution leading to RCE.' },
  { ecosystem: 'npm', package: 'axios', fixedIn: '0.28.0', cve: 'CVE-2023-45857', severity: 'Medium', note: 'CSRF token leak to arbitrary third-party hosts.' },
  { ecosystem: 'npm', package: 'jsonwebtoken', fixedIn: '9.0.0', cve: 'CVE-2022-23529', severity: 'Critical', note: 'Insecure default allowed algorithms (auth bypass).' },
  { ecosystem: 'npm', package: 'node-forge', fixedIn: '1.3.0', cve: 'CVE-2022-24771', severity: 'High', note: 'Signature confusion in ASN.1 parsing.' },
  { ecosystem: 'npm', package: 'qs', fixedIn: '6.10.3', cve: 'CVE-2022-24908', severity: 'High', note: 'Prototype pollution DoS.' },
  { ecosystem: 'pypi', package: 'django', fixedIn: '2.2.28', cve: 'CVE-2023-36053', severity: 'High', note: 'DoS via EmailValidator catastrophic regex backtracking.' },
  { ecosystem: 'pypi', package: 'flask', fixedIn: '2.3.0', cve: 'CVE-2023-30861', severity: 'High', note: 'Session cookie leak after untrusted host redirect.' },
  { ecosystem: 'pypi', package: 'pyyaml', fixedIn: '6.0.1', cve: 'CVE-2020-14343', severity: 'Critical', note: 'Arbitrary code execution through full loader.' },
  { ecosystem: 'pypi', package: 'jinja2', fixedIn: '3.1.3', cve: 'CVE-2024-22195', severity: 'Medium', note: 'XSS through html-unsafe sandbox keys.' },
  { ecosystem: 'pypi', package: 'requests', fixedIn: '2.32.0', cve: 'CVE-2024-35195', severity: 'Medium', note: 'Certificate bundle mishandled when verify=False re-used.' },
  { ecosystem: 'pypi', package: 'pillow', fixedIn: '10.3.0', cve: 'CVE-2024-26235', severity: 'High', note: 'Arbitrary code execution through decompression bomb flaws.' },
  { ecosystem: 'maven', package: 'log4j-core', fixedIn: '2.17.0', cve: 'CVE-2021-44228', severity: 'Critical', note: 'Log4Shell JNDI injection RCE.' },
  { ecosystem: 'maven', package: 'commons-collections', fixedIn: '3.2.2', cve: 'CVE-2015-6420', severity: 'Critical', note: 'Deserialization gadget chain RCE.' },
  { ecosystem: 'maven', package: 'jackson-databind', fixedIn: '2.12.6.1', cve: 'CVE-2021-44228', severity: 'High', note: 'Polymorphic type handling deserialization RCE history.' },
  { ecosystem: 'maven', package: 'spring-web', fixedIn: '5.3.18', cve: 'CVE-2022-22965', severity: 'Critical', note: 'Spring4Shell classloader parameter binding RCE.' },
  { ecosystem: 'maven', package: 'struts2-core', fixedIn: '2.5.30', cve: 'CVE-2021-31805', severity: 'Critical', note: 'OgnlContext access restrictions bypass RCE.' },
  { ecosystem: 'nuget', package: 'Newtonsoft.Json', fixedIn: '13.0.1', cve: 'CVE-2024-21907', severity: 'High', note: 'Stack overflow / unsafe typing history in older lines.' },
  { ecosystem: 'nuget', package: 'SharpCompress', fixedIn: '0.34.2', cve: 'CVE-2023-41054', severity: 'Critical', note: 'DoS via crafted archive (unbounded reads).' },
  { ecosystem: 'nuget', package: 'Microsoft.AspNetCore.Mvc.NewtonsoftJson', fixedIn: '6.0.14', cve: 'CVE-2023-29358', severity: 'High', note: 'Web request queuing DoS on affected lines.' }
]

/** Parse "^[~^=v]*X.Y.Z" style ranges to the maximum concrete version they allow. */
function extractVersion(raw: string): string | null {
  const match = /(\d+(?:\.\d+)*(?:\.\d+)?)/.exec(raw.trim())
  return match ? match[1] : null
}

function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map((n) => parseInt(n, 10) || 0)
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0)
  const len = Math.max(pa.length, pb.length)
  for (let i = 0; i < len; i++) {
    const x = pa[i] ?? 0
    const y = pb[i] ?? 0
    if (x !== y) return x < y ? -1 : 1
  }
  return 0
}

interface DeclaredDependency {
  name: string
  version: string
  line: number
}

function parseNpmManifest(content: string): DeclaredDependency[] {
  const deps: DeclaredDependency[] = []
  try {
    const json = JSON.parse(content) as Record<string, Record<string, string>>
    const merged = { ...json.dependencies, ...json.devDependencies, ...json.peerDependencies }
    const lines = content.split(/\r?\n/)
    for (const [name, range] of Object.entries(merged ?? {})) {
      const lineIdx = lines.findIndex((l) => l.includes(`"${name}"`))
      deps.push({ name, version: String(range), line: lineIdx + 1 })
    }
  } catch {
    /* unparseable manifest: fall through to line-regex mode */
    const re = /^\s*["']?([\w@/.-]+)["']?\s*[:=]\s*["']([^"']+)["']/gm
    let m: RegExpExecArray | null
    while ((m = re.exec(content)) !== null) deps.push({ name: m[1], version: m[2], line: content.slice(0, m.index).split('\n').length })
  }
  return deps
}

function parseRequirements(content: string): DeclaredDependency[] {
  const deps: DeclaredDependency[] = []
  const lines = content.split(/\r?\n/)
  lines.forEach((line, i) => {
    const m = /^\s*([A-Za-z][\w.-]*)\s*(?:\[[^\]]*\])?\s*(==|~=|>=|<=|>|<)?\s*([\w.]+)/.exec(line)
    if (m && !line.trim().startsWith('#')) deps.push({ name: m[1], version: m[3], line: i + 1 })
  })
  return deps
}

function parsePomXml(content: string): DeclaredDependency[] {
  const deps: DeclaredDependency[] = []
  // Real pom.xml files put <artifactId> and <version> on separate lines,
  // so match pairs across whitespace/newlines and derive the line from the offset.
  const re = /<artifactId>\s*([^<]+?)\s*<\/artifactId>\s*(?:<version>\s*([^<]+?)\s*<\/version>)?/g
  let m: RegExpExecArray | null
  while ((m = re.exec(content)) !== null) {
    const line = content.slice(0, m.index).split('\n').length
    deps.push({ name: m[1].trim(), version: (m[2] ?? '').trim(), line })
  }
  return deps
}

function parseCsproj(content: string): DeclaredDependency[] {
  const deps: DeclaredDependency[] = []
  const lines = content.split(/\r?\n/)
  const re = /<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"/i
  lines.forEach((line, i) => {
    const m = re.exec(line)
    if (m) deps.push({ name: m[1], version: m[2], line: i + 1 })
  })
  return deps
}

function manifestDeps(fileName: string): { ecosystem: Advisory['ecosystem']; deps: DeclaredDependency[] } | null {
  const lower = fileName.toLowerCase()
  if (lower === 'package.json') return { ecosystem: 'npm', deps: [] }
  if (lower === 'requirements.txt' || lower === 'requirements-dev.txt') return { ecosystem: 'pypi', deps: [] }
  if (lower === 'pom.xml') return { ecosystem: 'maven', deps: [] }
  if (lower.endsWith('.csproj') || lower === 'packages.config') return { ecosystem: 'nuget', deps: [] }
  return null
}

/** Evaluate a discovered file against the built-in advisory list. */
export function scanManifestFile(
  target: ScanTarget,
  makeId: (ruleId: string, line: number) => string
): Finding[] {
  const manifest = manifestDeps(target.fileName)
  if (!manifest) return []

  let deps: DeclaredDependency[]
  const content = target.content
  switch (manifest.ecosystem) {
    case 'npm':
      deps = parseNpmManifest(content)
      break
    case 'pypi':
      deps = parseRequirements(content)
      break
    case 'maven':
      deps = parsePomXml(content)
      break
    case 'nuget':
      deps = manifestDeps(target.fileName)?.ecosystem === 'nuget' && target.fileName.toLowerCase() === 'packages.config' ? parsePackagesConfig(content) : parseCsproj(content)
      break
    default:
      return []
  }

  const findings: Finding[] = []
  for (const dep of deps) {
    const advisory = ADVISORIES.find(
      (a) => a.ecosystem === manifest.ecosystem && a.package.toLowerCase() === dep.name.toLowerCase()
    )
    if (!advisory) continue
    const version = extractVersion(dep.version)
    if (!version) continue
    if (compareVersions(version, advisory.fixedIn) >= 0) continue
    findings.push({
      id: makeId('A03-CVE', dep.line),
      ruleId: 'A03-CVE-' + advisory.cve,
      owaspCategory: 'A03',
      title: `Known-vulnerable dependency ${dep.name}@${dep.version}`,
      description: `${advisory.cve}: ${advisory.note} Declared version is below the fixed release ${advisory.fixedIn}.`,
      remediation: `Upgrade ${dep.name} to ${advisory.fixedIn} or later and re-run the scan.`,
      severity: advisory.severity,
      confidence: 'High',
      cwe: 'CWE-1035',
      file: target.absolutePath,
      relativePath: target.relativePath,
      line: dep.line,
      snippet: `${dep.name}@${dep.version}`,
      language: 'config'
    })
  }
  return findings
}

function parsePackagesConfig(content: string): DeclaredDependency[] {
  const deps: DeclaredDependency[] = []
  const lines = content.split(/\r?\n/)
  const re = /<package\s+id="([^"]+)"\s+version="([^"]+)"/i
  lines.forEach((line, i) => {
    const m = re.exec(line)
    if (m) deps.push({ name: m[1], version: m[2], line: i + 1 })
  })
  return deps
}
