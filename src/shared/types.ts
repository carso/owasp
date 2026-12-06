/**
 * Shared data contracts between the scanner engine (Electron main process),
 * the preload bridge and the React renderer. Keep this file dependency-free.
 */

export type LanguageKey = 'javascript' | 'python' | 'java' | 'csharp' | 'config'

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low'

export type Confidence = 'High' | 'Medium' | 'Low'

/** OWASP Top 10:2025 category identifiers (verified against top10.owasp.org/2025). */
export type OwaspCategoryId =
  | 'A01'
  | 'A02'
  | 'A03'
  | 'A04'
  | 'A05'
  | 'A06'
  | 'A07'
  | 'A08'
  | 'A09'
  | 'A10'

export interface OwaspCategoryInfo {
  id: OwaspCategoryId
  title: string
  summary: string
}

export const OWASP_2025_CATEGORIES: OwaspCategoryInfo[] = [
  { id: 'A01', title: 'Broken Access Control', summary: 'Controls that enforce what users are allowed to do are missing or ineffective (CWE-284).' },
  { id: 'A02', title: 'Security Misconfiguration', summary: 'Missing or incorrect settings, default credentials, permissive configs, hardening gaps (CWE-16).' },
  { id: 'A03', title: 'Software Supply Chain Failures', summary: 'Compromised or vulnerable components, build pipeline and dependency integrity (CWE-937).' },
  { id: 'A04', title: 'Cryptographic Failures', summary: 'Missing or weak cryptography for sensitive data in transit or at rest (CWE-327).' },
  { id: 'A05', title: 'Injection', summary: 'Untrusted data interpreted as commands/queries: SQL, OS, LDAP, XSS (CWE-879).' },
  { id: 'A06', title: 'Insecure Design', summary: 'Fundamental design flaws: missing threat modelling, business-logic guards, resource controls (CWE-1038).' },
  { id: 'A07', title: 'Authentication Failures', summary: 'Weak, bypassable or misconfigured authentication and session management (CWE-229).' },
  { id: 'A08', title: 'Software or Data Integrity Failures', summary: 'Trusting code/data without integrity verification: unsafe deserialization, unsigned artifacts (CWE-502).' },
  { id: 'A09', title: 'Security Logging and Alerting Failures', summary: 'Missing/insufficient security logging and monitoring, logs leaked or injected (CWE-1130).' },
  { id: 'A10', title: 'Mishandling of Exceptional Conditions', summary: 'Improper error/exception handling that leaks details or fails open (CWE-755).' }
]

export interface Finding {
  id: string
  ruleId: string
  owaspCategory: OwaspCategoryId
  title: string
  description: string
  remediation: string
  severity: Severity
  confidence: Confidence
  cwe: string
  file: string
  relativePath: string
  line: number
  snippet: string
  language: LanguageKey
}

export interface ScanConfig {
  rootDir: string
  languages: LanguageKey[]
  minSeverity: Severity
  followSymlinks: boolean
  includeHidden: boolean
  maxFileBytes: number
}

export interface ScanSummaryByCategory {
  category: OwaspCategoryId
  count: number
  bySeverity: Record<Severity, number>
}

export interface ScanResult {
  rootDir: string
  startedAt: string
  finishedAt: string
  durationMs: number
  filesScanned: number
  filesSkipped: number
  totalBytes: number
  findings: Finding[]
  cancelled: boolean
  error?: string
}

export type ScanPhase = 'enumerating' | 'scanning' | 'finishing' | 'done' | 'cancelled' | 'error'

export interface ScanProgress {
  phase: ScanPhase
  currentFile: string
  filesScanned: number
  totalFiles: number
  findingsSoFar: number
  percent: number
}

export const SEVERITY_ORDER: Severity[] = ['Critical', 'High', 'Medium', 'Low']

/** true when `severity` is at or above the `threshold`. */
export function severityAtLeast(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER.indexOf(severity) <= SEVERITY_ORDER.indexOf(threshold)
}

export function defaultScanConfig(rootDir = ''): ScanConfig {
  return {
    rootDir,
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    minSeverity: 'Low',
    followSymlinks: false,
    includeHidden: false,
    maxFileBytes: 1024 * 1024
  }
}
