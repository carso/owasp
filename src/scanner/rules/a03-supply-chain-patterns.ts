import type { Rule } from './schema'

/** A03:2025 - Software Supply Chain Failures (pattern rules; manifest CVE checks live in supplyChain.ts) */
export const A03_RULES: Rule[] = [
  {
    id: 'A03-001',
    title: 'Remote script executed via curl | bash',
    description: 'Code downloaded over the network is piped straight into a shell with no integrity verification — a compromised or man-in-the-middle upstream executes arbitrary commands on your build agents.',
    owaspCategory: 'A03',
    cwe: 'CWE-829',
    severity: 'High',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: '(curl|wget)[^|\\n]*\\|\\s*(sudo\\s+)?(ba)?sh' },
      { pattern: '(curl|wget)[^|\\n]*\\|\\s*python' }
    ],
    remediation: 'Vendor build scripts into the repository, pin them by commit hash and verify checksums/signatures before execution.',
    references: ['https://owasp.org/Top10/A03_2025-Software_Supply_Chain_Failures/']
  },
  {
    id: 'A03-002',
    title: 'Lifecycle script executing remote install commands',
    description: 'package.json install/postinstall hooks run shell commands — a proven npm supply-chain attack vector that executes on every consumer install.',
    owaspCategory: 'A03',
    cwe: 'CWE-939',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['config'],
    patterns: [
      { pattern: '"(pre|post)?(install|prepare)"\\s*:\\s*"[^"]*(curl|wget|npm\\s+i|bash|powershell|python)' },
      { pattern: '"(pre|post)?(install|prepare)"\\s*:\\s*"(git|http)s?://' }
    ],
    remediation: 'Remove or audit lifecycle scripts; run installs with --ignore-scripts in CI; allowlist approved scripts only.',
    references: ['https://owasp.org/Top10/A03_2025-Software_Supply_Chain_Failures/']
  },
  {
    id: 'A03-003',
    title: 'Dependency fetched over plaintext HTTP or direct git reference',
    description: 'Package/dependency sources referenced by http:// URLs or unpinned git+ references skip transport integrity and enable dependency-confusion/tampering.',
    owaspCategory: 'A03',
    cwe: 'CWE-495',
    severity: 'Medium',
    confidence: 'High',
    languages: ['config'],
    patterns: [
      { pattern: '"resolved"\\s*:\\s*"http://' },
      { pattern: '"(main|[^"]+)"\\s*:\\s*"(git\\+)?(git|http)://' },
      { pattern: "(url\\s+[=:]\\s*|maven\\s*\\{\\s*url\\s*)[\"']?http://" },
      { pattern: 'git\\+(https?):/(?!.*@[0-9a-f]{40}).*' }
    ],
    remediation: 'Use HTTPS package registries only, pin git dependencies to full commit SHAs, and scope private registries with lockfiles.',
    references: ['https://owasp.org/Top10/A03_2025-Software_Supply_Chain_Failures/']
  },
  {
    id: 'A03-004',
    title: 'Pinned-to-latest / floating dependency version',
    description: 'Dependencies declared as "latest", "*" or bare names allow upstream changes (or takeover) to flow straight into production without review.',
    owaspCategory: 'A03',
    cwe: 'CWE-111',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['config', 'javascript', 'java'],
    patterns: [
      { pattern: '"[^"]+"\\s*:\\s*"(latest|\\*|x)"', languages: ['config'] },
      { pattern: '-SNAPSHOT', languages: ['config', 'java'] }
    ],
    remediation: 'Pin exact versions with lockfiles and update deliberately through dependency review (Renovate/Dependabot) with CI verification.',
    references: ['https://owasp.org/Top10/A03_2025-Software_Supply_Chain_Failures/']
  },
  {
    id: 'A03-005',
    title: 'CI pipeline checks out and runs unreviewed third-party actions/scripts',
    description: 'Workflow executes third-party actions or repository scripts pinned to mutable tags or pulled from PR head refs — an unreviewed-code execution path.',
    owaspCategory: 'A03',
    cwe: 'CWE-939',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['config'],
    patterns: [
      { pattern: 'uses:\\s*[\\w./-]+/[\\w./-]+@(main|master|latest|stable)' },
      { pattern: 'ref:.*pull/[0-9]+/(head|merge)' }
    ],
    remediation: 'Pin GitHub Actions to commit SHAs, avoid PR-head checkouts with write tokens, and require code review for workflow changes.',
    references: ['https://owasp.org/Top10/A03_2025-Software_Supply_Chain_Failures/']
  }
]
