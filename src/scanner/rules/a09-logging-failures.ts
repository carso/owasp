import type { Rule } from './schema'

/** A09:2025 - Security Logging and Alerting Failures */
export const A09_RULES: Rule[] = [
  {
    id: 'A09-001',
    title: 'Sensitive data written to logs',
    description: 'Passwords, tokens, card numbers or secrets are passed into log/console output — the log store becomes a credential database and a lateral exfiltration path.',
    owaspCategory: 'A09',
    cwe: 'CWE-532',
    severity: 'High',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: 'console\\.(log|info|debug|warn|error)\\s*\\([^)]*(password|passwd|token|secret|authorization|credit_?card|cvv|ssn|session_?id)', flags: 'i', languages: ['javascript'] },
      { pattern: '(print|logging\\.\\w+|logger\\.\\w+|log\\.\\w+)\\s*\\([^)]*(password|passwd|token|secret|authorization|credit_?card|cvv)', flags: 'i', languages: ['python'] },
      { pattern: 'log(ger)?\\.(trace|debug|info|warn|error)\\s*\\([^)]*(password|passwd|token|secret|creditCard|authorization)', flags: 'i', languages: ['java'] },
      { pattern: '(Log|LogInformation|LogError|LogWarning|Console\\.Write)\\w*\\s*\\([^)]*(Password|Token|Secret|CardNumber|Authorization)', languages: ['csharp'] }
    ],
    remediation: 'Mask/redact sensitive fields at the logging layer (struct processors, logback maskers, Serilog enrichers); treat every log sink as production-sensitive data.',
    references: ['https://owasp.org/Top10/A09_2025-Security_Logging_and_Alerting_Failures/']
  },
  {
    id: 'A09-002',
    title: 'Log injection (unsanitized input into log lines)',
    description: 'Request data is concatenated into log messages, letting attackers forge log entries (CRLF/newline injection) to hide or fabricate audit trails.',
    owaspCategory: 'A09',
    cwe: 'CWE-117',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(console|logger|log)\\.\\w+\\s*\\([^)]*(req\\.(body|query|params|headers)|\\+\\s*(input|user|param))', flags: 'i', languages: ['javascript'] },
      { pattern: '(log(ger)?\\.\\w+|print)\\s*\\(\\s*f[\\x27\\x22][^\\x27\\x22]*\\{[^}]*(request|user|input|param)', flags: 'i', languages: ['python'] },
      { pattern: 'log(ger)?\\.(info|warn|error|debug)\\s*\\([^)]*\\+\\s*(request|param|input|user)', flags: 'i', languages: ['java'] },
      { pattern: 'Log(Information|Warning|Error|Debug)\\s*\\([^,]*\\$\"[^\"\\n]*\\{[^}]*(Request|Input|User|Param)', flags: 'i', languages: ['csharp'] }
    ],
    remediation: 'Log structured events with typed fields (not concatenated strings); strip CR/LF and control characters from any free-text value before logging.',
    references: ['https://owasp.org/Top10/A09_2025-Security_Logging_and_Alerting_Failures/']
  },
  {
    id: 'A09-003',
    title: 'Security-relevant login flow without audit logging',
    description: 'Authentication success/failure handling exists in this file with no audit trail call anywhere — brute force and account takeover would be invisible.',
    owaspCategory: 'A09',
    cwe: 'CWE-778',
    severity: 'Medium',
    confidence: 'Low',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(function|def|async def|public|private|internal)[^\\n\\(]*\\b(login|authenticate|signIn|validateCredentials|checkPassword)\\w*\\s*\\(', flags: 'i' }
    ],
    excludePatterns: ['(log(ger)?\\.|logger\\.(info|warning|error)|Log(Information|Warning|Error)|audit|winston|morgan|structuredClone?\\([^)]*event)'],
    remediation: 'Emit security audit events (login success/failure, MFA challenge, password change) with user id, source IP and outcome to a protected log pipeline.',
    references: ['https://owasp.org/Top10/A09_2025-Security_Logging_and_Alerting_Failures/']
  },
  {
    id: 'A09-004',
    title: 'Access/logging disabled in configuration',
    description: 'Access logs or security logging are turned off (level OFF/NONE, logging false) in server or framework configuration.',
    owaspCategory: 'A09',
    cwe: 'CWE-1130',
    severity: 'Medium',
    confidence: 'High',
    languages: ['config'],
    patterns: [
      { pattern: '(logging|access_?log|audit_?log|secure_?log)\\s*[:=]\\s*(off|none|false|0|disabled|no)', flags: 'i' },
      { pattern: 'CustomLog\\s+(dev/null|/dev/null)', flags: 'i' },
      { pattern: '"(morgan|winston|pino)"\\s*:\\s*false|logging\\s*=\\s*logging\\.NOTSET', flags: 'i' }
    ],
    remediation: 'Keep access and security logs enabled in every environment; ship them to append-only storage with alerting on anomalies.',
    references: ['https://owasp.org/Top10/A09_2025-Security_Logging_and_Alerting_Failures/']
  },
  {
    id: 'A09-005',
    title: 'Verbose framework logging of requests',
    description: 'Full request/response bodies logged at info/debug level in production settings (SQL echo, HTTP body dumps) — captures credentials and PII into logs.',
    owaspCategory: 'A09',
    cwe: 'CWE-532',
    severity: 'Low',
    confidence: 'Medium',
    languages: ['config', 'python', 'java', 'javascript'],
    patterns: [
      { pattern: 'echo\\s*[=:]\\s*(True|true)', languages: ['config', 'python'] },
      { pattern: 'loglevel\\s*[=:]\\s*(debug|trace)', flags: 'i', languages: ['config', 'javascript'] },
      { pattern: 'logging\\.level\\s*[=:]\\s*(DEBUG|TRACE)|level\\s*[=:]\\s*[\\x22\\x27](debug|trace)[\\x22\\x27]', flags: 'i', languages: ['config', 'java'] }
    ],
    remediation: 'Run production at info/warn; gate body-level logging behind explicit, time-boxed debug toggles with automatic expiry.',
    references: ['https://owasp.org/Top10/A09_2025-Security_Logging_and_Alerting_Failures/']
  }
]
