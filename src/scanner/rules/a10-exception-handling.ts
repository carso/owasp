import type { Rule } from './schema'

/** A10:2025 - Mishandling of Exceptional Conditions */
export const A10_RULES: Rule[] = [
  {
    id: 'A10-001',
    title: 'Silently swallowed exception (empty catch / bare except / pass)',
    description: 'Exceptions are caught and discarded — failures become invisible, security events (auth exceptions) fail silently, and debugging is sabotaged.',
    owaspCategory: 'A10',
    cwe: 'CWE-703',
    severity: 'Medium',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: 'catch\\s*(\\([^)]*\\))?\\s*\\{\\s*\\}', flags: 'm', languages: ['javascript', 'java', 'csharp'] },
      { pattern: 'except[^:\\n]*:\\s*\\r?\\n\\s*pass\\b', flags: 'm', languages: ['python'] },
      { pattern: 'except\\s*:', languages: ['python'] },
      { pattern: 'except\\s+BaseException\\s*:', languages: ['python'] }
    ],
    remediation: 'Handle expected exception types explicitly; log or rethrow anything else. Never keep empty catch blocks in shipped code.',
    references: ['https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/']
  },
  {
    id: 'A10-002',
    title: 'Exception details echoed to the client',
    description: 'Error messages/stack traces from exceptions are written into HTTP responses — leaking internals, file paths, library versions and sometimes secrets.',
    owaspCategory: 'A10',
    cwe: 'CWE-209',
    severity: 'High',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: 'res\\.(send|json|end|status\\([^)]*\\)\\.json)\\s*\\(\\s*\\{?[^\\n]*(err|error|e)\\.(message|stack|toString)', flags: 'i', languages: ['javascript'] },
      { pattern: 'return\\s+(str\\(\\s*(e|err|error|exc)\\s*\\)|f[\\x27\\x22][^\\x27\\x22]*\\{(e|err|error|exc)[.:])', languages: ['python'] },
      { pattern: 'getWriter\\(\\)\\.print\\w*\\s*\\([^)]*(e\\.getMessage|e\\.toString|ex\\.)|printStackTrace\\s*\\(\\s*\\)', languages: ['java'] },
      { pattern: 'return\\s+\\$?\"[^\"]*\\{ex\\.(Message|StackTrace)|Response\\.Write\\s*\\(\\s*ex\\.|Problem\\s*\\([^)]*ex\\.(Message|StackTrace)', languages: ['csharp'] }
    ],
    remediation: 'Return generic error identifiers to clients, log full details server-side, and correlate via an error/trace id.',
    references: ['https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/']
  },
  {
    id: 'A10-003',
    title: 'Verbose error pages enabled in configuration',
    description: 'customErrors Off / developer exception page / DEBUG error surfacing exposes stack traces and configuration to anonymous visitors.',
    owaspCategory: 'A10',
    cwe: 'CWE-1295',
    severity: 'High',
    confidence: 'High',
    languages: ['config', 'python', 'javascript', 'java'],
    patterns: [
      { pattern: 'customErrors\\s+mode=[\\x27\\x22]Off', languages: ['config'] },
      { pattern: 'DeveloperExceptionPage|UseDeveloperException', languages: ['csharp'] },
      { pattern: 'propagate_exceptions\\s*[=:]\\s*(True|true)', flags: 'i', languages: ['python', 'config'] },
      { pattern: 'debug\\s*:\\s*([\\x27\\x22])onerror\\1|showErrorDetails\\s*[:=]\\s*true', flags: 'i', languages: ['javascript', 'config'] }
    ],
    remediation: 'Ship production with customErrors RemoteOnly (or On), no developer exception pages, and framework debug error surfaces disabled.',
    references: ['https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/']
  },
  {
    id: 'A10-004',
    title: 'Fail-open: exception treated as authorization',
    description: 'A catch block returns success/continues the request pipeline — when the security check throws, access is granted. Fail-open in auth code is a bypass.',
    owaspCategory: 'A10',
    cwe: 'CWE-755',
    severity: 'Critical',
    confidence: 'Low',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: 'catch\\s*\\([^)]*\\)\\s*\\{\\s*(return\\s+(true|res\\.next\\s*\\(\\s*\\))|next\\s*\\(\\s*\\))', flags: 'm', languages: ['javascript'] },
      { pattern: 'except[^:\\n]*:\\s*\\r?\\n\\s*return\\s+True\\b', flags: 'm', languages: ['python'] },
      { pattern: 'catch\\s*\\([^)]*\\)\\s*\\{[^{}]{0,80}return\\s+(true|Boolean\\.TRUE|new Response[^;]*ALLOW)', flags: 'is', languages: ['java'] },
      { pattern: 'catch[^{]*\\{[^{}]{0,80}return\\s+(true|Ok\\()', flags: 'is', languages: ['csharp'] }
    ],
    remediation: 'Authorization failures must deny: catch specific expected exceptions and return 401/403. Default every unexpected path to deny.',
    references: ['https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/']
  },
  {
    id: 'A10-005',
    title: 'Global crash handler keeps process alive',
    description: 'uncaughtException/unhandledRejection handlers swallow fatal errors so the process limps on in undefined state — availability and integrity risk.',
    owaspCategory: 'A10',
    cwe: 'CWE-703',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['javascript'],
    patterns: [
      { pattern: 'process\\.on\\s*\\(\\s*[\\x27\\x22]uncaughtException[\\x27\\x22]', languages: ['javascript'] },
      { pattern: 'unhandledrejection[\\x27\\x22]\\s*,\\s*(function|\\()', flags: 'i', languages: ['javascript'] }
    ],
    remediation: 'On uncaught errors: log with context, then exit and let the supervisor restart; keep request-scoped try/catch for recoverable failures.',
    references: ['https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/']
  },
  {
    id: 'A10-006',
    title: 'Generic exception handler hides root cause',
    description: 'Catching broad Exception/Throwable and rethrowing a bare generic (or printing only) destroys the diagnostic signal needed for incident response.',
    owaspCategory: 'A10',
    cwe: 'CWE-1072',
    severity: 'Low',
    confidence: 'Medium',
    languages: ['java', 'csharp', 'python'],
    patterns: [
      { pattern: 'catch\\s*\\(\\s*(Exception|Throwable)\\s+\\w+\\s*\\)\\s*\\{[^{}]{0,120}(e\\.printStackTrace\\s*\\(\\s*\\)|throw new \\w+Exception\\s*\\(\\s*\\x22[^\\x22]+\\x22\\s*\\))', flags: 's', languages: ['java'] },
      { pattern: 'catch\\s*\\(\\s*Exception\\s+\\w+\\s*\\)\\s*\\{[^{}]{0,120}throw new [A-Za-z]+Exception\\s*\\(\\s*\\x22[^\\x22]*\\x22\\s*\\)', flags: 's', languages: ['csharp'] },
      { pattern: 'raise\\s+\\w+Error\\s*\\(\\s*\\)[^\\n]*from None', languages: ['python'] }
    ],
    remediation: 'Catch the narrowest type possible and preserve the cause (throw new X(msg, ex), raise ... from err, multi-catch specific types); log with full context.',
    references: ['https://owasp.org/Top10/A10_2025-Mishandling_of_Exceptional_Conditions/']
  }
]
