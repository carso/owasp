import type { Rule } from './schema'

/** A07:2025 - Authentication Failures */
export const A07_RULES: Rule[] = [
  {
    id: 'A07-001',
    title: 'Plaintext password comparison',
    description: 'The submitted password is compared directly against the stored value (== / .equals), meaning passwords are stored in plaintext or a recoverable form.',
    owaspCategory: 'A07',
    cwe: 'CWE-836',
    severity: 'Critical',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(user|db|saved|stored|existing|account)\\.?(password|passwd|pwd)\\s*\\)?\\s*===?\\s*(req\\.|body\\.|input|password|pwd)|(req|body|input)\\w*\\.?(password|passwd|pwd)\\s*===?\\s*\\w+\\.(password|passwd|pwd)', languages: ['javascript'], flags: 'i' },
      { pattern: '(user|db|saved|stored)\\.?(password|passwd|pwd)\\s*==\\s*(request|password|form|data)|(request|password|form)\\.?(password|passwd)\\s*==\\s*\\w+\\.(password|passwd)', languages: ['python'], flags: 'i' },
      { pattern: '\\.getPassword\\(\\)\\.equals\\s*\\(|password\\.equals\\s*\\(\\w+\\.getPassword', languages: ['java'] },
      { pattern: '(user|db|existing)\\.Password\\s*==\\s*\\w*\\.?Password|\\.Password\\s*==\\s*(request|input|model|dto)\\.', languages: ['csharp'], flags: 'i' }
    ],
    remediation: 'Store only salted KDF hashes and verify with constant-time comparison (bcrypt.compare, check_password_hash, BCrypt.CheckPassword, PasswordVerifier).',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  },
  {
    id: 'A07-002',
    title: 'Excessively long-lived authentication token',
    description: 'JWT/cookie expiry is set to days/months/years — stolen tokens enjoy a huge window of abuse and revocation becomes impossible.',
    owaspCategory: 'A07',
    cwe: 'CWE-613',
    severity: 'Medium',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: "expiresIn\\s*[:=(]?\\s*[\\x27\\x22]?\\d+\\s*(d|w|mon|y|days?|weeks?|months?|years?)[\\x27\\x22]?", flags: 'i' },
      { pattern: 'maxAge\\s*[:=]\\s*\\d{8,}', languages: ['javascript', 'python'] },
      { pattern: 'setExpiration\\s*\\([^)]*\\+\\s*(\\d{2,}|7|30|90)\\b.*(days?|Days)|DateHelper\\.(AddDays|addDays)\\s*\\(\\s*[^)]*(3[65][0-9]|[1-9]\\d{3,})', flags: 'i', languages: ['java', 'csharp'] },
      { pattern: "(token.?lifetime|access.?token.?validity|ExpiredTime)\\s*[:=(]\\s*[\\x27\\x22]?(\\d{5,}|[3-9]\\d:\\d{2}|\\d{2}:\\d{2}:\\d{2})", flags: 'i', languages: ['config', 'csharp', 'java'] }
    ],
    remediation: 'Keep access tokens short-lived (5-15 min for APIs, session-length for web), use refresh tokens with rotation, and bind sessions to server-side revocation.',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  },
  {
    id: 'A07-003',
    title: 'Login bypass attempt in code',
    description: 'A hard-coded truth condition or SQL tautology inside a login/authorization comparison — the classic admin-bypass backdoor pattern.',
    owaspCategory: 'A07',
    cwe: 'CWE-287',
    severity: 'Critical',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: "(or\\s+1=1|'1'\\s*=\\s*'1'|\\\"1\\\"\\s*=\\s*\\\"1\\\"|1\\s*=\\s*1\\s*(--|#|/\\*))", flags: 'i' },
      { pattern: "(password|passwd)\\s*(==|===|\\.equals\\()\\s*[\\x27\\x22](admin|123456|password|test|letmein|qwerty|guest)[\\x27\\x22]", flags: 'i' },
      { pattern: 'if\\s*\\(\\s*(req|request|user)\\.\\w*(user|auth|admin)\\b[^)]*\\)\\s*(return|next)\\s*\\(\\s*(true|res\\.next\\(\\))', flags: 'i', languages: ['javascript'] }
    ],
    remediation: 'Remove debug/backdoor credentials from code; never build login conditions from raw SQL fragments; add regression tests that assert bypass strings are rejected.',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  },
  {
    id: 'A07-004',
    title: 'Account lockout / failed-attempt limits disabled',
    description: 'Configuration explicitly disables lockout or sets unlimited failed attempts, leaving credential brute-force unconstrained.',
    owaspCategory: 'A07',
    cwe: 'CWE-307',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['config', 'csharp', 'java', 'python'],
    patterns: [
      { pattern: '(lockout|MaxFailedAttempts|maxAttem\\w*|failed.?attempt)[^=:\\n]*[:=]\\s*(false|0|none|unlimited|null)', flags: 'i', languages: ['config', 'csharp', 'java', 'python'] },
      { pattern: 'lockout-max-attempts\\s*[:=]\\s*0|Lockout\\.MaxFailedAccessAttempts\\s*=\\s*(0|int\\.MaxValue)', flags: 'i' }
    ],
    remediation: 'Enable progressive lockout (ASP.NET Identity Lockout, Spring lockout handler, flask-limiter) with notification and admin-supervised reset.',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  },
  {
    id: 'A07-005',
    title: 'Weak password policy',
    description: 'A password length/validation rule accepts trivially short passwords (under 8 characters), guaranteeing weak user credentials.',
    owaspCategory: 'A07',
    cwe: 'CWE-521',
    severity: 'Medium',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(password|passwd|pwd)[^\\n]{0,40}(minLength|min_length|min\\s*length)[^\\n]{0,15}[1-7]\\)\\b', flags: 'i' },
      { pattern: 'len\\s*\\(\\s*(password|passwd|pwd)\\w*\\s*\\)\\s*(<=|<)\\s*[1-7]\\b', flags: 'i', languages: ['python', 'javascript'] },
      { pattern: 'MinRequiredPasswordLength\\s*[=:]\\s*[1-7]\\b|MinimumPasswordLength\\s*[=:]\\s*[1-7]\\b', flags: 'i' },
      { pattern: '@Size\\s*\\(\\s*(max\\s*=[^,\\n]*,\\s*)?min\\s*=\\s*[1-7]\\s*\\)[^\\n]*(password|passwd)', flags: 'i', languages: ['java'] }
    ],
    remediation: 'Require at least 8 (ideally 12+) characters checked against breach lists (HaveIBeenPwned/kora), not composition rules; offer password managers guidance.',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  },
  {
    id: 'A07-006',
    title: 'HTTP Basic credentials hard-coded',
    description: 'A pre-encoded Basic Authorization header (base64 of user:pass) is embedded in source — equivalent to committed plaintext credentials.',
    owaspCategory: 'A07',
    cwe: 'CWE-522',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: "Basic\\s+(?<secret>[A-Za-z0-9+/]{12,}={0,2})", checkEntropy: true },
      { pattern: "(atob|b64decode|Base64\\.Decode|from-base64)\\s*\\(?\\s*[\\x27\\x22][A-Za-z0-9+/]{12,}={0,2}[\\x27\\x22]", flags: 'i', languages: ['javascript', 'python', 'csharp'] }
    ],
    remediation: 'Never hard-code Basic credentials; use OAuth2 client-credentials from a secret store, and inject transport auth at the proxy/HTTP-client layer.',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  },
  {
    id: 'A07-007',
    title: 'Remember-me / persistent auth cookie',
    description: 'Long-lived remember-me tokens trade session management for convenience and are frequently vulnerable to fixation and replay.',
    owaspCategory: 'A07',
    cwe: 'CWE-340',
    severity: 'Low',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: 'remember[-_ ]?me\\s*[:=(]?\\s*(true|1|on)?', flags: 'i', unless: '(rotate|hash|expire)' },
      { pattern: 'remember_me\\s*[:=]\\s*true|UseRememberMe|setRememberMe\\s*\\(\\s*true', flags: 'i' }
    ],
    remediation: 'If persistent login is required, use server-side tokens with rotation and device-bound fingerprints; otherwise prefer re-auth for sensitive actions.',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  },
  {
    id: 'A07-008',
    title: 'Demo/sample authentication provider in code',
    description: 'In-memory or demo user stores (InMemoryUserDetailsManager, hardcoded user dicts) are shipping inside application code — bypasses the real identity system.',
    owaspCategory: 'A07',
    cwe: 'CWE-1188',
    severity: 'Medium',
    confidence: 'High',
    languages: ['java', 'javascript', 'python', 'csharp'],
    patterns: [
      { pattern: 'InMemoryUserDetailsManager|withDefaultAdmin', languages: ['java'] },
      { pattern: '(users?|accounts?)\\s*[:=]\\s*\\{[^}]*password[^}]*:[^}]*\\}', flags: 'i', languages: ['javascript', 'python'], unless: '(process\\.env|getenv|fixture|mock|test)' },
      { pattern: 'new Dictionary[^;\\n]*\\bpassword\\b|AddScoped\\s*\\([^)]*\"[^\"]*\"[^)]*\"[^\"]*\"', flags: 'i', languages: ['csharp'] }
    ],
    remediation: 'Delete demo users before deployment; wire authentication to the real identity provider and fail closed when it is misconfigured.',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  },
  {
    id: 'A07-009',
    title: 'Session identifier accepted from URL',
    description: 'Session IDs/tokens are read from the query string (session fixation + refererrer/log leakage of live credentials).',
    owaspCategory: 'A07',
    cwe: 'CWE-598',
    severity: 'Medium',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: 'req\\.query\\.(session|sid|token|phpsessid|jsessionid)', flags: 'i', languages: ['javascript'] },
      { pattern: 'request\\.(args|values)\\.(session|sid|token)', flags: 'i', languages: ['python'] },
      { pattern: 'getParameter\\s*\\(\\s*\"(sessionid|sid|token|jsessionid)\"', flags: 'i', languages: ['java'] },
      { pattern: 'Request\\.(Query|QueryString)\\[\"(session|sid|token)\"', flags: 'i', languages: ['csharp'] },
      { pattern: 'session\\.(use_cookies|cookieonly)\\s*[=:]\\s*(0|false|no)|session\\.[Uu]seOnlyCookieJsid\\s*=?\\s*false', flags: 'i', languages: ['config', 'java'] }
    ],
    remediation: 'Carry session identifiers only in HttpOnly+Secure cookies (or Authorization headers); regenerate the session id after login and privilege change.',
    references: ['https://owasp.org/Top10/A07_2025-Authentication_Failures/']
  }
]
