import type { Rule } from './schema'

/** A06:2025 - Insecure Design */
export const A06_RULES: Rule[] = [
  {
    id: 'A06-001',
    title: 'Login endpoint without rate limiting',
    description: 'The file defines a login/auth route but no rate-limiting/throttling primitive anywhere in it — credential stuffing and brute force are unconstrained by design.',
    owaspCategory: 'A06',
    cwe: 'CWE-770',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['javascript', 'python'],
    patterns: [
      { pattern: "(app|router|bp|api)\\.(post|route|add_url_rule)\\s*\\(\\s*[\"'][^\"']*(login|signin|authenticate|token|password)", flags: 'i', languages: ['javascript', 'python'] }
    ],
    excludePatterns: ['rate.?limit|throttle|slow.?down|brute|Limiter|attempt'],
    remediation: 'Design brute-force resistance in from day one: per-account and per-IP throttling, exponential backoff, CAPTCHA escalation and lockout with notification.',
    references: ['https://owasp.org/Top10/A06_2025-Insecure_Design/']
  },
  {
    id: 'A06-002',
    title: 'Trusting client-supplied money/quantity values',
    description: 'Price, total, amount or discount is read directly from the request into business logic. Financial truth must be derived server-side from trusted catalog data.',
    owaspCategory: 'A06',
    cwe: 'CWE-602',
    severity: 'High',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: 'req\\.body\\.(price|amount|total|cost|quantity|discount|subtotal|credit)', languages: ['javascript'] },
      { pattern: "request\\.(json|form|data|values|args?)(\\.|\\[)[\\x27\\x22]?(price|amount|total|quantity|discount)", flags: 'i', languages: ['python'] },
      { pattern: '(getPrice|getAmount|getTotal|getQuantity)\\s*\\(\\s*\\)[^;\\n]*(setTotal|addToCart|checkout)|request\\.getBody[^;\\n]*(price|total|amount)', flags: 'i', languages: ['java'] },
      { pattern: 'Request\\.(Form|Query|Json)[^;\\n]*(price|amount|total|quantity)|\\b(price|total|amount|discount)\\b\\s*=\\s*\\w*[Dd]to\\.\\w*(price|total|amount)', flags: 'i', languages: ['csharp'] }
    ],
    remediation: 'Recompute all monetary values server-side from the product catalog and session state; treat every client number as a hint, never as truth.',
    references: ['https://owasp.org/Top10/A06_2025-Insecure_Design/']
  },
  {
    id: 'A06-003',
    title: 'Client-controlled role/admin/verified flag',
    description: 'Privilege attributes (isAdmin, role, verified, active) are accepted from request payloads — a design that lets users grant themselves privileges.',
    owaspCategory: 'A06',
    cwe: 'CWE-1290',
    severity: 'Critical',
    confidence: 'High',
    languages: ['javascript', 'python', 'csharp', 'java'],
    patterns: [
      { pattern: 'req\\.body\\.\\w*(admin|role|permission|verified|privileged|moderator)', flags: 'i', languages: ['javascript'] },
      { pattern: '(role|is_admin|is_admin|verified|permissions)\\s*=\\s*request\\.(json|form|data|args)', flags: 'i', languages: ['python'] },
      { pattern: '(Role|IsAdmin|Permissions)\\s*=\\s*\\w*[Dd]to\\.|\\(Role|IsAdmin\\)\\s*=\\s*model\\.', flags: 'i', languages: ['csharp'] },
      { pattern: '(setRole|setAdmin|setVerified)\\s*\\(\\s*\\w*(request|dto|body|param)', flags: 'i', languages: ['java'] }
    ],
    remediation: 'Keep privilege assignment in server-side admin-only flows; use allowlisted DTOs that physically cannot carry role fields.',
    references: ['https://owasp.org/Top10/A06_2025-Insecure_Design/']
  },
  {
    id: 'A06-004',
    title: 'Unbounded pagination/page-size from client',
    description: 'Limit/pageSize is taken from request input without a maximum, allowing dump-the-whole-table resource exhaustion (DoS) and mass data extraction.',
    owaspCategory: 'A06',
    cwe: 'CWE-770',
    severity: 'Medium',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '\\.limit\\s*\\(\\s*(req\\.(query|params|body)|parseInt\\(req|Number\\(req)', languages: ['javascript'] },
      { pattern: '(per_page|limit|page_size)\\s*=\\s*(request\\.|int\\(request)', flags: 'i', languages: ['python'] },
      { pattern: 'setMaxResults\\s*\\(\\s*\\w*(request|param|pageSize)', flags: 'i', languages: ['java'] },
      { pattern: '\\.Take\\s*\\(\\s*(Request\\.|pageSize|int\\.Parse)', flags: 'i', languages: ['csharp'] }
    ],
    remediation: 'Clamp page size to a server-defined maximum (e.g. min(requested, 100)); prefer keyset pagination and server-owned result budgets.',
    references: ['https://owasp.org/Top10/A06_2025-Insecure_Design/']
  },
  {
    id: 'A06-005',
    title: 'Unbounded busy loop / recursion design risk',
    description: 'while(true)/for(;;) without an obvious exit or await inside request-handling code can pin a worker thread — a self-inflicted denial of service.',
    owaspCategory: 'A06',
    cwe: 'CWE-835',
    severity: 'Medium',
    confidence: 'Low',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: 'while\\s*\\(\\s*(true|1)\\s*\\)\\s*\\{\\s*\\}', languages: ['javascript', 'java', 'csharp'] },
      { pattern: 'while\\s+True\\s*:\\s*\\r?\\n\\s*(pass|continue)\\b', flags: 'm', languages: ['python'] },
      { pattern: 'for\\s*\\(\\s*;\\s*;\\s*\\)\\s*\\{\\s*\\}', languages: ['javascript', 'java', 'csharp'] }
    ],
    remediation: 'Give every loop a bounded iteration budget or a proven exit condition; move long-running work to queued jobs with timeouts.',
    references: ['https://owasp.org/Top10/A06_2025-Insecure_Design/']
  },
  {
    id: 'A06-006',
    title: 'Password reset token without expiry/single-use design',
    description: 'A reset flow is wired up but no expiry or consumption of the token is visible in the file — reset links that never expire are replayable account takeover.',
    owaspCategory: 'A06',
    cwe: 'CWE-640',
    severity: 'High',
    confidence: 'Low',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(reset|forgot)[-_]?(password|pw)[-_]?(token|code)|createResetToken|generateResetLink', flags: 'i' }
    ],
    excludePatterns: ['expir|ttl|\\blast|used|consume|invalidat|delete|10\\s*\\*|minutes|timedelta|setValidity|AddMinutes'],
    remediation: 'Design reset tokens to be short-lived (<=15 min), single-use, stored hashed, bound to the account, and consumed atomically on use.',
    references: ['https://owasp.org/Top10/A06_2025-Insecure_Design/']
  },
  {
    id: 'A06-007',
    title: 'Mass assignment into persisted model',
    description: 'The entire request body is spread/copied into a persisted model (Object.assign, **req.body, UpdateModel), so unknown attacker-added fields become settable columns.',
    owaspCategory: 'A06',
    cwe: 'CWE-915',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'csharp', 'java'],
    patterns: [
      { pattern: 'Object\\.assign\\s*\\([^,]+,\\s*req\\.body|new\\s+\\w+\\s*\\(\\s*\\{\\s*\\.\\.\\.req\\.body|\\.create\\s*\\(\\s*\\{\\s*\\.\\.\\.req\\.body', languages: ['javascript'] },
      { pattern: '(update|setattr)\\s*\\(\\s*\\*\\*\\s*(request\\.(json|form|data)|data)|__dict__\\.update\\s*\\(\\s*request\\.', languages: ['python'] },
      { pattern: 'UpdateModel\\s*\\(\\s*\\)|TryUpdateModel\\s*\\(\\s*\\)|\\.SetValues\\s*\\(\\s*\\w*[Ff]orm', languages: ['csharp'] }
    ],
    remediation: 'Bind only declared, reviewed fields (DTOs/schemas) into models; never splat raw request payloads onto persisted entities.',
    references: ['https://owasp.org/Top10/A06_2025-Insecure_Design/']
  }
]
