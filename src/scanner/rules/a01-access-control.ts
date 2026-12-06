import type { Rule } from './schema'

/** A01:2025 - Broken Access Control */
export const A01_RULES: Rule[] = [
  {
    id: 'A01-001',
    title: 'JWT algorithm "none" accepted during verification',
    description: 'The JWT verifier accepts the "none" algorithm, allowing anyone to forge unsigned tokens and bypass authentication and authorization checks.',
    owaspCategory: 'A01',
    cwe: 'CWE-347',
    severity: 'Critical',
    confidence: 'High',
    languages: ['javascript'],
    patterns: [
      { pattern: "algorithms\\s*:\\s*\\[\\s*['\"]none['\"]", flags: 'i' },
      { pattern: 'jwt\\.verify\\s*\\([^)]*\\bdecode\\b', flags: 'i' }
    ],
    remediation: 'Pin jwt.verify to strong algorithms (e.g. HS256/RS256). Never include "none" in the allowed algorithms list and validate the header alg before verification.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-002',
    title: 'Sensitive route registered without authorization middleware',
    description: 'An HTTP route touching account/order/payment/admin data is wired directly to its handler with no authentication or authorization middleware in between.',
    owaspCategory: 'A01',
    cwe: 'CWE-862',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript'],
    patterns: [
      {
        pattern: "(app|router|server)\\.(get|post|put|delete|patch)\\s*\\(\\s*['\"][^'\"]*(admin|user|account|order|payment|profile|setting|balance|invoice)[^'\"]*['\"]\\s*,\\s*(async\\s+)?(\\(|function)",
        flags: 'i'
      }
    ],
    remediation: 'Insert authentication/authorization middleware (passport.authenticate, jwt token guard, RBAC checks) before sensitive route handlers and enforce it server-side.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-003',
    title: 'Flask route without authentication decorator',
    description: 'A @app.route handler is defined without @login_required/@jwt_required or an equivalent authorization decorator, exposing the endpoint to anonymous users.',
    owaspCategory: 'A01',
    cwe: 'CWE-862',
    severity: 'High',
    confidence: 'Medium',
    languages: ['python'],
    patterns: [
      { pattern: '@[\\w.]+\\.route\\([^)]*\\)[ \\t]*\\r?\\n[ \\t]*(async[ \\t]+def|def)[ \\t]+\\w*[Uu]ser|@[\\w.]+\\.route\\([^)]*(admin|account|order|payment|profile|balance)[^)]*\\)[ \\t]*\\r?\\n[ \\t]*(async[ \\t]+def|def)', flags: 'i' }
    ],
    remediation: 'Protect state-changing or data-bearing endpoints with @login_required, @jwt_required() or a central authorization policy; deny by default.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-004',
    title: 'Spring Security permitAll on sensitive matcher',
    description: 'Spring Security configuration grants anonymous access (permitAll) to endpoints that appear to handle user/account/admin data.',
    owaspCategory: 'A01',
    cwe: 'CWE-862',
    severity: 'High',
    confidence: 'Medium',
    languages: ['java'],
    patterns: [
      { pattern: '\\.antMatchers\\s*\\([^)]*(admin|api|user|account|order|payment|actuator)[^)]*\\)\\s*\\.\\s*permitAll\\s*\\(\\s*\\)', flags: 'i' },
      { pattern: '\\.requestMatchers\\s*\\([^)]*(admin|api|user|account|order|payment|actuator)[^)]*\\)\\s*\\.\\s*permitAll\\s*\\(\\s*\\)', flags: 'i' },
      { pattern: '\\.anyRequest\\s*\\(\\s*\\)\\s*\\.\\s*permitAll', flags: 'i' }
    ],
    remediation: 'Use authenticated()/hasRole()/hasAuthority() for business endpoints; reserve permitAll for static assets and genuinely public routes.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-005',
    title: 'ASP.NET Core endpoint marked AllowAnonymous',
    description: '[AllowAnonymous] removes the authorization requirement from an action. On account, payment or admin endpoints this creates unauthenticated data access.',
    owaspCategory: 'A01',
    cwe: 'CWE-862',
    severity: 'High',
    confidence: 'Medium',
    languages: ['csharp'],
    patterns: [
      { pattern: '\\[\\s*AllowAnonymous\\s*\\]', flags: 'i' }
    ],
    remediation: 'Audit every [AllowAnonymous] usage; protect actions with [Authorize] and policy-based authorization. Remove AllowAnonymous from any endpoint returning or mutating user-owned data.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-006',
    title: 'Object fetched by client-supplied ID without ownership check (IDOR)',
    description: 'A record is looked up using an identifier taken straight from request parameters/body with no visible ownership or tenant check — the classic Insecure Direct Object Reference pattern.',
    owaspCategory: 'A01',
    cwe: 'CWE-639',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '\\.(find|findOne|findById|where|first|get)\\s*\\(\\s*\\{[^}]*id[^}]*:\\s*req\\.(params|query|body)', flags: 'i', languages: ['javascript'] },
      { pattern: '\\.(query|filter_by|filter\\(.*==|get)\\s*\\([^)]*(user_id|account_id|order_id|customer_id|id)\\s*=\\s*(request\\.|params\\.|args\\.|data\\.)', flags: 'i', languages: ['python'] },
      { pattern: '\\.(findById|getOne|getReference|selectById|getById)\\s*\\(\\s*(\\w*[iI]d)\\s*\\)[^;\\n]*;[^\\n]*@\\s*$', flags: '', languages: ['java'], unless: '(owner|tenant|userId|createdBy|belongs|authorize|hasPermission)' },
      { pattern: '@PathVariable[^;)]*\\b[Ll]ong\\s+(\\w*[iI]d)\\b', flags: '', languages: ['java'], unless: '(owner|tenant|PreAuthorize|hasRole|Secured)' },
      { pattern: '\\.(FindAsync|FirstOrDefaultAsync|SingleAsync)\\s*\\([^)]*\\b[iI]d\\b[^)]*==\\s*id\\b', flags: 'i', languages: ['csharp'], unless: '(UserId|OwnerId|TenantId|Claim|Authorize)' }
    ],
    remediation: 'Verify the authenticated principal owns (or is permitted to access) the object before returning it. Prefer scoping queries by session user id rather than trusting the client-supplied identifier.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-007',
    title: 'Path traversal: file system access with request-controlled path',
    description: 'User input flows into a file path (read, write, serve or map) without canonicalisation or allowlisting, enabling ../ traversal outside the intended directory.',
    owaspCategory: 'A01',
    cwe: 'CWE-22',
    severity: 'Critical',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(fs\\.(read|write|create)\\w*|sendFile|res\\.download|path\\.(join|resolve))\\s*\\([^)]*req\\.(params|query|body)', flags: 'i', languages: ['javascript'] },
      { pattern: '(open|os\\.path\\.join|send_file|send_from_directory|FileResponse)\\s*\\([^)]*(request\\.(args|params|form|json|files)|filename)', flags: 'i', languages: ['python'], unless: '(secure_filename|sanitize|allowlist|whitelist|startswith|resolve\\(\\))' },
      { pattern: '(new File|Files\\.(readString|newInputStream|copy|newBufferedReader|lines)|getResourceAsStream)\\s*\\([^)]*(request|param|input|userProvided)', flags: 'i', languages: ['java'], unless: '(normalize|getCanonicalPath|startsWith|sanitize)' },
      { pattern: '(File\\.(Read|Write)\\w*|Server\\.MapPath|PhysicalFileProvider)\\s*\\([^)]*(Request\\.|Path|fileName)', flags: 'i', languages: ['csharp'], unless: '(Sanitize|StartsWith|GetFullPath\\([^)]*MapPath|allowlist)' }
    ],
    remediation: 'Never build file paths from raw user input. Canonicalise (realpath/GetFullPath) and enforce that the result stays inside the allowed base directory, or map input to an opaque allowlisted key.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-008',
    title: 'Authorization decision made from client-side storage',
    description: 'Roles or admin flags are read from localStorage/sessionStorage to gate privileged UI flows. Client state is trivially editable; this is not an access control.',
    owaspCategory: 'A01',
    cwe: 'CWE-602',
    severity: 'Medium',
    confidence: 'High',
    languages: ['javascript'],
    patterns: [
      { pattern: 'localStorage\\.(getItem|setItem)[^\\n]*(role|isAdmin|permission|privilege)', flags: 'i' },
      { pattern: 'sessionStorage\\.getItem[^\\n]*(role|isAdmin|permission)', flags: 'i' }
    ],
    remediation: 'Treat client-side role checks as UX only. Enforce authorization on the server for every privileged action and API call.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-009',
    title: 'Directory listing enabled',
    description: 'Web server configuration exposes directory indexes, letting attackers enumerate backup files, configs and hidden endpoints.',
    owaspCategory: 'A01',
    cwe: 'CWE-548',
    severity: 'Medium',
    confidence: 'High',
    languages: ['config'],
    patterns: [
      { pattern: 'Options\\s+\\+Indexes', flags: 'i' },
      { pattern: 'autoindex\\s+on', flags: 'i' },
      { pattern: '"directory"\\s*:\\s*"enable"', flags: 'i' }
    ],
    remediation: 'Disable autoindex/Options Indexes for all document roots; ship an index page or return 403 for directory requests.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  },
  {
    id: 'A01-010',
    title: 'CORS wildcard via @CrossOrigin',
    description: '@CrossOrigin with no origin restriction (default "*") lets any website read authenticated responses. Access control decisions must not be delegable to the browser alone.',
    owaspCategory: 'A01',
    cwe: 'CWE-942',
    severity: 'Medium',
    confidence: 'High',
    languages: ['java'],
    patterns: [
      { pattern: '@CrossOrigin\\s*(\\(|$)', flags: '' , unless: 'origins' },
      { pattern: '@CrossOrigin\\s*\\(\\s*"\\*"', flags: '' }
    ],
    remediation: 'Restrict @CrossOrigin to explicit trusted origins and methods; combine with authentication. Never pair "*" with credentials.',
    references: ['https://owasp.org/Top10/A01_2025-Broken_Access_Control/']
  }
]
