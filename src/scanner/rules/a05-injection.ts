import type { Rule } from './schema'

/** A05:2025 - Injection */
export const A05_RULES: Rule[] = [
  {
    id: 'A05-001',
    title: 'SQL built by string concatenation/interpolation',
    description: 'A SQL statement is assembled from variables or string interpolation instead of bound parameters — the canonical SQL injection sink.',
    owaspCategory: 'A05',
    cwe: 'CWE-89',
    severity: 'Critical',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      {
        pattern: "(query|execute|exec|raw|knex\\.raw|sequelize\\.query|pool\\.query)\\s*\\(\\s*[\"'`]\\s*(select|insert|update|delete)[\\s\\S]{0,200}?[\"'`]\\s*\\+|(select|insert into|update|delete from)[^;'\"`\\n]*[\"'`]\\s*\\+\\s*[A-Za-z_$]",
        flags: 'i',
        languages: ['javascript']
      },
      {
        pattern: "(cursor\\.execute|db\\.execute|engine\\.execute|session\\.execute|sqlite3\\.?\\w*\\.execute|\\.execute)\\s*\\(\\s*f['\"]\\s*(select|insert|update|delete)|[\"' ](select|insert|update|delete)[^\\n]{0,120}[\"']\\s*%\\s*\\(|[\"' ](select|insert|update|delete)[^\\n]{0,120}[\"']\\s*\\.format\\(|(select|insert|update|delete)[^;'\"\\n]*[\"']\\s*\\+\\s*[A-Za-z_]",
        flags: 'i',
        languages: ['python']
      },
      {
        pattern: "(executeQuery|executeUpdate|prepareStatement|createQuery|createNativeQuery|jdbcTemplate\\.\\w+)\\s*\\(\\s*(\"[^\"]*\"\\s*\\+|String\\.format|\"(?:[^\"])*(select|update|delete|insert)[^\"]*\"\\s*\\+)",
        flags: 'i',
        languages: ['java']
      },
      {
        pattern: "(select|insert into|update|delete from)[^;\"'\\n]{0,120}[\"' ]\\+\\s*[A-Za-z_@]|(ExecuteScalar|ExecuteReader|ExecuteNonQuery|FromSqlRaw|FromSqlInterpolated|SqlCommand|OleDbCommand|OdbcCommand)\\s*[\\(<][^;\\n]*(\\$\"|\\+\\s*[A-Za-z_@])",
        flags: 'i',
        languages: ['csharp']
      }
    ],
    remediation: 'Use parameterized queries/prepared statements exclusively; validate identifiers used for table/column names against an allowlist.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-002',
    title: 'Dynamic code execution (eval/new Function/exec)',
    description: 'eval(), new Function(), exec() or equivalent compiles attacker-controlled strings as code — direct remote code execution.',
    owaspCategory: 'A05',
    cwe: 'CWE-95',
    severity: 'Critical',
    confidence: 'Medium',
    languages: ['javascript', 'python'],
    patterns: [
      { pattern: '(?<![\\w.$])eval\\s*\\(', languages: ['javascript', 'python'] },
      { pattern: 'new\\s+Function\\s*\\(', languages: ['javascript'] },
      { pattern: '(?<![\\w.])exec\\s*\\(', languages: ['python'] },
      { pattern: 'setTimeout\\s*\\(\\s*[\'"]|setInterval\\s*\\(\\s*[\'"]', languages: ['javascript'] }
    ],
    remediation: 'Remove eval/exec; replace with safelisted lookups, JSON.parse for data, or a purpose-built expression parser with a strict sandbox.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-003',
    title: 'OS command injection',
    description: 'Shell commands are constructed with interpolated/concatenated values or executed through a shell, letting metacharacters (;, |, &&, $()) break out of the intended command.',
    owaspCategory: 'A05',
    cwe: 'CWE-78',
    severity: 'Critical',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(child_process|cp|execSync|exec|spawn|execFile)\\s*\\(\\s*[`\'"][^`\'"]*[`\'"]?\\s*\\+|\\.exec\\w*\\s*\\([^)]*\\$\\{|shell\\s*:\\s*true', languages: ['javascript'] },
      { pattern: 'os\\.(system|popen)\\s*\\(|subprocess\\.\\w+\\s*\\([^)]*(shell\\s*=\\s*True|f[\'"]|%s|\\+|\\.format\\()', languages: ['python'] },
      { pattern: 'Runtime\\.getRuntime\\(\\)\\.exec\\s*\\([^)]*\\+|ProcessBuilder[^;\\n]*\\+\\s*[A-Za-z_"]|/bin/sh\\s*\",\\s*\"-c', languages: ['java'] },
      { pattern: 'Process\\.Start\\s*\\([^)]*(\\+|\\$\"|string\\.Format)|cmd\\.exe', languages: ['csharp'] }
    ],
    remediation: 'Invoke executables with argument arrays (execFile, subprocess list form, ProcessStartInfo.ArgumentList), never through a shell, and validate every external value.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-004',
    title: 'Cross-site scripting sink (unescaped HTML output)',
    description: 'User-influenced content is written to the DOM/page as raw HTML (innerHTML, dangerouslySetInnerHTML, v-html, Html.Raw, th:utext, |safe) instead of escaped text.',
    owaspCategory: 'A05',
    cwe: 'CWE-79',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: 'dangerouslySetInnerHTML|\\.innerHTML\\s*=|\\.outerHTML\\s*=|document\\.write\\s*\\(|insertAdjacentHTML\\s*\\(', languages: ['javascript'], unless: '(DOMPurify|sanitize|escape)' },
      { pattern: 'v-html', languages: ['javascript'] },
      { pattern: 'render_template_string\\s*\\(\\s*(?!\\s*[\'"]|request\\.|url_for)[A-Za-z_]|Markup\\s*\\(\\s*(f[\'"]|%|\\.format|\\w+\\s*\\+)|\\|\\s*safe', languages: ['python'] },
      { pattern: 'th:utext|getWriter\\(\\)\\.print\\w*\\([^)]*(param|request|input|getUser)', flags: 'i', languages: ['java', 'config'] },
      { pattern: 'Html\\.Raw|\\.WriteUnescaped|Raw\\(\\s*(Model|Request|user)', languages: ['csharp'] }
    ],
    remediation: 'Encode output for the target context (HTML-entity/attribute/JS), sanitize rich text with a library like DOMPurify, and prefer text nodes over HTML sinks.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-005',
    title: 'NoSQL injection: request object used as query',
    description: 'req.body/query/params is passed directly as a database query object; operators like $where/$gt smuggled through JSON change query semantics.',
    owaspCategory: 'A05',
    cwe: 'CWE-89',
    severity: 'High',
    confidence: 'High',
    languages: ['javascript'],
    patterns: [
      { pattern: '\\.(find|findOne|findOneAndUpdate|deleteMany|updateMany|aggregate)\\s*\\(\\s*req\\.(body|query|params)', languages: ['javascript'] }
    ],
    remediation: 'Validate/schemasanitize incoming query objects (express-mongo-sanitize, zod), never spread req.body into queries; cast expected fields to primitives.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-006',
    title: 'LDAP injection',
    description: 'LDAP filters are concatenated from user input, allowing filter boolean smuggling and authentication bypass.',
    owaspCategory: 'A05',
    cwe: 'CWE-90',
    severity: 'Critical',
    confidence: 'Medium',
    languages: ['java', 'csharp', 'python', 'javascript'],
    patterns: [
      { pattern: '"[^"]*(uid|cn|mail|member)=\\*?"\\s*\\+|\\+\\s*"[^"]*\\)(?![^\\n]*\\))', flags: '', languages: ['java'] },
      { pattern: 'ldap3\\s*|search_s\\s*\\([^)]*%|Request\\s*\\([^)]*\\+.*uid', flags: 'i', languages: ['python'] },
      { pattern: '(ldap://|LdapConnection|DirectorySearcher)[^;\\n]*\\+|Filter\\s*=\\s*[^;\\n]*\\+', flags: 'i', languages: ['csharp'] }
    ],
    remediation: 'Escape all filter components (RFC 4515 escaping / ldap_encode) or fetch entries by DN with server-side validation instead of string-built filters.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-007',
    title: 'ORM raw escape hatch with interpolated SQL',
    description: 'Raw SQL is executed through the ORM escape hatch (db.session.execute, knex.raw, sequelize.query, EntityTypeConfiguration) with interpolation.',
    owaspCategory: 'A05',
    cwe: 'CWE-89',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(knex\\.raw|sequelize\\.query|prisma\\.\\$queryRaw|db\\.raw)\\s*\\(\\s*[\'"`][^\'"`]*\\+|knex\\.raw\\s*\\(\\s*`[^`]*\\$\\{', languages: ['javascript'] },
      { pattern: '(text|execution_options)\\s*\\(\\s*f[\'"]|db\\.session\\.execute\\s*\\(\\s*[f\'"]\\s*(select|insert|update|delete)', flags: 'i', languages: ['python'] },
      { pattern: '@Query\\s*\\([^)]*\\+|EntityManager[^;\\n]*createNativeQuery\\s*\\([^)]*\\+', languages: ['java'] },
      { pattern: 'FromSqlRaw\\s*\\(\\s*\\$?\"[^\"]*(\\{|\\+)', languages: ['csharp'] }
    ],
    remediation: 'Bind raw SQL values through parameters (.bind params, ? placeholders, interpolated FormattableString in EF Core), keep raw SQL as the exception reviewed like code.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-008',
    title: 'Response header injection',
    description: 'Header values (Location, Set-Cookie, download names) are taken from request data without stripping CR/LF, enabling response splitting/XSS.',
    owaspCategory: 'A05',
    cwe: 'CWE-113',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(setHeader|res\\.header|writeHead)\\s*\\([^)]*req\\.(body|query|params|headers)', languages: ['javascript'] },
      { pattern: 'response\\.headers\\[?[^\\]]*\\]?:?=\\s*request\\.|make_response\\s*\\([^)]*request\\.', languages: ['python'] },
      { pattern: 'setHeader\\s*\\([^,]*,\\s*[^)]*(param|request|input)', languages: ['java'] },
      { pattern: 'Headers?\\.[Aa]dd\\s*\\([^,]*,\\s*Request\\.|Response\\.Headers\\[[^\\]]*\\]\\s*=\\s*Request\\.', languages: ['csharp'] }
    ],
    remediation: 'Never echo request values into headers; validate against an allowlist and strip CR/LF; use framework redirect helpers for Location.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-009',
    title: 'Open redirect',
    description: 'A redirect target is taken straight from request data, enabling phishing through your trusted domain.',
    owaspCategory: 'A05',
    cwe: 'CWE-601',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(res(ponse)?\\.(redirect|location)|window\\.location\\.href\\s*=|location\\.replace\\()\\s*\\(?[^;\\n]*req\\.(query|params|body|get)', flags: 'i', languages: ['javascript'] },
      { pattern: 'redirect\\s*\\(\\s*request\\.(args|form|json|values)', languages: ['python'] },
      { pattern: 'sendRedirect\\s*\\([^)]*(param|request|input)', languages: ['java'] },
      { pattern: 'Redirect\\s*\\(\\s*(\\$\"[^\"]*\\{|Request\\.(Query|Form))', languages: ['csharp'] }
    ],
    remediation: 'Map redirect targets to opaque keys resolved server-side against an allowlist, or require same-origin relative paths only.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  },
  {
    id: 'A05-010',
    title: 'Template/EL injection into rendering engine',
    description: 'User input is concatenated into a template string before rendering (SSTI/EL injection), enabling code execution inside the template engine.',
    owaspCategory: 'A05',
    cwe: 'CWE-1336',
    severity: 'Critical',
    confidence: 'Medium',
    languages: ['python', 'java', 'javascript'],
    patterns: [
      { pattern: 'render_template_string\\s*\\(\\s*(\\w+\\s*\\+|f[\'"])|Template\\s*\\([^)]*\\+|Environment[^;\\n]*get_template[^;\\n]*\\+', languages: ['python'] },
      { pattern: 'SpelExpressionParser[^;\\n]*parseExpression\\s*\\([^)]*(request|param|userInput)|new\\s+VelocityEngine|Freemarker[^;\\n]*process\\s*\\([^)]*\\+', languages: ['java'] },
      { pattern: 'ejs\\.render\\s*\\([^)]*\\+|\\brender\\s*\\(\\s*`[^`]*\\$\\{[^}]*\\}[^`]*`', languages: ['javascript'] }
    ],
    remediation: 'Render fixed templates with context variables; never build template source from user input; sandbox template engines and disable code-execution directives.',
    references: ['https://owasp.org/Top10/A05_2025-Injection/']
  }
]
