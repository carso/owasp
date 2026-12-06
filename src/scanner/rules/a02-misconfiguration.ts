import type { Rule } from './schema'

/** A02:2025 - Security Misconfiguration */
export const A02_RULES: Rule[] = [
  {
    id: 'A02-001',
    title: 'Permissive CORS policy (origin wildcard)',
    description: 'CORS is configured to allow any origin. Combined with credentials or token-in-query patterns this exposes authenticated data to every website.',
    owaspCategory: 'A02',
    cwe: 'CWE-942',
    severity: 'High',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: "['\"]Access-Control-Allow-Origin['\"]\\s*,\\s*['\"]\\*['\"]", languages: ['javascript'] },
      { pattern: "origin\\s*:\\s*['\"`]\\*['\"`]|cors\\s*\\(\\s*\\)", languages: ['javascript'] },
      { pattern: "allow_origins\\s*=\\s*\\[\\s*[\"'][^\"']*\\*", languages: ['python'] },
      { pattern: 'CORS_ALLOW_ALL_ORIGINS\\s*=\\s*True|ALLOW_ALL_ORIGINS', flags: 'i', languages: ['python', 'config'] },
      { pattern: "allowedOriginPatterns\\s*\\(\\s*\\\"\\*\\\"|setAllowCredentials\\s*\\(\\s*true", languages: ['java'] },
      { pattern: 'AllowAnyOrigin|WithOrigins\\s*\\(\\s*\\\"\\*\\\"', languages: ['csharp'] },
      { pattern: 'Access-Control-Allow-Origin:\\s*\\*', languages: ['config'] }
    ],
    remediation: 'Enumerate trusted origins explicitly. Never pair "*" with credentials; make CORS a deliberate allowlist maintained alongside the threat model.',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  },
  {
    id: 'A02-002',
    title: 'Debug mode enabled',
    description: 'The application (or a framework debug surface such as the Django debug page or the Spring devtools console) runs with debugging on, leaking source, config and stack traces.',
    owaspCategory: 'A02',
    cwe: 'CWE-489',
    severity: 'High',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: '(DEBUG|FLASK_DEBUG)\\s*[=:]\\s*(True|true|1|on|yes)', flags: 'i', languages: ['python', 'config'], unless: '(getenv|environ|config\\.get|os\\.env|settings\\.)' },
      { pattern: 'app\\.set\\s*\\(\\s*[\'"]debug[\'"]\\s*,\\s*true', flags: 'i', languages: ['javascript'] },
      { pattern: 'debug\\s*[=:]\\s*true\\s*[,\\)]', flags: 'i', languages: ['javascript', 'python'] },
      { pattern: 'app\\.run\\s*\\([^)]*debug\\s*=\\s*True', languages: ['python'] },
      { pattern: '<compilation[^>]*debug\\s*=\\s*[\'"]true[\'"]', flags: 'i', languages: ['config'] },
      { pattern: '"environment"\\s*:\\s*"Development"|ASPNETCORE_ENVIRONMENT\\s*=\\s*Development', flags: 'i', languages: ['config'] },
      { pattern: 'spring\\.devtools|devtools\\.restart\\.enabled\\s*=\\s*true', flags: 'i', languages: ['config', 'java'] }
    ],
    remediation: 'Default debug/development flags to OFF in every deployed environment; read them from environment-specific configuration, never hard-code them.',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  },
  {
    id: 'A02-003',
    title: 'Actuator / management endpoints exposed',
    description: 'Spring Boot actuator or similar management endpoints are exposed without authentication, leaking env, heapdump, metrics and config secrets.',
    owaspCategory: 'A02',
    cwe: 'CWE-200',
    severity: 'High',
    confidence: 'High',
    languages: ['config', 'java'],
    patterns: [
      { pattern: 'management\\.(endpoints|endpoint)[^\\n]*\\*', languages: ['config'] },
      { pattern: "exposure:[\\s\\S]{0,40}include:[\\s\\S]{0,10}[\"']?\\*", languages: ['config'] },
      { pattern: "include\\s*[:=]\\s*[\"']?\\*", languages: ['config'], unless: '(health|info|prometheus)' }
    ],
    remediation: 'Expose only /actuator/health and /info, bind management ports to localhost/private networks and require authentication on all endpoints.',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  },
  {
    id: 'A02-004',
    title: 'Container runs as root / unpinned base image',
    description: 'Dockerfile installs as root or FROM an unpinned/:latest tag — a compromised or changed upstream image silently ships to production with maximum container privileges.',
    owaspCategory: 'A02',
    cwe: 'CWE-250',
    severity: 'Medium',
    confidence: 'High',
    languages: ['config'],
    patterns: [
      { pattern: '^USER\\s+root', flags: 'im' },
      { pattern: '^FROM\\s+[^\\s]+:latest', flags: 'im' },
      { pattern: '--privileged', languages: ['config'] }
    ],
    remediation: 'Create a non-root USER in the image, pin base images by digest, and drop container privileges (no --privileged, readOnlyRootFilesystem).',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  },
  {
    id: 'A02-005',
    title: 'Default / well-known credentials in configuration',
    description: 'Configuration files embed default or guessable credentials (admin/admin, root with empty password, default database SA passwords).',
    owaspCategory: 'A02',
    cwe: 'CWE-1392',
    severity: 'Critical',
    confidence: 'High',
    languages: ['config', 'javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: "(password|passwd|pwd|user-id|UserId)\\s*[=:]\\s*[\"']?(admin|root|sa|123456|password|test|oracle|postgres)[\"']?\\s*($|[;',\\s])", flags: 'i', languages: ['config', 'javascript', 'java', 'csharp'] },
      { pattern: "(username|user)\\s*[=:]\\s*[\"']admin[\"']\\s*[,;\\)]?[^\\n]*password", flags: 'i', languages: ['config'] },
      { pattern: 'django-insecure-', languages: ['python', 'config'] }
    ],
    remediation: 'Rotate all default credentials before deployment; source secrets from a vault/environment and fail startup when defaults are still present.',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  },
  {
    id: 'A02-006',
    title: 'Cookie set without Secure/HttpOnly/SameSite',
    description: 'Session or auth cookies are emitted without the Secure (and often HttpOnly/SameSite) attributes, allowing interception over plaintext HTTP and script access.',
    owaspCategory: 'A02',
    cwe: 'CWE-614',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: 'res\\.cookie\\s*\\(', languages: ['javascript'], unless: 'secure\\s*:\\s*true' },
      { pattern: 'set_cookie\\s*\\(', languages: ['python'], unless: 'secure\\s*=\\s*True' },
      { pattern: 'new Cookie\\s*\\(', languages: ['java'], unless: 'setSecure\\s*\\(\\s*true' },
      { pattern: 'Cookies\\.(Append|Set)\\s*\\(', languages: ['csharp'], unless: 'Secure\\s*=\\s*true' },
      { pattern: "Set-Cookie[^\\n\\r]*(?!;\\s*Secure)[\"']\\s*[+,\\)]\\s*req\\.", flags: 'i', languages: ['javascript', 'python'] }
    ],
    remediation: 'Set Secure, HttpOnly and SameSite=Lax/Strict on every session-bearing cookie; enforce HTTPS with HSTS so Secure cannot be stripped.',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  },
  {
    id: 'A02-007',
    title: 'Trust-proxy enabled indiscriminately',
    description: 'Express trust proxy is set to true (or ASP.NET ForWARDED headers trusted unconditionally), letting clients spoof remote address and break IP-based access controls and rate limits.',
    owaspCategory: 'A02',
    cwe: 'CWE-290',
    severity: 'Medium',
    confidence: 'High',
    languages: ['javascript', 'csharp', 'config'],
    patterns: [
      { pattern: "app\\.set\\s*\\(\\s*[\"']trust proxy[\"']\\s*,\\s*true", languages: ['javascript'] },
      { pattern: 'UseForwardedHeaders\\s*\\(\\s*\\)|ForwardedHeaders\\s*\\.\\s*All', languages: ['csharp'] }
    ],
    remediation: 'Trust only the known count/hops of your own reverse proxies; never trust X-Forwarded-For from the open internet.',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  },
  {
    id: 'A02-008',
    title: 'Kubernetes/container running with elevated privileges',
    description: 'Pod or container security context allows privilege escalation, root user (runAsUser 0) or privileged mode — lateral movement from a container breakout becomes trivial.',
    owaspCategory: 'A02',
    cwe: 'CWE-1610',
    severity: 'High',
    confidence: 'High',
    languages: ['config'],
    patterns: [
      { pattern: 'privileged\\s*:\\s*true', languages: ['config'] },
      { pattern: 'runAsUser\\s*:\\s*0', languages: ['config'] },
      { pattern: 'allowPrivilegeEscalation\\s*:\\s*true', languages: ['config'] },
      { pattern: 'capabilities:[\\s\\S]{0,40}add:[\\s\\S]{0,40}SYS_ADMIN', languages: ['config'] }
    ],
    remediation: 'Set runAsNonRoot: true, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false and drop all capabilities; add back only what is proven necessary.',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  },
  {
    id: 'A02-009',
    title: 'Secret supplied as Docker build ENV',
    description: 'ENV/ARG tokens (API keys, passwords) are baked into the image layer history and are readable by anyone with pull access.',
    owaspCategory: 'A02',
    cwe: 'CWE-552',
    severity: 'High',
    confidence: 'High',
    languages: ['config'],
    patterns: [
      { pattern: '^(ENV|ARG)\\s+\\w*(TOKEN|KEY|SECRET|PASSWORD|PASSWD)\\w*\\s*=', flags: 'im' }
    ],
    remediation: 'Use BuildKit --secret mounts or runtime environment injection; never place secrets in ENV/ARG layers of the image.',
    references: ['https://owasp.org/Top10/A02_2025-Security_Misconfiguration/']
  }
]
