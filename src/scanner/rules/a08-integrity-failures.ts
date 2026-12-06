import type { Rule } from './schema'

/** A08:2025 - Software or Data Integrity Failures */
export const A08_RULES: Rule[] = [
  {
    id: 'A08-001',
    title: 'Unsafe deserialization of untrusted data',
    description: 'pickle/ObjectInputStream/BinaryFormatter/TypeNameHandling-style deserialization rebuilds live objects from untrusted bytes — remote code execution with a crafted payload.',
    owaspCategory: 'A08',
    cwe: 'CWE-502',
    severity: 'Critical',
    confidence: 'High',
    languages: ['python', 'java', 'csharp', 'javascript'],
    patterns: [
      { pattern: '(pickle|cPickle|dill|shelve)\\.(loads|load)\\s*\\(', languages: ['python'] },
      { pattern: 'yaml\\.load\\s*\\((?![^\\n]*(SafeLoader|safe_load))', languages: ['python'] },
      { pattern: 'new ObjectInputStream\\s*\\(|\\.readObject\\s*\\(|readUnshared\\s*\\(', languages: ['java'] },
      { pattern: 'new\\s+BinaryFormatter\\s*\\(|\\.Deserialize\\s*\\(\\s*[^)]*[Ss]tream|LosFormatter', languages: ['csharp'] },
      { pattern: 'TypeNameHandling\\.(Auto|All)', languages: ['csharp'] },
      { pattern: 'marshal\\.loads\\s*\\(|json\\.loads\\s*\\([^)]*\\)\\s*;?[^\\n]*pickle', languages: ['python'] }
    ],
    remediation: 'Deserialize only data formats (JSON) with strict schemas, or sign/verify payloads first. Replace object-stream formats with allowlisted, data-only encoders.',
    references: ['https://owasp.org/Top10/A08_2025-Software_or_Data_Integrity_Failures/']
  },
  {
    id: 'A08-002',
    title: 'Unsigned remote script executed after download',
    description: 'Code is downloaded and executed with no signature/checksum verification — a compromised CDN or registry becomes arbitrary code execution.',
    owaspCategory: 'A08',
    cwe: 'CWE-494',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: '(urllib|urlretrieve|requests\\.get)[^;\\n]*(exec|eval\\s*\\()|(wget|curl)[^;\\n]*\\|\\s*(ba)?sh', flags: 'i' },
      { pattern: 'DownloadFile[^;\\n]*(Assembly\\.Load|Process\\.Start)|Invoke-WebRequest[^;\\n]*\\|\\s*iex', flags: 'i', languages: ['csharp', 'config'] },
      { pattern: 'download_url[^;\\n]*\\)\\s*[^;\\n]*exec|pip install (?!.*--hash)', flags: 'i', languages: ['python', 'config'] },
      { pattern: '--allow-unsigned|--no-verify|--no-check-certificate', languages: ['config'] }
    ],
    remediation: 'Verify signatures/checksums (cosign, minisign, SHA-256 pinning, pip --hashes) before executing or installing downloaded artifacts.',
    references: ['https://owasp.org/Top10/A08_2025-Software_or_Data_Integrity_Failures/']
  },
  {
    id: 'A08-003',
    title: 'Third-party script loaded without Subresource Integrity',
    description: 'A <script src=...> from a CDN lacks an integrity attribute — a CDN compromise silently injects code into every page.',
    owaspCategory: 'A08',
    cwe: 'CWE-829',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['javascript', 'config'],
    patterns: [
      { pattern: '<script[^>]*src=[\\x27\\x22]https?://[^\\x27\\x22]+[\\x27\\x22](?![^>]*integrity)[^>]*>', flags: 'i' },
      { pattern: '<link[^>]*href=[\\x27\\x22]https?://[^\\x27\\x22]+\\.css[\\x27\\x22](?![^>]*integrity)', flags: 'i' }
    ],
    remediation: 'Add crossorigin="anonymous" + integrity SRI hashes for all CDN assets, or vendor them into the build with hash pinning.',
    references: ['https://owasp.org/Top10/A08_2025-Software_or_Data_Integrity_Failures/']
  },
  {
    id: 'A08-004',
    title: 'Trusting CI/CD pipeline inputs without verification',
    description: 'Pipeline configuration references mutable tags, pull_request_target with write access, or unreviewed container bases — CI itself becomes the attack surface.',
    owaspCategory: 'A08',
    cwe: 'CWE-1058',
    severity: 'Medium',
    confidence: 'Medium',
    languages: ['config'],
    patterns: [
      { pattern: 'on:\\s*\\r?\\n[^\\S\\n]*pull_request_target', flags: 'm' },
      { pattern: 'image:\\s*[^\\s]+:latest' },
      { pattern: 'permissions:\\s*\\r?\\n[^\\S\\n]*contents:\\s*write', flags: 'm' }
    ],
    remediation: 'Pin container images by digest, restrict pull_request_target to trusted labels, and grant least-privilege GITHUB_TOKEN permissions per workflow.',
    references: ['https://owasp.org/Top10/A08_2025-Software_or_Data_Integrity_Failures/']
  },
  {
    id: 'A08-005',
    title: 'Plugin/extension loaded from untrusted path',
    description: 'Assemblies, classes or modules are loaded dynamically from paths or names that can be influenced externally (AppDomain plugin dirs, importlib on user paths, dynamic requires).',
    owaspCategory: 'A08',
    cwe: 'CWE-94',
    severity: 'High',
    confidence: 'Low',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: 'Assembly\\.Load(From|File)?\\s*\\([^)]*(Path|path|dir|request|input)|Plugin\\w*\\s*[:=]\\s*[^;\\n]*(Request|user)', flags: 'i', languages: ['csharp'] },
      { pattern: 'importlib\\.(import_module|reload)\\s*\\(\\s*(?!\\x27)[A-Za-z_][^)]*(request|user|param|input)', flags: 'i', languages: ['python'] },
      { pattern: 'Class\\.forName\\s*\\(\\s*(?!\\x22)[a-zA-Z_]\\w*(name|className|param|request)', languages: ['java'] },
      { pattern: 'require\\s*\\(\\s*(?!\\x27|\\x22|\\x60)[a-zA-Z_$][\\w$]*\\s*\\)(?!\\s*//)', languages: ['javascript'], unless: '(\\x27|\\x22|\\x60)' }
    ],
    remediation: 'Resolve plugin names against a server-side allowlist of known modules with pinned paths; reject anything not pre-registered.',
    references: ['https://owasp.org/Top10/A08_2025-Software_or_Data_Integrity_Failures/']
  }
]
