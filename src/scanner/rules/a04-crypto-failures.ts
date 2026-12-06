import type { Rule } from './schema'

/** A04:2025 - Cryptographic Failures */
export const A04_RULES: Rule[] = [
  {
    id: 'A04-001',
    title: 'Weak hash function (MD5/SHA-1) used for security data',
    description: 'MD5 or SHA-1 is used where collision/approximation resistance matters (passwords, tokens, signatures). Both are broken; use SHA-256+ or a password KDF.',
    owaspCategory: 'A04',
    cwe: 'CWE-327',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: "createHash\\s*\\(\\s*['\"](md5|sha1)['\"]|crypto\\.create\\w*h\\s*\\(\\s*['\"](md5|sha1)['\"]", languages: ['javascript'], flags: 'i' },
      { pattern: "(js-)?md5\\s*\\(|require\\s*\\(\\s*[\"']md5[\"']\\s*\\)", languages: ['javascript'] },
      { pattern: 'hashlib\\.(md5|sha1)\\s*\\(', languages: ['python'] },
      { pattern: 'MessageDigest\\.getInstance\\s*\\(\\s*"(MD5|SHA-?1)"', languages: ['java'] },
      { pattern: '(MD5|SHA1)CryptoServiceProvider|MD5\\.Create\\s*\\(|SHA1\\.Create\\s*\\(|HMACSHA1', languages: ['csharp'] }
    ],
    remediation: 'Replace MD5/SHA-1 with SHA-256/SHA-3 for integrity, and bcrypt/scrypt/argon2 for passwords. Treat signatures computed with these hashes as void.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-002',
    title: 'Password stored or compared without a salted KDF',
    description: 'Passwords are handled with fast hashes or plaintext, enabling offline cracking after any database leak.',
    owaspCategory: 'A04',
    cwe: 'CWE-916',
    severity: 'Critical',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: "(hash|digest|md5|sha1|sha256|createHash)[^\\n]*(password|passwd)|(password|passwd)[^\\n]*(md5|sha1)\\s*\\(", flags: 'i', languages: ['javascript', 'python', 'java', 'csharp'], unless: '(bcrypt|argon2|scrypt|pbkdf2|BCrypt|Argon2|SCrypt|Rfc2898|password_hash)' },
      { pattern: '(pwd|passwd|password)[^\\n=]*=\\s*(hashlib\\.md5|hashlib\\.sha1|createHash)', languages: ['python', 'javascript'] }
    ],
    remediation: 'Store passwords only with bcrypt/scrypt/argon2/PBKDF2 with per-user salts and updated cost factors; never encrypt or fast-hash them.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-003',
    title: 'Weak cipher / ECB mode',
    description: 'DES/RC4/Blowfish or ECB block mode is used for encryption. ECB leaks plaintext patterns; legacy ciphers are practically breakable.',
    owaspCategory: 'A04',
    cwe: 'CWE-326',
    severity: 'High',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: "createCipheriv?\\s*\\(\\s*['\"](des|rc[24]|blowfish|aes-\\d+-ecb)['\"]|aes\\d*-(cbc|ecb)", flags: 'i', languages: ['javascript'] },
      { pattern: 'MODE_(ECB|CBC)|modes\\.ECB|ALGORITHMS?\\.AES_?(ECB|CBC)', languages: ['python'] },
      { pattern: 'Cipher\\.getInstance\\s*\\(\\s*"[^"]*(ECB|DES|RC4|Blowfish)', languages: ['java'] },
      { pattern: 'new\\s+(DESCryptoServiceProvider|RC2CryptoServiceProvider)|Mode\\s*=\\s*CipherMode\\.(ECB|CBC)', languages: ['csharp'] }
    ],
    remediation: 'Use AES-256-GCM (or ChaCha20-Poly1305). Never use ECB, DES/RC4, or unauthenticated CBC without a separate MAC.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-004',
    title: 'Hardcoded private key material',
    description: 'A private key block is embedded directly in source. Committed keys are compromised keys — rotate immediately.',
    owaspCategory: 'A04',
    cwe: 'CWE-321',
    severity: 'Critical',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: '-----BEGIN\\s+(RSA\\s+|EC\\s+|DSA\\s+|OPENSSH\\s+|PGP\\s+)?PRIVATE KEY-----' },
      { pattern: "(privateKey|PRIVATE_KEY)\\s*[:=]\\s*[\"']-----BEGIN", flags: 'i' }
    ],
    remediation: 'Load keys from a KMS/HSM or a protected keystore at runtime; add pre-commit secret scanning; rotate any committed key immediately.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-005',
    title: 'High-entropy secret/API token in source',
    description: 'A credential-like token (AWS key, GitHub PAT, generic API key) with high entropy is hard-coded — a classic secret-leak vector once the repository is shared.',
    owaspCategory: 'A04',
    cwe: 'CWE-798',
    severity: 'Critical',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: '(?<secret>AKIA[0-9A-Z]{16})', checkEntropy: false },
      { pattern: '(?<secret>ghp_[A-Za-z0-9]{36})', checkEntropy: false },
      { pattern: "(?<secret>xox[baprs]-[0-9A-Za-z-]{10,})", checkEntropy: false },
      { pattern: "(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?token)\\s*[:=]\\s*['\"](?<secret>[A-Za-z0-9+/=_\\-]{18,})['\"]", flags: 'i', checkEntropy: true },
      { pattern: "(?<secret>[A-Za-z0-9+/]{40,}={0,2})[\"']\\s*[,;]?\\s*(//|$)", checkEntropy: true, unless: '(publicKey|PUBLIC_KEY|certificate|CERT|schema|xmlns)' }
    ],
    remediation: 'Move secrets to environment variables or a secret manager, revoke exposed credentials, and add gitleaks/truffleHog pre-commit hooks.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-006',
    title: 'Hardcoded IV / static initialization vector',
    description: 'A fixed initialization vector destroys semantic security of block ciphers and stream ciphers (identical prefixes, keystream reuse).',
    owaspCategory: 'A04',
    cwe: 'CWE-1204',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: "(iv|initializationVector)\\s*[:=]\\s*(Buffer\\.from\\s*\\(\\s*)?['\"][A-Za-z0-9+/=]{8,}['\"]", flags: 'i', languages: ['javascript', 'csharp'] },
      { pattern: "(iv|initialization_vector)\\s*=\\s*(b|B)?[\"'][A-Za-z0-9+/=]{8,}[\"']", flags: 'i', languages: ['python'] },
      { pattern: 'new IvParameterSpec\\s*\\(\\s*"[^"]{4,}"\\.getBytes|SECRET_IV\\s*=|FIXED_IV', flags: 'i', languages: ['java'] }
    ],
    remediation: 'Generate a fresh random IV per encryption (randomBytes/crypto random) and prepend it to the ciphertext; never reuse a nonce with the same key.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-007',
    title: 'Weak randomness for security values',
    description: 'Math.random(), rand() or seeded Random is used to produce tokens/passwords/salts — the output is predictable to a determined attacker.',
    owaspCategory: 'A04',
    cwe: 'CWE-338',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp'],
    patterns: [
      { pattern: '(Math\\.random\\s*\\(\\s*\\)[^;\\n]*(token|password|secret|salt|nonce|otp|code|key)|(token|password|secret|salt|nonce|otp)[^;\\n]*Math\\.random)', languages: ['javascript'] },
      { pattern: '(random\\.(randint|choice|random|getrandbits)[^\\n]*(token|password|secret|salt|otp)|(token|password|secret|salt|otp)[^\\n]*random\\.(randint|choice|random|getrandbits))', languages: ['python'], unless: 'secrets\\.' },
      { pattern: 'new SecureRandom\\s*\\(\\s*"[^"]*"\\s*,\\s*"[^"]*"\\s*\\)|new Random\\s*\\(\\s*-?\\d+\\s*\\)[^;\\n]*(token|otp|salt|password|key|Token)', languages: ['java'] },
      { pattern: 'new Random\\s*\\(\\s*\\d+\\s*\\)|RandomNumberGenerator\\.(Create\\s*\\(\\s*"[^"]+"\\s*\\))', languages: ['csharp'] }
    ],
    remediation: 'Use CSPRNGs only: crypto.randomBytes/webcrypto.getRandomValues, Python secrets, java SecureRandom, RNGCryptoServiceProvider.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-008',
    title: 'TLS certificate validation disabled',
    description: 'Certificate verification is switched off (rejectUnauthorized false, verify=False, trust-all managers), enabling trivial man-in-the-middle interception of sensitive traffic.',
    owaspCategory: 'A04',
    cwe: 'CWE-295',
    severity: 'Critical',
    confidence: 'High',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: 'rejectUnauthorized\\s*[:=]\\s*false|strictSSL\\s*[:=]\\s*false|ca\\s*:\\s*(undefined|false|null)', languages: ['javascript'] },
      { pattern: 'verify\\s*=\\s*False|CERT_NONE|ssl\\._create_unverified', languages: ['python'] },
      { pattern: 'ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy|NoopHostnameVerifier|X509TrustManager\\w*\\s*\\([^)]*\\)\\s*\\{[^}]*\\}', languages: ['java'] },
      { pattern: 'ServerCertificateValidationCallback\\s*(\\+?=)?[^;\\n]*=>\\s*true|CertificateValidationCallback[^;\\n]*=>\\s*true', languages: ['csharp'] },
      { pattern: '(ssl_verify|ssl-verify|check_ssl)\\s*[=:]\\s*(false|0|off|no)|--insecure|VERIFY=\\s*OFF', flags: 'i', languages: ['config'] }
    ],
    remediation: 'Keep verification ON and fix the real cause (proper CA chain, SNI, pinned internal root). Never ship trust-all contexts outside isolated local debugging.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-009',
    title: 'Credentials or data sent over plaintext HTTP',
    description: 'Login/token/API/payment endpoints are addressed over http:// — network path sees credentials and session data in the clear.',
    owaspCategory: 'A04',
    cwe: 'CWE-319',
    severity: 'High',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: "['\"]http://(?!localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|\\[::1\\]|example\\.)[^'\"\\s]+/(login|token|oauth|auth|api|pay|password|reset|verify|checkout)", flags: 'i' },
      { pattern: "['\"]http://(?!localhost|127\\.0\\.0\\.0|0\\.0\\.0\\.0|\\[::1\\]|example\\.)[^'\"\\s]+/[^'\"\\s]*(admin|internal)", flags: 'i' }
    ],
    remediation: 'Use HTTPS for every authentication/data endpoint, enable HSTS, and redirect+preload away from http://.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  },
  {
    id: 'A04-010',
    title: 'Static/hardcoded symmetric key',
    description: 'An encryption key literal appears in code or config; anyone with repository read access can decrypt captured ciphertext.',
    owaspCategory: 'A04',
    cwe: 'CWE-321',
    severity: 'Critical',
    confidence: 'Medium',
    languages: ['javascript', 'python', 'java', 'csharp', 'config'],
    patterns: [
      { pattern: "(secret_?key|symmetric_?key|encryption_?key|aes_?key|hmac_?key|SECRET_KEY)\\s*[:=]\\s*['\"][^'\"]{8,}['\"]", flags: 'i', checkEntropy: false, unless: '(os\\.environ|process\\.env|getenv|Environment\\.Get|config\\[|settings\\.|@Value|SecretManager|kms)' }
    ],
    remediation: 'Fetch symmetric keys from a KMS/vault at runtime, rotate exposed keys, and keep derived keys out of version control.',
    references: ['https://owasp.org/Top10/A04_2025-Cryptographic_Failures/']
  }
]
