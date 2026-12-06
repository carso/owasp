# OWASP Top 10 (2025) Security Scanner

A lightweight, evidence-driven static application security testing (SAST) tool that scans source code against the **OWASP Top 10:2025** security categories.

Built for developers, application security engineers and software architects who need to identify potential security vulnerabilities, review findings and improve application security throughout the software development lifecycle.

The scanner is available as a desktop application, command-line interface (CLI), and Docker container.

## Features

### Static security analysis

- Scan source code against OWASP Top 10:2025 categories.
- Identify potential security vulnerabilities using static analysis rules.
- Detect known-vulnerable dependencies.
- Map findings to Common Weakness Enumeration (CWE) identifiers.
- Display source file, line number and relevant code snippets.
- Provide finding severity and confidence information.
- Include remediation guidance for identified findings.

### Interactive desktop application

- Security findings dashboard.
- Severity-based classification: Critical, High, Medium and Low.
- OWASP category coverage.
- Sortable and filterable findings table.
- Detailed finding inspection.
- Source-code evidence and remediation recommendations.
- Export security reports.

### Multiple execution modes

| Mode | Description |
|---|---|
| Desktop | Electron-based graphical application |
| CLI | Headless command-line scanning |
| Docker | Containerised scanning |
| Web | Browser-based development and preview |

### Report formats

- JSON – Machine-readable security findings.
- CSV – Spreadsheet-friendly reporting.
- HTML – Human-readable security reports.

## Technology Stack

| Component | Technology |
|---|---|
| Desktop framework | Electron 33 |
| Frontend | React 18 |
| Language | TypeScript 5 |
| Build tooling | Electron Vite |
| Web bundler | Vite |
| CLI bundler | esbuild |
| Testing | Vitest |
| Runtime | Node.js 20+ |
| Containerisation | Docker |

## Supported Languages

The current CLI configuration includes the following language groups:

- JavaScript
- Python
- Java
- C#
- Configuration files

## Getting Started

### Prerequisites

Install the following tools:

- Node.js 20 or later
- npm
- Git

For Docker execution, Docker Desktop or a compatible Docker Engine is required.

### 1. Clone the repository

```bash
git clone https://github.com/carso/owasp.git
cd owasp
```

### 2. Install dependencies

```bash
npm ci
```

### 3. Run the desktop application

```bash
npm run dev
```

This starts the Electron development environment.

### 4. Run the browser version

```bash
npm run dev:web
```

Open the development URL:

```text
http://localhost:5173
```

### 5. Build the application

```bash
npm run build
```

Build the browser version:

```bash
npm run build:web
```

Build the Windows desktop distribution:

```bash
npm run dist
```

## Command-Line Usage

The CLI allows you to scan a source-code repository without launching the desktop application.

### Build the CLI

```bash
npm run cli:build
```

### Basic scan

```bash
node dist-cli/cli.js ./my-project
```

### Generate reports

```bash
node dist-cli/cli.js ./my-project --out ./scan-reports
```

By default, this generates:

```text
scan-reports/
├── my-project.json
├── my-project.csv
└── my-project.html
```

### Specify report format

```bash
node dist-cli/cli.js ./my-project --format json
```

Multiple formats:

```bash
node dist-cli/cli.js ./my-project --format json,csv,html
```

### Filter by severity

```bash
node dist-cli/cli.js ./my-project --min-severity High
```

Available severity levels:

- Critical
- High
- Medium
- Low

### Specify programming languages

```bash
node dist-cli/cli.js ./my-project --languages javascript,python,csharp
```

### Configure CI/CD failure threshold

```bash
node dist-cli/cli.js ./my-project --fail-on High
```

The CLI returns exit code `1` if findings meet or exceed the configured severity threshold.

### Additional options

| Option | Description |
|---|---|
| `--format` | Output format: json, csv, html or all |
| `--out` | Output directory |
| `--languages` | Programming languages to scan |
| `--min-severity` | Minimum finding severity |
| `--fail-on` | CI/CD failure threshold |
| `--include-hidden` | Include hidden files and directories |
| `--follow-symlinks` | Follow symbolic links |
| `--max-file-bytes` | Maximum file size to scan |
| `--quiet` | Suppress progress output |
| `--help` | Display CLI help |

## Docker Usage

Docker provides an isolated environment for scanning source repositories.

### Build the Docker image

```bash
docker build -t owasp-top10-scanner:local .
```

### Run a scan

Linux/macOS:

```bash
docker run --rm \
  -v "$(pwd):/scan:ro" \
  owasp-top10-scanner:local
```

Windows PowerShell:

```powershell
docker run --rm `
  -v "${PWD}:/scan:ro" `
  owasp-top10-scanner:local
```

### Export reports

Linux/macOS:

```bash
docker run --rm \
  -v "$(pwd):/scan:ro" \
  -v "$(pwd)/scan-reports:/reports" \
  owasp-top10-scanner:local \
  --out /reports
```

Windows PowerShell:

```powershell
docker run --rm `
  -v "${PWD}:/scan:ro" `
  -v "${PWD}/scan-reports:/reports" `
  owasp-top10-scanner:local `
  --out /reports
```

## Testing

Run the automated test suite:

```bash
npm test
```

Run tests in watch mode:

```bash
npm run test:watch
```

Run TypeScript type checking:

```bash
npm run typecheck
```

## Project Structure

```text
owasp/
├── electron/
│   ├── main.ts
│   ├── preload.ts
│   └── ipc/
│       └── exporter.ts
│
├── src/
│   ├── scanner/
│   │   └── Security scanning engine
│   ├── shared/
│   │   └── Shared types and configuration
│   ├── renderer/
│   │   └── React user interface
│   └── cli.ts
│
├── samples/
│   └── vulnerable-app/
│
├── tests/
│   └── Automated tests
│
├── .github/
│   └── workflows/
│
├── Dockerfile
├── DESIGN.md
├── PRODUCT.md
├── package.json
└── README.md
```

## Security Philosophy

This project follows several important principles:

**1. Evidence over scores**

Every finding should provide verifiable evidence, including its file path, line number, code snippet, rule identifier and CWE reference.

**2. Transparency over false confidence**

Static analysis is heuristic. Findings should be reviewed by a developer or security engineer before being treated as confirmed vulnerabilities.

**3. Actionable remediation**

The objective is not simply to identify potential security issues, but to help developers understand and remediate them.

**4. Human verification**

The scanner assists security reviews; it does not replace penetration testing, manual code reviews or comprehensive security assessments.

## OWASP Top 10:2025

The scanner targets the OWASP Top 10:2025 application security awareness categories.

Official reference:

https://owasp.org/Top10/2025/

## Limitations

- Static analysis cannot identify every security vulnerability.
- Heuristic rules may produce false positives and false negatives.
- Runtime vulnerabilities may require dynamic testing.
- Findings should be manually verified before remediation decisions.
- A clean scan does not guarantee that an application is secure.

This tool should be used as one component of a broader application security programme.

## License

This project is licensed under the Apache License 2.0.

See [LICENSE](LICENSE) for details.

## Author

**Carso Leong**

GitHub: https://github.com/carso

Repository: https://github.com/carso/owasp

---

*Built to make application security analysis more accessible, transparent and actionable.*
