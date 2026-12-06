import { describe, expect, it } from 'vitest'
import { scanManifestFile, ADVISORIES } from '@scanner/rules/supplyChain'
import type { ScanTarget } from '@scanner/ruleEngine'
import type { LanguageKey } from '@shared/types'

function target(fileName: string, content: string): ScanTarget {
  return {
    absolutePath: '/virtual/' + fileName,
    relativePath: fileName,
    fileName,
    language: 'config' as LanguageKey,
    content
  }
}

const makeId = (ruleId: string, line: number) => `${ruleId}@${line}`

describe('supply chain manifest analysis', () => {
  it('flags known-vulnerable npm packages', () => {
    const pkg = JSON.stringify(
      { dependencies: { lodash: '4.17.4', jsonwebtoken: '8.5.1', express: '^4.18.2' } },
      null,
      2
    )
    const findings = scanManifestFile(target('package.json', pkg), makeId)
    const rules = findings.map((f) => f.ruleId)
    expect(rules.some((r) => r.includes('CVE-2021-23337'))).toBe(true) // lodash
    expect(rules.some((r) => r.includes('CVE-2022-23529'))).toBe(true) // jsonwebtoken
    expect(findings.every((f) => f.owaspCategory === 'A03')).toBe(true)
  })

  it('does not flag packages at or above the fixed version', () => {
    const pkg = JSON.stringify({ dependencies: { lodash: '4.17.21', jquery: '^3.7.1' } }, null, 2)
    expect(scanManifestFile(target('package.json', pkg), makeId)).toHaveLength(0)
  })

  it('flags vulnerable pypi requirements and skips comments', () => {
    const reqs = '# pinned for demo\nDjango==2.2.0\nPyYAML==5.4.1\ndjango-mask==9.9.9\n'
    const findings = scanManifestFile(target('requirements.txt', reqs), makeId)
    expect(findings.length).toBeGreaterThanOrEqual(2)
    expect(findings.map((f) => f.ruleId).join()).toContain('CVE-2023-36053')
    expect(findings.map((f) => f.ruleId).join()).toContain('CVE-2020-14343')
  })

  it('flags vulnerable maven artifacts from pom.xml', () => {
    const pom = `<project><dependencies>
      <dependency><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
      <dependency><artifactId>commons-collections</artifactId><version>3.2.1</version></dependency>
    </dependencies></project>`
    const rules = scanManifestFile(target('pom.xml', pom), makeId).map((f) => f.ruleId)
    expect(rules.join()).toContain('CVE-2021-44228')
    expect(rules.join()).toContain('CVE-2015-6420')
  })

  it('flags vulnerable nuget PackageReference entries', () => {
    const csproj = `<Project><ItemGroup>
      <PackageReference Include="Newtonsoft.Json" Version="12.0.3" />
    </ItemGroup></Project>`
    const rules = scanManifestFile(target('Legacy.csproj', csproj), makeId).map((f) => f.ruleId)
    expect(rules.join()).toContain('CVE-2024-21907')
  })

  it('flags vulnerable packages in packages.config too', () => {
    const cfg = `<?xml version="1.0"?><packages>
      <package id="SharpCompress" version="0.33.0" />
    </packages>`
    const rules = scanManifestFile(target('packages.config', cfg), makeId).map((f) => f.ruleId)
    expect(rules.join()).toContain('CVE-2023-41054')
  })

  it('ignores non-manifest files and reports line numbers near the declaration', () => {
    expect(scanManifestFile(target('readme.xml', '<a>lodash 1.0.0</a>'), makeId)).toHaveLength(0)
    const pkg = JSON.stringify({ dependencies: { minimist: '1.2.5' } }, null, 2)
    const f = scanManifestFile(target('package.json', pkg), makeId)[0]
    expect(f.line).toBeGreaterThanOrEqual(1)
    expect(f.line).toBeLessThanOrEqual(pkg.split('\n').length)
  })

  it('advisory list is well-formed', () => {
    for (const a of ADVISORIES) {
      expect(a.cve).toMatch(/^CVE-\d{4}-\d{4,}$/)
      expect(['npm', 'pypi', 'maven', 'nuget']).toContain(a.ecosystem)
      expect(a.severity).toMatch(/^(Critical|High|Medium|Low)$/)
    }
  })
})
