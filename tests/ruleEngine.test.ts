import { describe, expect, it } from 'vitest'
import { maskComments, scanContent, type ScanTarget } from '@scanner/ruleEngine'
import { LINE_RULES } from '@scanner/rules'
import type { LanguageKey } from '@shared/types'
import type { Rule } from '@scanner/rules/schema'

function target(content: string, language: LanguageKey = 'javascript'): ScanTarget {
  return {
    absolutePath: '/virtual/test.' + language,
    relativePath: 'test.' + language,
    fileName: 'test.' + language,
    language,
    content
  }
}

const makeId = (ruleId: string, line: number) => `${ruleId}@${line}`

/** Single-rule helper: run one rule against content. */
function runRule(rule: Rule, content: string, language: LanguageKey = 'javascript') {
  return scanContent(target(content, language), [rule], makeId)
}

const SAMPLE_RULE: Rule = {
  id: 'TEST-001',
  title: 'eval usage',
  description: 'eval on untrusted input',
  owaspCategory: 'A05',
  cwe: 'CWE-95',
  severity: 'High',
  confidence: 'High',
  languages: ['javascript'],
  patterns: [{ pattern: '(?<![\\w.$])eval\\s*\\(' }],
  remediation: 'Remove eval'
}

describe('maskComments (false-positive suppression)', () => {
  it('blanks // line comments but keeps length and newlines', () => {
    const src = "const x = 1 // eval('dangerous')\nconst y = 2"
    const masked = maskComments(src, 'javascript')
    expect(masked).toHaveLength(src.length)
    expect(masked).not.toContain('eval')
    expect(masked).toContain('const y = 2')
    expect(masked.split('\n')).toHaveLength(src.split('\n').length)
  })

  it('blanks /* block */ comments including multi-line', () => {
    const src = 'a()\n/* eval(1)\neval(2) */\nb()'
    const masked = maskComments(src, 'javascript')
    expect(masked).not.toContain('eval')
    expect(masked).toContain('a()')
    expect(masked).toContain('b()')
  })

  it('does NOT mask code inside strings', () => {
    const src = "const sql = 'SELECT * FROM users WHERE x = //not a comment'"
    const masked = maskComments(src, 'javascript')
    expect(masked).toContain('not a comment')
  })

  it('masks # comments for python and config but not for javascript', () => {
    expect(maskComments("eval(1) # note", 'python')).not.toContain('note')
    expect(maskComments("a = '#frag'", 'config')).toContain('frag') // inside a string, kept
    expect(maskComments("url = 'x' # trailing", 'config')).not.toContain('trailing')
    expect(maskComments("// eval stays visible in python", 'python')).toContain('eval')
  })

  it('masks -- comments for config only', () => {
    expect(maskComments('setting = 1 -- eval(', 'config')).not.toContain('eval')
    expect(maskComments('x = a - -1', 'javascript')).toContain('-1')
  })

  it('masks XML comments for config files', () => {
    const src = '<a><!-- eval( attack ) --></a>'
    expect(maskComments(src, 'config')).not.toContain('attack')
  })
})

describe('scanContent', () => {
  it('reports a finding with file, line, snippet and rule metadata', () => {
    const findings = runRule(SAMPLE_RULE, 'const a = 1\nconst r = eval(req.body.x)\n')
    expect(findings).toHaveLength(1)
    const f = findings[0]
    expect(f.ruleId).toBe('TEST-001')
    expect(f.owaspCategory).toBe('A05')
    expect(f.severity).toBe('High')
    expect(f.cwe).toBe('CWE-95')
    expect(f.line).toBe(2)
    expect(f.snippet).toContain('eval')
    expect(f.remediation).toBe('Remove eval')
    expect(f.id).toBe('TEST-001@2')
  })

  it('does not report vulnerable code that only exists in comments', () => {
    const findings = runRule(SAMPLE_RULE, "// eval(userInput)\n/* eval(x) */\nconsole.log('ok')\n")
    expect(findings).toHaveLength(0)
  })

  it('skips rules whose languages do not include the target language', () => {
    expect(scanContent(target('eval(x)', 'python'), [SAMPLE_RULE], makeId)).toHaveLength(0)
  })

  it('honours per-pattern languages', () => {
    const rule: Rule = {
      ...SAMPLE_RULE,
      languages: ['javascript', 'java'],
      patterns: [{ pattern: 'eval\\s*\\(', languages: ['java'] }]
    }
    expect(scanContent(target('eval(x)', 'javascript'), [rule], makeId)).toHaveLength(0)
    expect(scanContent(target('eval(x)', 'java'), [rule], makeId)).toHaveLength(1)
  })

  it('suppresses matches on lines containing the `unless` mitigation', () => {
    const rule: Rule = {
      ...SAMPLE_RULE,
      patterns: [{ pattern: 'eval\\s*\\(', unless: 'trustedSanitizer' }]
    }
    expect(runRule(rule, 'eval(x)')).toHaveLength(1)
    expect(runRule(rule, 'eval(trustedSanitizer(x))')).toHaveLength(0)
  })

  it('drops the whole rule when the file contains an excludePattern mitigation', () => {
    const rule: Rule = { ...SAMPLE_RULE, excludePatterns: ['express-rate-limit'] }
    expect(runRule(rule, "eval(x)\nconst rl = require('express-rate-limit')\n")).toHaveLength(0)
    expect(runRule(rule, 'eval(x)\nconst y = 2\n')).toHaveLength(1)
  })

  it('ignore-file mitigations inside comments do not suppress the rule', () => {
    const rule: Rule = { ...SAMPLE_RULE, excludePatterns: ['express-rate-limit'] }
    // mitigation only present in a comment -> masked -> rule stays active
    expect(runRule(rule, "// TODO add express-rate-limit\neval(x)\n")).toHaveLength(1)
  })

  it('checkEntropy grades secret matches and rejects low-entropy placeholders', () => {
    const rule: Rule = {
      ...SAMPLE_RULE,
      patterns: [{ pattern: "(?<secret>[A-Za-z0-9+/]{20,})", checkEntropy: true }]
    }
    expect(runRule(rule, 'const s = "aaaaaaaaaaaaaaaaaaaaaaaa"')).toHaveLength(0)
    expect(runRule(rule, 'const s = "Zk3mQ9xLp7vR2tYw8sB4nJ6d"')).toHaveLength(1)
  })

  it('multiple matches on different lines produce multiple findings', () => {
    const findings = runRule(SAMPLE_RULE, 'eval(a)\neval(b)\neval(c)')
    expect(findings.map((f) => f.line)).toEqual([1, 2, 3])
  })

  it('invalid regex patterns never crash the scan', () => {
    const broken: Rule = { ...SAMPLE_RULE, patterns: [{ pattern: '([unclosed' }] }
    expect(runRule(broken, 'anything here')).toHaveLength(0)
  })
})

describe('rule registry integrity', () => {
  it('every rule pattern compiles as a RegExp', () => {
    for (const rule of LINE_RULES) {
      for (const rp of rule.patterns) {
        expect(() => new RegExp(rp.pattern, rp.flags ?? ''), `rule ${rule.id} pattern ${rp.pattern}`).not.toThrow()
        const unless = rp.unless
        if (unless) expect(() => new RegExp(unless, '')).not.toThrow()
      }
      for (const ex of rule.excludePatterns ?? []) {
        expect(() => new RegExp(ex, '')).not.toThrow()
      }
    }
  })

  it('rules carry complete metadata and valid enum values', () => {
    const categories = new Set(['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10'])
    const severities = new Set(['Critical', 'High', 'Medium', 'Low'])
    const confidences = new Set(['High', 'Medium', 'Low'])
    const ids = new Set<string>()
    for (const rule of LINE_RULES) {
      expect(rule.id).toMatch(/^A\d{2}-\d{3}$|^A03-CVE/)
      expect(ids.has(rule.id), `duplicate rule id ${rule.id}`).toBe(false)
      ids.add(rule.id)
      expect(categories.has(rule.owaspCategory)).toBe(true)
      expect(severities.has(rule.severity)).toBe(true)
      expect(confidences.has(rule.confidence)).toBe(true)
      expect(rule.cwe).toMatch(/^CWE-\d+$/)
      expect(rule.title.length).toBeGreaterThan(5)
      expect(rule.description.length).toBeGreaterThan(20)
      expect(rule.remediation.length).toBeGreaterThan(20)
      expect(rule.patterns.length).toBeGreaterThan(0)
      expect(rule.languages.length).toBeGreaterThan(0)
    }
  })

  it('every OWASP 2025 category has at least 5 line rules', () => {
    for (const cat of ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10']) {
      const count = LINE_RULES.filter((r) => r.owaspCategory === cat).length
      expect(count, `category ${cat}`).toBeGreaterThanOrEqual(5)
    }
  })
})
