import type { Finding, LanguageKey, Severity } from '@shared/types'
import { LANGUAGES } from './languages'
import { isPlaceholderSecret, looksLikeRealSecret } from './entropy'
import type { AnyRule, Rule } from './rules/schema'

export interface ScanTarget {
  absolutePath: string
  relativePath: string
  fileName: string
  language: LanguageKey
  content: string
}

const regexCache = new Map<string, RegExp>()

function compiledPattern(source: string, flags: string): RegExp {
  const key = flags + '::' + source
  let re = regexCache.get(key)
  if (!re) {
    re = new RegExp(source, flags)
    regexCache.set(key, re)
  }
  // return a fresh instance so lastIndex state is never shared across files
  return new RegExp(re.source, re.flags)
}

interface MaskerConfig {
  lineComments: string[]
  blockOpen: string | null
  blockClose: string | null
  quotes: string[]
  tripleQuotes: boolean
  backtickString: boolean
  hashIsLineComment: boolean
  dashDashIsLineComment: boolean
}

function maskerFor(language: LanguageKey): MaskerConfig {
  const info = LANGUAGES[language]
  const cjk = language === 'javascript' || language === 'java' || language === 'csharp'
  return {
    lineComments: info.comments.line,
    blockOpen: info.comments.blockOpen,
    blockClose: info.comments.blockClose,
    quotes: cjk ? ["'", '"'] : language === 'python' ? ["'", '"'] : ['"'],
    tripleQuotes: language === 'python' || language === 'java',
    backtickString: language === 'javascript',
    hashIsLineComment: language === 'python' || language === 'config',
    dashDashIsLineComment: language === 'config'
  }
}

/**
 * Replace every comment character with a space, preserving length and newlines,
 * so regexes can run over the masked text and simply never see commented code.
 */
export function maskComments(content: string, language: LanguageKey): string {
  const cfg = maskerFor(language)
  const out = content.split('')
  const n = out.length
  const blank = (i: number, j: number) => {
    for (let k = i; k < j && k < n; k++) if (out[k] !== '\n' && out[k] !== '\r') out[k] = ' '
  }
  const startsWith = (i: number, s: string) => content.startsWith(s, i)
  const isAtLineStart = (i: number) => {
    let k = i - 1
    while (k >= 0 && (out[k] === ' ' || out[k] === '\t')) k--
    return k < 0 || out[k] === '\n'
  }

  let i = 0
  while (i < n) {
    const ch = out[i]

    // block comments  /* ... */ and <!-- ... -->
    if (cfg.blockOpen && ch === cfg.blockOpen[0] && startsWith(i, cfg.blockOpen)) {
      const end = content.indexOf(cfg.blockClose!, i + cfg.blockOpen.length)
      const stop = end === -1 ? n : end + cfg.blockClose!.length
      blank(i, stop)
      i = stop
      continue
    }

    // line comments
    let lineCommentHandled = false
    for (const marker of cfg.lineComments) {
      if (marker === '#' && !cfg.hashIsLineComment) continue
      if (marker === '--' && !cfg.dashDashIsLineComment) continue
      if (marker === '//' && language === 'config') continue
      if (startsWith(i, marker)) {
        let j = i
        while (j < n && out[j] !== '\n') j++
        blank(i, j)
        i = j
        lineCommentHandled = true
        break
      }
    }
    if (lineCommentHandled) continue

    // strings (skipped so their contents are NOT masked)
    if (ch === '"' || ch === "'" || (ch === '`' && cfg.backtickString)) {
      const triple = cfg.tripleQuotes && startsWith(i, ch.repeat(3))
      const delim = triple ? ch.repeat(3) : ch
      let j = i + delim.length
      while (j < n) {
        if (out[j] === '\\' && !triple) {
          j += 2
          continue
        }
        if (triple) {
          if (startsWith(j, delim)) {
            j += delim.length
            break
          }
          j++
        } else {
          if (out[j] === '\n') break // unterminated string: bail at EOL
          if (out[j] === delim) {
            j++
            break
          }
          j++
        }
      }
      i = j
      continue
    }

    i++
  }
  return out.join('')
}

function lineOfIndex(masked: string, index: number): number {
  let line = 1
  for (let i = 0; i < index; i++) if (masked[i] === '\n') line++
  return line
}

function trimSnippet(line: string): string {
  const t = line.trim()
  return t.length > 240 ? t.slice(0, 237) + '...' : t
}

function extractSecret(match: RegExpExecArray): string {
  const named = (match as unknown as { groups?: Record<string, string> }).groups?.secret
  if (named !== undefined) return named
  if (match.length > 1 && match[1] !== undefined) return match[1]
  return match[0]
}

/** Evaluate every applicable line rule against one file. */
export function scanContent(
  target: ScanTarget,
  rules: Rule[],
  makeId: (ruleId: string, line: number) => string
): Finding[] {
  const findings: Finding[] = []
  const masked = maskComments(target.content, target.language)
  const lines = target.content.split(/\r?\n/)

  const fileHasMitigation = (rule: Rule): boolean => {
    if (!rule.excludePatterns?.length) return false
    return rule.excludePatterns.some((src) => {
      const re = compiledPattern(src, '')
      return re.test(masked)
    })
  }

  for (const rule of rules) {
    if (!rule.languages.includes(target.language)) continue
    if (fileHasMitigation(rule)) continue

    for (const rp of rule.patterns) {
      if (rp.languages && !rp.languages.includes(target.language)) continue
      let re: RegExp
      try {
        re = compiledPattern(rp.pattern, rp.flags && rp.flags.includes('g') ? rp.flags : (rp.flags ?? '') + 'g')
      } catch {
        continue // invalid pattern should never crash a scan
      }
      const unlessRe = rp.unless ? compiledPattern(rp.unless, '') : null

      let m: RegExpExecArray | null
      re.lastIndex = 0
      while ((m = re.exec(masked)) !== null) {
        if (m[0].length === 0) {
          re.lastIndex++
          continue
        }
        const lineIdx = lineOfIndex(masked, m.index) - 1
        const rawLine = lines[lineIdx] ?? ''
        if (unlessRe && unlessRe.test(rawLine)) continue

        if (rp.checkEntropy) {
          const secret = extractSecret(m)
          if (!looksLikeRealSecret(secret) || isPlaceholderSecret(secret)) continue
        }

        findings.push({
          id: makeId(rule.id, lineIdx + 1),
          ruleId: rule.id,
          owaspCategory: rule.owaspCategory,
          title: rule.title,
          description: rule.description,
          remediation: rule.remediation,
          severity: rule.severity as Severity,
          confidence: rule.confidence,
          cwe: rule.cwe,
          file: target.absolutePath,
          relativePath: target.relativePath,
          line: lineIdx + 1,
          snippet: trimSnippet(rawLine),
          language: target.language
        })
      }
    }
  }
  return findings
}

export function rulesForLanguage(rules: AnyRule[], language: LanguageKey): Rule[] {
  return rules.filter((r) => !('fileScope' in r && r.fileScope) && r.languages.includes(language)) as Rule[]
}
