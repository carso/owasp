import type { Confidence, LanguageKey, OwaspCategoryId, Severity } from '@shared/types'

/** A single regex attached to a rule, optionally scoped to specific languages. */
export interface RulePattern {
  /** Regex source; a capture group named `secret` (or group 1) is entropy-checked when checkEntropy is set. */
  pattern: string
  flags?: string
  /** Restrict this pattern to these languages; omit to apply to all rule.languages. */
  languages?: LanguageKey[]
  /** When true the matched `secret` group must look like a real high-entropy token. */
  checkEntropy?: boolean
  /** Skip a match when the matched line also matches this regex (local suppression). */
  unless?: string
}

export interface Rule {
  id: string
  title: string
  description: string
  owaspCategory: OwaspCategoryId
  cwe: string
  severity: Severity
  confidence: Confidence
  /** Languages (and 'config') this rule applies to. */
  languages: LanguageKey[]
  patterns: RulePattern[]
  /** Whole-line regexes that, if the file contains such a line, suppress the rule (mitigation present). */
  excludePatterns?: string[]
  remediation: string
  references?: string[]
}

export interface FileScopeRule extends Rule {
  /** File-scope rules inspect the whole file (manifests, lockfiles); they declare a scan function instead of line patterns. */
  fileScope: true
}

export type AnyRule = Rule | FileScopeRule

export function isFileScopeRule(rule: AnyRule): rule is FileScopeRule {
  return (rule as FileScopeRule).fileScope === true
}
