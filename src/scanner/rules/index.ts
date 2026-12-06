import type { Rule } from './schema'
import { A01_RULES } from './a01-access-control'
import { A02_RULES } from './a02-misconfiguration'
import { A03_RULES } from './a03-supply-chain-patterns'
import { A04_RULES } from './a04-crypto-failures'
import { A05_RULES } from './a05-injection'
import { A06_RULES } from './a06-insecure-design'
import { A07_RULES } from './a07-auth-failures'
import { A08_RULES } from './a08-integrity-failures'
import { A09_RULES } from './a09-logging-failures'
import { A10_RULES } from './a10-exception-handling'

/** Every line-pattern rule across the OWASP Top 10:2025 categories. */
export const LINE_RULES: Rule[] = [
  ...A01_RULES,
  ...A02_RULES,
  ...A03_RULES,
  ...A04_RULES,
  ...A05_RULES,
  ...A06_RULES,
  ...A07_RULES,
  ...A08_RULES,
  ...A09_RULES,
  ...A10_RULES
]

export const RULE_PACKS = {
  A01: A01_RULES,
  A02: A02_RULES,
  A03: A03_RULES,
  A04: A04_RULES,
  A05: A05_RULES,
  A06: A06_RULES,
  A07: A07_RULES,
  A08: A08_RULES,
  A09: A09_RULES,
  A10: A10_RULES
}
