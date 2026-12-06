/** Shannon entropy of a string — used to grade candidate secrets. */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0
  const freq = new Map<string, number>()
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1)
  let entropy = 0
  for (const count of freq.values()) {
    const p = count / value.length
    entropy -= p * Math.log2(p)
  }
  return entropy
}

/** Heuristic: long, high-entropy token looks like a real secret rather than a placeholder. */
export function looksLikeRealSecret(token: string): boolean {
  if (token.length < 16) return false
  return shannonEntropy(token) >= 3.5
}

const PLACEHOLDER_HINTS = [
  'changeme',
  'change_me',
  'placeholder',
  'example',
  'your_',
  'yourkey',
  'xxx',
  'yyyy',
  'dummy',
  'test',
  'sample',
  'redacted',
  'todo',
  'none',
  'null',
  'secret_here'
]

export function isPlaceholderSecret(token: string): boolean {
  const lower = token.toLowerCase()
  return PLACEHOLDER_HINTS.some((hint) => lower.includes(hint))
}
