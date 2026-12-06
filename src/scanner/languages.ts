import type { LanguageKey } from '@shared/types'

/** Comment syntax per language, used by the rule engine for false-positive suppression. */
export interface CommentSyntax {
  line: string[]
  blockOpen: string | null
  blockClose: string | null
}

export interface LanguageInfo {
  key: LanguageKey
  label: string
  extensions: string[]
  /** Exact lowercase basenames considered first (package.json, Dockerfile, ...). */
  filenames: string[]
  comments: CommentSyntax
}

export const LANGUAGES: Record<LanguageKey, LanguageInfo> = {
  javascript: {
    key: 'javascript',
    label: 'JavaScript / TypeScript',
    extensions: ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue'],
    filenames: [],
    comments: { line: ['//'], blockOpen: '/*', blockClose: '*/' }
  },
  python: {
    key: 'python',
    label: 'Python',
    extensions: ['.py'],
    filenames: [],
    comments: { line: ['#'], blockOpen: null, blockClose: null }
  },
  java: {
    key: 'java',
    label: 'Java',
    extensions: ['.java'],
    filenames: [],
    comments: { line: ['//'], blockOpen: '/*', blockClose: '*/' }
  },
  csharp: {
    key: 'csharp',
    label: 'C# / .NET',
    extensions: ['.cs'],
    filenames: [],
    comments: { line: ['//'], blockOpen: '/*', blockClose: '*/' }
  },
  config: {
    key: 'config',
    label: 'Config & infrastructure',
    extensions: ['.json', '.xml', '.yml', '.yaml', '.config', '.csproj', '.props', '.gradle', '.txt', '.toml', '.properties'],
    filenames: [
      'dockerfile',
      '.env',
      'gemfile',
      'makefile',
      'build.gradle',
      'settings.gradle',
      'pom.xml',
      'package.json',
      'requirements.txt'
    ],
    comments: { line: ['#', '--'], blockOpen: '<!--', blockClose: '-->' }
  }
}

const extIndex = new Map<string, LanguageKey>()
const filenameIndex = new Map<string, LanguageKey>()

for (const info of Object.values(LANGUAGES)) {
  for (const ext of info.extensions) extIndex.set(ext, info.key)
  for (const name of info.filenames) filenameIndex.set(name, info.key)
}

/** Detect the language of a file from its name. Returns null when unsupported. */
export function detectLanguage(fileName: string): LanguageKey | null {
  const lower = fileName.toLowerCase()
  if (filenameIndex.has(lower)) return filenameIndex.get(lower)!
  const dot = lower.lastIndexOf('.')
  if (dot < 0) return null
  return extIndex.get(lower.slice(dot)) ?? null
}

export function languageLabel(key: LanguageKey): string {
  return LANGUAGES[key].label
}
