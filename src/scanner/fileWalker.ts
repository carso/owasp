import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import type { LanguageKey } from '@shared/types'
import { detectLanguage } from './languages'
import {
  DEFAULT_IGNORE_DIRS,
  isExcludedFileName,
  isHiddenEntry,
  isHiddenFileSkipped,
  isIgnoredDirName
} from './ignoreRules'

export { DEFAULT_IGNORE_DIRS, BINARY_SUFFIXES } from './ignoreRules'

export interface WalkOptions {
  rootDir: string
  languages: LanguageKey[]
  followSymlinks: boolean
  includeHidden: boolean
  maxFileBytes: number
  ignoreDirs?: string[]
}

export interface DiscoveredFile {
  absolutePath: string
  relativePath: string
  fileName: string
  size: number
  language: LanguageKey
}

/** Filtering shared with the browser front-end lives in ./ignoreRules. */

export async function* walkFiles(options: WalkOptions): AsyncGenerator<DiscoveredFile> {
  const ignoreDirs = new Set((options.ignoreDirs ?? DEFAULT_IGNORE_DIRS).map((d) => d.toLowerCase()))
  const languages = new Set(options.languages)
  const root = path.resolve(options.rootDir)
  const seenDirs = new Set<string>()

  async function* recurse(dir: string): AsyncGenerator<DiscoveredFile> {
    const real = await fs.realpath(dir).catch(() => dir)
    if (seenDirs.has(real)) return
    seenDirs.add(real)

    let entries
    try {
      entries = await fs.readdir(dir, { withFileTypes: true })
    } catch {
      return // unreadable directory: skip silently, orchestrator counts nothing
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name)
      const isHidden = isHiddenEntry(entry.name)
      if (isHidden && !options.includeHidden && entry.isDirectory()) continue

      let isDir = entry.isDirectory()
      let isFile = entry.isFile()
      if (entry.isSymbolicLink()) {
        if (!options.followSymlinks) continue
        const stat = await fs.stat(full).catch(() => null)
        if (!stat) continue
        isDir = stat.isDirectory()
        isFile = stat.isFile()
      }

      if (isDir) {
        if (isIgnoredDirName(entry.name, ignoreDirs)) continue
        yield* recurse(full)
      } else if (isFile) {
        // hidden files are skipped, except .env which is a first-class config target
        if (isHiddenFileSkipped(entry.name, options.includeHidden)) continue
        if (isExcludedFileName(entry.name)) continue
        const language = detectLanguage(entry.name)
        if (!language || !languages.has(language)) continue
        const stat = await fs.stat(full).catch(() => null)
        if (!stat || stat.size > options.maxFileBytes) continue
        yield {
          absolutePath: full,
          relativePath: path.relative(root, full).replace(/\\/g, '/'),
          fileName: entry.name,
          size: stat.size,
          language
        }
      }
    }
  }

  yield* recurse(root)
}

/** Count discoverable files (for progress percentages). Capped so huge repos stay responsive. */
export async function countFiles(options: WalkOptions, cap = 50000): Promise<number> {
  let n = 0
  for await (const _ of walkFiles(options)) {
    n++
    if (n >= cap) break
  }
  return n
}
