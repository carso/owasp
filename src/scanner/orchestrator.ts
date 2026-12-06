import * as fs from 'node:fs/promises'
import type { ScanConfig } from '@shared/types'
import { walkFiles, countFiles, type WalkOptions } from './fileWalker'
import { runScanOnSource, type ScanCallbacks, type ScanFileEntry, type ScanHandle } from './scanCore'

export type { ScanCallbacks, ScanHandle } from './scanCore'

/**
 * Runs a full scan of `config.rootDir` through the shared scan core. Cooperative:
 * yields to the event loop regularly so the app stays responsive, and honours
 * cancellation between files.
 */
export function runScan(config: ScanConfig, callbacks: ScanCallbacks = {}): ScanHandle {
  const walkOptions: WalkOptions = {
    rootDir: config.rootDir,
    languages: config.languages,
    followSymlinks: config.followSymlinks,
    includeHidden: config.includeHidden,
    maxFileBytes: config.maxFileBytes
  }

  return runScanOnSource(
    {
      rootDir: config.rootDir,
      totalFiles: countFiles(walkOptions),
      files: readFiles(walkOptions)
    },
    config,
    callbacks
  )
}

/** Turn discovered paths into lazily-read scan entries. */
async function* readFiles(options: WalkOptions): AsyncGenerator<ScanFileEntry> {
  for await (const file of walkFiles(options)) {
    yield {
      absolutePath: file.absolutePath,
      relativePath: file.relativePath,
      fileName: file.fileName,
      size: file.size,
      language: file.language,
      read: () => fs.readFile(file.absolutePath, 'utf8')
    }
  }
}
