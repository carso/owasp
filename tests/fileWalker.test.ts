import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import * as os from 'node:os'
import * as path from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { walkFiles, countFiles } from '@scanner/fileWalker'
import type { LanguageKey } from '@shared/types'

let root = ''

const ALL: LanguageKey[] = ['javascript', 'python', 'java', 'csharp', 'config']

async function touch(rel: string, content = 'x', mode?: number): Promise<string> {
  const full = path.join(root, rel)
  await mkdir(path.dirname(full), { recursive: true })
  await writeFile(full, content, mode === undefined ? 'utf8' : { encoding: 'utf8', mode })
  if (mode !== undefined) await chmodQuiet(full, mode)
  return full
}

async function chmodQuiet(full: string, _mode: number): Promise<void> {
  // Windows ignores POSIX modes; binary detection uses content, not metadata.
}

beforeAll(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'owasp-walk-'))
  await touch('src/app.js', 'console.log(1)')
  await touch('src/utils.py', 'print(1)')
  await touch('src/Main.java', 'class Main {}')
  await touch('src/Program.cs', 'class P {}')
  await touch('src/settings.json', '{}')
  await touch('node_modules/vuln-pkg/index.js', 'should be ignored')
  await touch('dist/bundle.min.js', 'should be ignored')
  await touch('bin/Output.cs', 'should be ignored')
  await touch('venv/lib/site.py', 'should be ignored')
  await touch('.git/config.js', 'should be ignored')
  await touch('assets/logo.png', 'PNGFAKE')
  await touch('data/blob.js', 'contains \u0000 null byte')
  await touch('.hidden/secret.js', 'hidden dir')
  await touch('.env', 'API_TOKEN=abc')
  await touch('huge.js', 'a'.repeat(3000))
})

afterAll(async () => {
  await rm(root, { recursive: true, force: true })
})

function options(extra: Partial<Parameters<typeof walkFiles>[0]> = {}) {
  return {
    rootDir: root,
    languages: ALL,
    followSymlinks: false,
    includeHidden: false,
    maxFileBytes: 1024,
    ...extra
  }
}

async function collect(extra: Partial<Parameters<typeof walkFiles>[0]> = {}): Promise<string[]> {
  const names: string[] = []
  for await (const f of walkFiles(options(extra))) names.push(f.relativePath.replace(/\\/g, '/'))
  return names
}

describe('fileWalker', () => {
  it('walks source files across all supported languages', async () => {
    const files = await collect()
    expect(files).toContain('src/app.js')
    expect(files).toContain('src/utils.py')
    expect(files).toContain('src/Main.java')
    expect(files).toContain('src/Program.cs')
    expect(files).toContain('src/settings.json')
  })

  it('ignores build/vendor directories by default', async () => {
    const files = await collect()
    expect(files.filter((f) => f.startsWith('node_modules/'))).toHaveLength(0)
    expect(files.filter((f) => f.startsWith('dist/'))).toHaveLength(0)
    expect(files.filter((f) => f.startsWith('bin/'))).toHaveLength(0)
    expect(files.filter((f) => f.startsWith('venv/'))).toHaveLength(0)
    expect(files.filter((f) => f.startsWith('.git/'))).toHaveLength(0)
  })

  it('skips binary/minified names and honours the size cap', async () => {
    const files = await collect()
    expect(files).not.toContain('huge.js') // larger than maxFileBytes
    expect(files).not.toContain('assets/logo.png') // binary extension
    expect(files).not.toContain('dist/bundle.min.js') // ignored dir + minified suffix
  })

  it('hidden entries are skipped unless includeHidden, but .env is always scanned', async () => {
    const files = await collect()
    expect(files.filter((f) => f.startsWith('.hidden/'))).toHaveLength(0)
    expect(files).toContain('.env') // secrets exception
    const withHidden = await collect({ includeHidden: true })
    expect(withHidden).toContain('.hidden/secret.js')
  })

  it('language filter excludes other languages', async () => {
    const files = await collect({ languages: ['python'] })
    expect(files).toContain('src/utils.py')
    expect(files).not.toContain('src/app.js')
    expect(files).not.toContain('src/Main.java')
  })

  it('countFiles agrees with the streamed walk (capped)', async () => {
    const walked = (await collect()).length
    const counted = await countFiles(options())
    expect(counted).toBe(walked)
  })
})
