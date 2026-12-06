/**
 * File/directory filtering shared by every scan front-end: the Node `fs` walker used
 * by Electron and the browser bridge used when the renderer is served over HTTP.
 * Keep this module dependency-free — it must stay safe to bundle for the browser.
 */

/** Directories that hold generated/third-party code and are skipped by default. */
export const DEFAULT_IGNORE_DIRS = [
  'node_modules',
  'bower_components',
  'dist',
  'build',
  'out',
  'bin',
  'obj',
  'target',
  '.git',
  '.svn',
  '.hg',
  '.idea',
  '.vs',
  '.vscode',
  'venv',
  '.venv',
  'env',
  '.tox',
  '__pycache__',
  '.next',
  '.nuxt',
  '.output',
  'coverage',
  '.nyc_output',
  'vendor',
  'packages',
  '.gradle',
  '.terraform',
  'terraform.tfstate.d',
  'tmp',
  'temp'
]

export const IGNORED_FILE_SUFFIXES = ['.min.js', '.min.css', '.map', '.bundle.js', '.Designer.cs', '.designer.cs']
export const BINARY_SUFFIXES = [
  '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.webp', '.svg', '.pdf', '.zip', '.gz', '.tar', '.7z', '.rar',
  '.exe', '.dll', '.so', '.dylib', '.jar', '.war', '.ear', '.class', '.pdb', '.woff', '.woff2', '.ttf', '.eot',
  '.mp3', '.mp4', '.avi', '.mov', '.wav', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.nuget', '.nupkg', '.pyc'
]

/** Lower-cased set of the default ignored directory names. */
export function defaultIgnoredDirSet(): Set<string> {
  return new Set(DEFAULT_IGNORE_DIRS.map((dir) => dir.toLowerCase()))
}

export function isIgnoredDirName(name: string, ignoreDirs: Set<string>): boolean {
  return ignoreDirs.has(name.toLowerCase())
}

/** true for generated/minified/binary artefacts that are never worth scanning. */
export function isExcludedFileName(name: string): boolean {
  const lower = name.toLowerCase()
  return IGNORED_FILE_SUFFIXES.some((suffix) => lower.endsWith(suffix)) || BINARY_SUFFIXES.some((suffix) => lower.endsWith(suffix))
}

export function isHiddenEntry(name: string): boolean {
  return name.startsWith('.')
}

/** Hidden files are skipped, except .env which is a first-class config target. */
export function isHiddenFileSkipped(name: string, includeHidden: boolean): boolean {
  if (includeHidden) return false
  return isHiddenEntry(name) && name.toLowerCase() !== '.env'
}
