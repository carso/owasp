/**
 * Which front-end is driving the scanner. Set once by main.tsx before the first render,
 * so components can explain the difference without importing the bridge itself
 * (keeping browser-only code out of the Electron bundle).
 */
export interface ScannerRuntime {
  mode: 'electron' | 'browser'
  /** Browser build only: whether this browser can grant read access to a folder. */
  canPickFolder: boolean
}

let runtime: ScannerRuntime = { mode: 'electron', canPickFolder: false }

export function setScannerRuntime(value: ScannerRuntime): void {
  runtime = value
}

export function scannerRuntime(): ScannerRuntime {
  return runtime
}
