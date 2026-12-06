import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import { setScannerRuntime } from './runtimeMode'
import './styles.css'

const rootElement = document.getElementById('root') as HTMLElement

function render(): void {
  createRoot(rootElement).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>
  )
}

const nativeBridge = (window as unknown as { scanner?: { start?: unknown } }).scanner

// Inside Electron the preload script already exposed window.scanner. Served to a plain
// browser there is no preload, so the in-tab bridge fills the same contract — imported
// lazily so browser-only code stays out of the desktop bundle.
if (typeof nativeBridge?.start === 'function') {
  setScannerRuntime({ mode: 'electron', canPickFolder: false })
  render()
} else {
  void import('./browserBridge').then((bridge) => {
    bridge.installBrowserScannerBridge()
    setScannerRuntime({ mode: 'browser', canPickFolder: bridge.canPickFolder() })
    render()
  })
}
