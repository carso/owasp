/**
 * Inline line icons for the renderer. Kept as SVG (not emoji or an icon font) so they
 * inherit `currentColor`, stay crisp at the 14-20px sizes used by the console, and never
 * introduce a runtime dependency. All icons are decorative by default (aria-hidden);
 * the surrounding control carries the accessible name.
 */
interface IconProps {
  size?: number
}

const base = (size: number) => ({
  width: size,
  height: size,
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.75,
  strokeLinecap: 'round' as const,
  strokeLinejoin: 'round' as const,
  'aria-hidden': true,
  focusable: false,
})

export function ShieldIcon({ size = 20 }: IconProps) {
  return (
    <svg {...base(size)}>
      <path d="M12 3 5 6v5.5c0 4 2.9 7.4 7 8.5 4.1-1.1 7-4.5 7-8.5V6l-7-3Z" />
      <path d="M9.2 12.2 11.3 14l3.6-4" />
    </svg>
  )
}

export function PlayIcon({ size = 15 }: IconProps) {
  return (
    <svg {...base(size)} fill="currentColor" stroke="none">
      <path d="M8 5.5v13l10-6.5-10-6.5Z" />
    </svg>
  )
}

export function StopIcon({ size = 15 }: IconProps) {
  return (
    <svg {...base(size)} fill="currentColor" stroke="none">
      <rect x="7" y="7" width="10" height="10" rx="1.5" />
    </svg>
  )
}

export function DownloadIcon({ size = 15 }: IconProps) {
  return (
    <svg {...base(size)}>
      <path d="M12 4v10" />
      <path d="m8 11 4 4 4-4" />
      <path d="M5 19h14" />
    </svg>
  )
}

export function CloseIcon({ size = 14 }: IconProps) {
  return (
    <svg {...base(size)}>
      <path d="M6 6 18 18M18 6 6 18" />
    </svg>
  )
}

export function InfoIcon({ size = 16 }: IconProps) {
  return (
    <svg {...base(size)}>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 11v5M12 8h.01" />
    </svg>
  )
}

export function AlertIcon({ size = 16 }: IconProps) {
  return (
    <svg {...base(size)}>
      <path d="M12 4.5 3.5 19h17L12 4.5Z" />
      <path d="M12 10v4M12 16.5h.01" />
    </svg>
  )
}

export function SearchIcon({ size = 15 }: IconProps) {
  return (
    <svg {...base(size)}>
      <circle cx="11" cy="11" r="6" />
      <path d="m15.5 15.5 4 4" />
    </svg>
  )
}

export function CheckIcon({ size = 16 }: IconProps) {
  return (
    <svg {...base(size)}>
      <circle cx="12" cy="12" r="8.5" />
      <path d="m8.5 12.2 2.4 2.3 4.6-5.1" />
    </svg>
  )
}

export function SortIcon({ size = 12 }: IconProps) {
  return (
    <svg {...base(size)} fill="currentColor" stroke="none">
      <path d="M12 8 6.5 15h11L12 8Z" />
    </svg>
  )
}

/** Progress affordance; rotation lives in CSS so prefers-reduced-motion can stop it. */
export function SpinnerIcon({ size = 15 }: IconProps) {
  return (
    <svg {...base(size)} className="spin">
      <circle cx="12" cy="12" r="8" opacity="0.3" />
      <path d="M20 12a8 8 0 0 0-8-8" />
    </svg>
  )
}
