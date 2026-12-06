# Product

## Register

product

## Users

Application security engineers, software architects, and developers running a static
analysis pass over a codebase they own or are reviewing. They use the scanner in short,
focused bursts during a build or a release review, usually alongside an IDE and a
terminal, in an office or home-office environment. They are sceptical by trade: they judge
a tool by whether its output is verifiable, not by whether it looks impressive.

The primary task on any given screen is triage: read a finding, decide whether it is real,
and jump to the code that caused it.

## Product Purpose

Scan a source tree against the OWASP Top 10:2025 categories and known-vulnerable
dependencies, and present the results as an evidence-backed list a human can verify.
Success is a reviewer reaching an accurate verdict on each finding quickly, with the file,
line, snippet, rule id, CWE, and confidence always in reach. A scanner that hides its
uncertainty is worse than no scanner, so the tool exists to surface evidence and advisory
status honestly, not to assert a security score.

## Brand Personality

Precise, trustworthy, calm. Sentence-case, technical, unhedged copy that names the
standard it measures against (OWASP 2025, CWE, rule id) and never oversells. The shield
marks the brand; it does not shout. Motion and colour are reserved for state, never
for theatre.

## Anti-references

- Hacker-terminal cosplay: phosphor green, glitch type, scanlines, "SECURITY" stencil caps.
- Generic SaaS analytics dashboard: cream/indigo gradients, hero metrics, nested cards.
- Scare-tool styling: all-red dashboards, alarm icons, severity treated as decoration.
- Redacted security-report aesthetics that hide rather than reveal evidence.
- Confidence theatre: a single big "safety score" or grade that a heuristic SAST tool has
  not earned.

## Design Principles

1. **Evidence before aesthetic.** Every visual decision must make the finding easier to
   verify: file, line, snippet, rule, CWE, confidence. Decoration never outranks evidence.
2. **Advisory is a first-class state.** Findings are heuristic. Confidence and
   false-positive guidance are shown, not buried, and no screen implies a guarantee.
3. **Density with clarity.** Reviewers scan hundreds of rows; the interface holds more
   information per screen without becoming hard to read. Structure comes from alignment
   and type, not from stacking cards.
4. **One meaning per signal.** Severity, selection, progress, and error each have one
   colour and one shape used consistently across dashboard, table, drawer, and coverage.
   Severity is always reinforced with text, never colour alone.
5. **The tool stays out of the way.** Familiar affordances (tabs, filters, sortable table,
   side drawer) used exactly as expected; nothing invented for flavour.

## Accessibility & Inclusion

WCAG 2.1 AA as the working bar: body text and chips at or above 4.5:1, large text 3:1,
focus always visible, full keyboard operation of the table, tabs, drawer and filters.
Severity and status never rely on colour alone (each carries a label). Motion honours
`prefers-reduced-motion`, including the progress bar and drawer transitions. The primary
surface is a desktop application and a desktop browser; touch targets grow on narrow
viewports.
