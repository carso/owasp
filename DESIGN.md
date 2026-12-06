---
name: OWASP Top 10 (2025) Security Scanner
description: A dark instrument console for triaging heuristic SAST findings against OWASP Top 10:2025.
colors:
  # interaction — the only colour that means "clickable"
  signal-cyan: "#45c8f5"
  signal-deep: "#1aa2d8"
  signal-bright: "#63d4fa"
  ink-on-signal: "#04141f"
  # surface ramp — darkest page, ascending panels
  midnight: "#0b1220"
  console: "#111b2c"
  raised: "#17233a"
  recessed: "#0d1626"
  ink-well: "#091020"
  hover-step: "#1d2c46"
  # ink ramp
  cold-white: "#e9eff9"
  frost: "#b8c6dd"
  steel-mist: "#8ba0c0"
  dim-steel: "#64789a"
  # seams
  slate-seam: "#223148"
  raised-seam: "#33496a"
  # severity — findings and nothing else (meter / text / tint)
  ember: "#ef4a52"
  ember-text: "#ff9ba1"
  ember-tint: "#38101a"
  blaze: "#f97a2a"
  blaze-text: "#ffb57e"
  blaze-tint: "#381d0d"
  amber: "#e3b341"
  amber-text: "#f5d67f"
  amber-tint: "#322711"
  cool-blue: "#5b8fd0"
  cool-blue-text: "#a9c8ef"
  cool-blue-tint: "#12233a"
  # system status
  verify-green: "#3ecf8e"
  fault-red: "#f2565d"
typography:
  display:
    fontFamily: "Inter, Segoe UI Variable Text, Segoe UI, system-ui, sans-serif"
    fontSize: "1.875rem"
    fontWeight: 700
    lineHeight: 1
    letterSpacing: "-0.02em"
  headline:
    fontFamily: "Inter, Segoe UI Variable Text, Segoe UI, system-ui, sans-serif"
    fontSize: "1.375rem"
    fontWeight: 650
    lineHeight: 1.3
    letterSpacing: "-0.015em"
  title:
    fontFamily: "Inter, Segoe UI Variable Text, Segoe UI, system-ui, sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 650
    lineHeight: 1.25
    letterSpacing: "-0.01em"
  body:
    fontFamily: "Inter, Segoe UI Variable Text, Segoe UI, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "normal"
  label:
    fontFamily: "Inter, Segoe UI Variable Text, Segoe UI, system-ui, sans-serif"
    fontSize: "0.75rem"
    fontWeight: 600
    lineHeight: 1.5
    letterSpacing: "0.04em"
    textTransform: "uppercase"
  mono:
    fontFamily: "Cascadia Mono, JetBrains Mono, Consolas, SF Mono, ui-monospace, monospace"
    fontSize: "0.8125rem"
    fontWeight: 400
    lineHeight: 1.5
rounded:
  xs: "4px"
  sm: "6px"
  md: "10px"
  lg: "14px"
  pill: "999px"
spacing:
  1: "0.25rem"
  2: "0.5rem"
  3: "0.75rem"
  4: "1rem"
  5: "1.5rem"
  6: "2rem"
  7: "3rem"
  gutter: "clamp(1rem, 2.4vw, 1.75rem)"
components:
  button-primary:
    backgroundColor: "{colors.signal-cyan}"
    textColor: "{colors.ink-on-signal}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "0.5rem 1.35rem"
    height: "38px"
  button-primary-hover:
    backgroundColor: "{colors.signal-bright}"
  button-secondary:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.cold-white}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "0.45rem 0.95rem"
    height: "34px"
  button-danger:
    backgroundColor: "{colors.ember-tint}"
    textColor: "{colors.ember-text}"
    rounded: "{rounded.sm}"
    height: "38px"
  input-field:
    backgroundColor: "{colors.recessed}"
    textColor: "{colors.cold-white}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    padding: "0.45rem 0.65rem"
    height: "34px"
  panel:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.cold-white}"
    rounded: "{rounded.md}"
    padding: "1rem 1.5rem"
  chip-critical:
    backgroundColor: "{colors.ember-tint}"
    textColor: "{colors.ember-text}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    padding: "0.12rem 0.6rem"
  chip-high:
    backgroundColor: "{colors.blaze-tint}"
    textColor: "{colors.blaze-text}"
    rounded: "{rounded.pill}"
  chip-medium:
    backgroundColor: "{colors.amber-tint}"
    textColor: "{colors.amber-text}"
    rounded: "{rounded.pill}"
  chip-low:
    backgroundColor: "{colors.cool-blue-tint}"
    textColor: "{colors.cool-blue-text}"
    rounded: "{rounded.pill}"
---

# Design System: OWASP Top 10 (2025) Security Scanner

## 1. Overview

**Creative North Star: "The Bench Instrument"**

This is a measuring instrument on a workbench in a dim room. It is not a dashboard, not a
report cover, not a security poster. Every surface exists to hold a measurement — a finding —
in a way a sceptical reviewer can verify in seconds: file, line, snippet, rule id, CWE,
confidence. The dark slate palette is not "dark mode because tools look cool dark"; it is the
ambient condition of the work. The scanner runs alongside an IDE and a terminal, for hours, on
a screen covered in code. Low luminance reduces the contrast fight between the tool and the
code next to it, and it leaves the four severity colours as the only saturated signals on
screen — which is precisely why they mean something.

Density is the product. A reviewer triages hundreds of rows, so structure comes from
alignment, a fixed type ramp and hairline seams rather than from stacked cards. Panels are
slabs, never nested. Colour is rationed by role: cyan means interactive, green means verified
or remediated, red means the tool failed, and the severity ramp means a finding — nothing else,
ever. Motion is state feedback at 120–260ms and nothing theatrical: the progress bar, the
drawer, the sort chevron.

The system explicitly rejects what PRODUCT.md names: **hacker-terminal cosplay** (phosphor
green, glitch type, scanlines, stencil caps), the **generic SaaS analytics dashboard** (cream
and indigo gradients, hero metrics, nested cards), **scare-tool styling** (all-red dashboards,
alarm icons, severity as decoration), **redacted security-report aesthetics** that hide rather
than reveal evidence, and **confidence theatre** — no single big safety score or grade that a
heuristic scanner has not earned.

**Key Characteristics:**
- Tonal layering carries depth; shadows are reserved for genuinely floating layers.
- One cyan. Interaction, selection and focus share a single hue so "clickable" is never ambiguous.
- Severity is a slot, not a per-component colour: one definition feeds chips, dots, meters, donut, coverage cards and drawer.
- Severity is always spelled out as text. Colour is reinforcement, never the only signal.
- A fixed rem type ramp on a 16px root; no fluid display type, no clamp theatre.
- Monospace is evidence: rule ids, CWEs, paths, snippets, and every number that gets compared.

## 2. Colors

A near-black blue-slate ground, a four-step ink ramp, one cyan for interaction, and a four-level
severity ramp that is the only saturated colour allowed to speak about findings.

### Primary
- **Signal Cyan** (`signal-cyan`): the single interaction hue — primary button face, active tab underline, focus ring on inputs, sort-active chevron, brand mark stroke, progress fill, "reveal in folder" links.
- **Signal Deep** (`signal-deep`): the lower half of the primary button's 180° gradient and the progress fill's origin; the pressed, weighted end of cyan.
- **Signal Bright** (`signal-bright`): hover on the primary button and the text-level hover on links (`--accent-hover`), which doubles as the focus-ring colour.
- **Ink On Signal** (`ink-on-signal`): near-black text used *only* on top of cyan, so the primary action reads as a lit key, not tinted type on tint.

### Secondary
- **Verify Green** (`verify-green`): "no findings in this category", the remediation block in the drawer, and the zero-findings note. It means the tool checked and the code passed — the opposite of severity.
- **Fault Red** (`fault-red`): the tool's own failures — scan errors, error banners, export errors. Deliberately distinct from Critical's ember so "the scanner broke" is never mistaken for "your code is vulnerable".

### Tertiary
- **Amber** (`amber`) doubles as the Medium severity meter and the warning banner. Where it means a warning rather than a finding, it lives in a tinted banner with an icon and words.

### Neutral
- **Midnight** (`midnight`) is the page; **Console** (`console`) the header and footer ground; **Raised** (`raised`) the panel face; **Recessed** (`recessed`) input wells and table headers; **Ink Well** (`ink-well`) code snippets, progress tracks and the inset strip behind group rows. **Hover Step** (`hover-step`) is the one-step lift of Raised under a pointer.
- **Cold White** (`cold-white`) body ink; **Frost** (`frost`) secondary ink and metadata; **Steel Mist** (`steel-mist`) labels, counts, placeholders; **Dim Steel** (`dim-steel`) disabled ink only.
- **Slate Seam** (`slate-seam`) every 1px border; **Raised Seam** (`raised-seam`) borders that must survive against a lighter panel, plus scrollbar thumbs.

### Named Rules
**The One Voice Rule.** Cyan is the only interaction colour. If it is cyan and not a finding, it is clickable, selected or focused — nothing else may borrow it.

**The Severity Is Not Decoration Rule.** The four meter colours (`ember`, `blaze`, `amber`, `cool-blue`) appear only where a finding's level is being stated. They never dress a heading, a button, an icon or a panel border. An all-red dashboard is a failure of this rule.

**The Ink Matches Its Ground Rule.** Text on a tinted status surface is a lighter shade of that surface's own hue (`ember-text` on `ember-tint`, `ink-on-signal` on cyan), never the neutral ink ramp and never gray, which washes out.

## 3. Typography

**Display Font:** Inter, falling back to Segoe UI Variable Text, Segoe UI, system-ui (single family, multiple weights)
**Body Font:** Inter — same stack; hierarchy is carried by weight, size and tracking, not by a second family
**Label/Mono Font:** Cascadia Mono, JetBrains Mono, Consolas, SF Mono, ui-monospace

**Character:** One humanist sans doing all the talking, at five weights from 400 to 700, and a
terminal-grade mono for everything a reviewer has to compare or copy. The sans is quiet and
even; the mono is where the evidence lives. No serif, no decorative face — a scanner that
typesets itself like a magazine looks like it is performing authority instead of earning it.

### Hierarchy
- **Display** (700, 30px / `1.875rem`, line-height 1, -0.02em, tabular figures): the finding total in the dashboard summary strip. One instance per screen, maximum.
- **Headline** (650, 22px / `1.375rem`, 1.3, -0.015em): the empty-state invitation and the finding title in the drawer.
- **Title** (650, 17px / `1.0625rem`, 1.25, -0.01em): the product name in the app header.
- **Body** (400, 14px / `0.875rem`, 1.5): table cells, descriptions, copy. Prose blocks are capped at 78ch (footer) and 88ch (coverage summary) and use `text-wrap: pretty`.
- **Label** (600, 12px / `0.75rem`, 0.04em, uppercase): panel titles, field labels, table headers, the export label. This is the only place uppercase tracking is allowed, and it is a section marker, not a decorative kicker.
- **Mono** (400, 13px / `0.8125rem`, ligatures off): rule ids, CWEs, file paths, line numbers, snippets, progress filename.

### Named Rules
**The Fixed Ramp Rule.** Type is a seven-step rem ramp on a 16px root (12 / 13 / 14 / 15 / 17 / 22 / 30px). No `clamp()`, no viewport-linked display sizes: a tool whose numbers change size when you resize the window is a tool you cannot skim.

**The Identifier Stays Whole Rule** (`--fs-sm` mono). Rule ids, CWEs and dependency coordinates must not break mid-token at desktop widths — `A01-007` and `CWE-22` read as one unit (`white-space: nowrap` on mono cells). Below 860px the rule relaxes to `overflow-wrap: anywhere` on titles only, because a horizontal scrollbar is worse than a wrapped package name.

**The Numbers Are Monospaced Rule.** Every figure a reviewer compares — counts, percentages, line numbers, durations — uses tabular numerals. Ragged digits in a summary strip read as estimates.

## 4. Elevation

Depth is tonal, not cast. The five-step surface ramp (Midnight → Console → Recessed → Raised →
Ink Well) is the primary means of saying "this sits above that", and a 1px seam says it more
cheaply and more legibly than any shadow. Shadows exist in this system only for layers that
genuinely float above the document: the primary button's underglow, the drawer, the sticky
header's hairline. A 1px inset top-light (`--shadow-inset`) sits on panels so their top edge
catches the light rather than looking pasted on.

### Shadow Vocabulary
- **Ambient** (`box-shadow: 0 1px 2px rgba(3, 8, 18, 0.5)`): the resting lift on buttons and panels. So faint it mostly prevents edge-flicker on hover.
- **Raised** (`0 8px 24px -10px rgba(3, 8, 18, 0.7)`): hover on the primary button and other controls that momentarily sit higher.
- **Floating** (`0 28px 70px -24px rgba(3, 8, 18, 0.85)`): the drawer only. Nothing at rest earns this.
- **Top-Light** (`inset 0 1px 0 rgba(190, 215, 245, 0.05)`): paired with Ambient on every panel; the material's edge catching the room light.
- **Signal Underglow** (`--shadow-glow: 0 6px 20px -8px rgba(69, 200, 245, 0.55)`): the one coloured shadow, hover on the primary action only. It is the loudest the tool ever gets.
- **Neutral Ring** (`--ring-neutral: 0 0 0 3px rgba(255, 255, 255, 0.04)`): the hairline halo around a severity dot, so a dark meter stays readable on a dark surface.
- **Backdrop** (`--backdrop: rgba(4, 9, 20, 0.62)`): the dimming layer behind the drawer. Paired with 2px blur; it is not a surface and takes no border.

### Named Rules
**The Tonal-By-Default Rule.** Surfaces are flat at rest. Depth comes from the ramp and a hairline; a shadow appears only for a floating layer or a state change. If a panel needs a shadow to look separated, the border or the surface step is wrong.

**The Backdrop Is Dimming, Not Glass Rule.** `backdrop-filter` appears exactly twice: the sticky app header and the drawer backdrop, both at 2px–10px blur, and both to keep text legible over scrolling content. Glassmorphism as a card style is prohibited.

## 5. Components

The vocabulary is one shape language — 6px on controls, 10px on panels, pill on chips — and one
interaction grammar: hover lifts the surface one step and brightens the seam; focus draws a 2px
cyan ring at 2px offset; active presses 1px down.

### Buttons
- **Shape:** gently squared (6px, `rounded.sm`), min-height 34px so the row they sit in keeps its rhythm.
- **Primary** (`.btn-primary`): a 180° cyan gradient from Signal Cyan to Signal Deep, near-black `ink-on-signal` text at weight 700, padding `0.5rem 1.35rem`, min-height 38px — the one action on the screen allowed to be lit. Hover brightens to Signal Bright and adds the Signal Underglow.
- **Secondary** (`.btn`): Raised surface, Cold White text at 550, Ambient shadow, 1px Slate Seam border; hover lifts to Hover Step with a Raised Seam border.
- **Ghost** (`.btn-ghost`): no background or shadow at rest, Frost text; hover fills the 14% cyan tint and pulls the cyan-line border. Used for "Browse a directory…" and other reversible choices.
- **Danger** (`.btn-danger`): a two-stop ember fill (`#6f1b22` → `#55131a`) with `ember-text` — a saturated red *surface*, never red text on the dark ground, which would fail contrast and look like a label.
- **Focus:** every button inherits the global `:focus-visible` ring (2px `--focus-ring`, 2px offset). Disabled buttons drop to 50% opacity and lose their shadow; a disabled primary action always ships a visible reason (`.run-hint`) and an `aria-describedby` pointing at it.

### Chips
- **Shape:** pill (999px), 12px/600 text, padding `0.12rem 0.6rem`, 1px border.
- **Severity chips** carry the level's tint as background, its line colour as border and its text colour as ink — and the level's *name spelled out*. Colour alone is never the message.
- **Muted chip** (`chip-muted`): transparent with a seam border and Steel Mist text; used for the OWASP category tags in the empty state, where the content is a fact, not a finding.
- **The slot mechanism:** `.sev-Critical` … `.sev-Low` set `--sev`, `--sev-text`, `--sev-tint`, `--sev-line` on the element. Chips, dots, category meters, the donut, coverage cards and the risk count all consume those four variables, so a severity's appearance is defined once and no component carries a hex.

### Panels / Containers
- **Corner style:** 10px (`rounded.md`).
- **Background:** a 180° gradient from Raised to Console with Ambient + Top-Light, and a 1px Slate Seam border.
- **Shadow strategy:** tonal first — see Elevation. The border, not the shadow, is what separates a panel from the page.
- **Internal padding:** `1rem 1.5rem`; a panel never contains another panel. Sub-structure is a `.panel-title` (12px uppercase label with a hairline rule trailing it) and rows on the 4px spacing rhythm.
- **Inset strip:** group rows, code snippets and progress tracks use Ink Well with a 1px seam — the "machined groove" treatment that reads as recessed rather than raised.

### Inputs / Fields
- **Style:** Recessed background, 1px Slate Seam border, 6px radius, `0.45rem 0.65rem`, min-height 34px, 14px text. Placeholders are Steel Mist at full opacity, which clears 4.5:1 on Recessed.
- **Hover:** border brightens to Raised Seam. **Focus:** border becomes cyan and a 3px 14% cyan halo appears — a glow, not an outline shift, so it is visible against a neighbouring input.
- **Selects:** native arrow replaced with two 5px CSS triangles in Steel Mist so the control matches the ramp; `padding-right: 1.75rem` keeps the text clear of it.
- **Checkboxes:** native, tinted with `accent-color: cyan`; the label is part of the hit area with a 34px min-height.
- **Disabled:** Dim Steel text on Ink Well with `cursor: not-allowed`.

### Navigation (tabs)
- **Style:** borderless text buttons at 15px/550 in Steel Mist over a 1px baseline rule; hover brings Cold White and a Console wash.
- **Active:** Cold White plus a 2px cyan underline inset 0.7rem from each edge, and its count tinted cyan.
- **Count suffix:** every tab carries a tabular count (`213`, `10/10`) so the state of the data is legible without opening the tab.
- **Keyboard:** a real `role=tablist` with roving `tabIndex`, `aria-controls`, and Arrow/Home/End between tabs; below 860px the rail tightens its padding instead of scrolling.

### Signature: the summary instrument strip
One horizontal strip — total count in Display, four severity items as dot + name + count, and
"15 files in 0.0s" as trailing metadata — on a single Raised-to-Console slab. It replaces the
hero-metric card row PRODUCT.md rejects: the same information, one third the height, no nested
cards, and the severity dots reusing the slot variables so the strip, the legend, the category
bars, the donut and the chips can never drift apart.

### Signature: the findings grid
A bordered scroll region with a sticky header row. Sortable headers are real `<th
scope=col aria-sort>` with a button inside; the chevron is invisible until the column is active
or hovered. Rows are clickable and keyboard-operable (Enter/Space open the drawer). Below 860px
the Line, Confidence and OWASP columns drop out — the category is already the prefix of the rule
id — and the file path truncates with an ellipsis while keeping its full path in `title`.

### Signature: the finding drawer
A 580px right-side dialog over a 62%-black, 2px-blur backdrop. Severity, category and
confidence chips in the head; a 92px/1fr metadata grid for Rule, CWE and Location; the snippet
in an Ink Well `<pre>` with `overflow-wrap: anywhere`; remediation in a green-tinted block.
`role=dialog`, `aria-modal`, `aria-labelledby` on the title, Escape closes, backdrop click
closes, and the close affordance is a 30px square button with an inline SVG ×.

### Signature: coverage cards
A `repeat(auto-fill, minmax(320px, 1fr))` grid of 10 cards, each with a full border and a
severity tint fading into the panel surface (`coverage-hit sev-*`) or a plain surface
(`coverage-clean`). Status is tint + border + a spelled-out severity tally — never a coloured
side stripe, which is banned. Titles wrap with `text-wrap: balance` rather than ellipsis.

## 6. Do's and Don'ts

### Do:
- **Do** keep severity as text. Every severity signal pairs a word (`Critical`, `High`) with its colour or dot, in chips, the summary strip, the legend, the donut, coverage cards and the drawer.
- **Do** route every severity appearance through the `.sev-*` slot variables (`--sev`, `--sev-text`, `--sev-tint`, `--sev-line`). Hex values live in `:root` and nowhere else — a component with a hard-coded severity colour is a bug.
- **Do** use cyan for interaction only: primary action, active tab, focus ring, sort-active, links, progress.
- **Do** separate surfaces with the surface ramp plus a 1px `slate-seam` border; reserve shadows for the drawer, the sticky header and control hover.
- **Do** set numbers in tabular figures (`font-variant-numeric: tabular-nums`) — counts, line numbers, durations, percentages.
- **Do** keep evidence monospaced: rule id, CWE, path, snippet, filename-in-progress.
- **Do** put the reason next to a disabled control — `.run-hint` plus `aria-describedby`, as the Run button does for "Choose a source directory to start."
- **Do** honour `prefers-reduced-motion` (all durations collapse to 0.01ms and drawer/bar animations stop), `prefers-contrast: more` (borders and muted ink brighten), and `forced-colors: active` (controls re-border in `CanvasText`).
- **Do** keep body text at or above 4.5:1 and large text at 3:1 against its own background; the ink ramp's four steps are tuned for exactly that.
- **Do** use the 4px spacing rhythm (`space-1` … `space-7`) and the fluid `--gutter` rather than one-off margins; vary the rhythm (1rem inside a panel, 1.5rem between panels) instead of inflating it.
- **Do** let long identifiers wrap below 860px (`overflow-wrap: anywhere` on titles) rather than pushing the grid into horizontal scroll.

### Don't:
- **Don't** build a **generic SaaS analytics dashboard**: no hero-metric card row, no nested cards, no gradient-filled stat tiles. The summary is one instrument strip; a panel never contains a panel.
- **Don't** do **hacker-terminal cosplay**: no phosphor green, no glitch or stencil type, no scanlines, no uppercase "SECURITY" theatre. The one mono face is for evidence, not costume.
- **Don't** do **scare-tool styling**: no all-red dashboard, no alarm icons, no severity used as decoration. Red appears as a finding tint, and as the tool's own error state — never as a background mood.
- **Don't** produce **confidence theatre**: no aggregate "safety score", no grade, no letter badge. The tool reports counts by severity and its own confidence per finding, because that is all a heuristic scanner has earned.
- **Don't** do **redacted security-report aesthetics**: nothing is hidden behind a "log in to see evidence". The snippet, path, line and rule are on screen by default.
- **Don't** use a coloured side stripe (`border-left`/`border-right` greater than 1px) on cards, callouts, alerts or list items. Status is a full border plus tint plus a word — the coverage card and banner pattern is the sanctioned alternative.
- **Don't** use gradient text, `background-clip: text` with a gradient, anywhere. Gradients are permitted only as a low-contrast surface wash (panels, primary button, progress fill).
- **Don't** make glassmorphism a card style. `backdrop-filter` is for the sticky header and the drawer backdrop only.
- **Don't** put a tiny uppercase tracked eyebrow above every section. `.panel-title` is a labelled rule with a trailing hairline and appears once per panel; it is not decoration.
- **Don't** stack identical cards as a substitute for structure. The ten coverage cards are ten *different* categories with different states; the summary is a strip, not a card grid.
- **Don't** animate layout properties, use bounce or elastic easing, or exceed 260ms. Motion is `ease-out`/`ease-out-expo` on transform, opacity, colour and width.
- **Don't** rely on `title` as the only explanation of a state; the tooltip supplements a visible or accessible label, it never replaces one.
- **Don't** introduce a second accent hue "for variety". One cyan, four severity meters, green for verified, red for tool-failure. That is the whole vocabulary.
