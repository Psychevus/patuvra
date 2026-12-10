# Patuvra: identity

**Patuvra** is an infrastructure operating environment, published by **Psychevus**. It is available as
Patuvra Community and Patuvra Pro; the edition line is not final. Website: psychevus.com/patuvra.
Status: private development identity. Professional trademark clearance, at minimum EUIPO, DPMA, WIPO
and USPTO in classes 9, 42 and 45, comes before any registration or launch
(docs/research/2026-12-patuvra-clearance.md, private).

## Name
*Patuvra* is a coined name built on the Old Persian verb form **pātuv**, "may he protect". The word
appears in Darius I's inscription DPd at Persepolis, which asks that the land be protected. The ending
*-ra* is invented. Describe it as **inspired by** *pātuv*, never as a word that means "may it protect".

Pronunciation: **pa-TOO-vra**. Spell it out where it is said aloud. Spoken forms drift towards
"Patura" and "Patubra".

## Mark: the deployable p
A bold lowercase **p** with a deliberate interruption: software in motion.
- **The core:** the p forms a stable, self-contained silhouette, the platform on your own server.
- **The seam:** a diagonal cut (about 34 degrees) separates the platform from its deployable component.
- **The live module:** one lime segment below the seam signals release, readiness and live infrastructure.

Master geometry (`assets/mark-*.svg`, units): bowl width 302, overall height 426, counter diameter 113, module
width 96, cut about 34 degrees. Clear space X = 48 (half the module width) on every side of the full silhouette,
module included. Minimum size: 24 px mark height for lockups; at 16 px use the dedicated favicon. Print minimum:
8 mm mark height.

Keep the signature intact: never close the seam, recolour outside the approved variants, stretch, outline, add
effects or extra symbols.

### Lockups
The wordmark is lowercase `patuvra`, outlined from Lexend Exa (OFL) at weight 425 and spaced to the selected
design. Horizontal lockup for navigation, stacked lockup for brand-led surfaces, wordmark alone where the mark
is already present.

| File | Use |
|---|---|
| `docs/brand/patuvra-mark.svg`, `patuvra-mark-dark.svg` | Horizontal lockup for light and dark backgrounds (README) |
| `docs/brand/assets/mark-{dark,light,mono-black,mono-white}.svg` | The mark alone |
| `docs/brand/assets/horizontal-*.svg`, `stacked-*.svg`, `wordmark-*.svg` | Lockups, in the same four variants |
| `docs/brand/assets/app-icon.svg`, `app-icon-light.svg`, `app-icon-*.png` | Rounded-square app icon (1024, 512, 192, 180 px) |
| `console/icon.svg` (= `assets/favicon.svg`), `assets/favicon.ico`, `favicon-*.png` | Favicon, 16 to 64 px |
| `docs/brand/assets/tokens.css` | Colour, type, radius and motion tokens |
| `docs/brand/social-preview.png` | 1280x640 card for the repository's social preview (GitHub > Settings > Social preview) |
| Bridge `brandMark()` (console/app.js) | The mark in the console: the p in the text colour, the module in `--signal` |

Dark assets are for dark backgrounds; light assets use dark olive for the module; mono assets are for
one-colour use. SVGs are paths with transparent backgrounds, except the app icons.

## Colour
Dark first. Night is the environment; lime is reserved for live, primary and intentional states: the primary
action, the online indicator, the selected state, what is serving.

| Token | Value | Role |
|---|---|---|
| Night | `#0a0a0b` | background |
| Surface | `#141416` | raised surfaces |
| Border | `#303034` | hairlines |
| Off-white | `#f4f3eb` | ink, the p |
| Muted | `#a0a0a3` | secondary text |
| Live lime | `#c5f82a` | the module, live and primary states (on dark only) |
| Dark olive | `#536900` | the lime's role on light surfaces |

Never set bright lime as text on off-white; use dark olive or black. Bridge keeps its state colours beside
these (sand waiting, coral failing, lilac running); every text colour meets WCAG AA (4.5:1) in both themes. The
console's tokens (console/app.css) are the source of truth.

## Type
- **Product (Bridge):** Inter (OFL), subset and served by Bridge itself as `bridge-sans.woff2`: nothing loaded
  from elsewhere. Technical data in JetBrains Mono where installed, else the system monospace.
- **Website and print:** Inter and JetBrains Mono for Latin, Vazirmatn for Persian. Medium for controls, semibold
  for labels, bold for hierarchy. Scale: display 48/56, heading 32/40, section 24/32, body 16/24, label 12/16,
  code 13/20.

## Motion and interaction
- **The release gesture.** The module approaches the seam and settles into its resting gap: 240 ms,
  `cubic-bezier(.2, .8, .2, 1)`, no looping, nothing under reduced motion.
- **Things settle; they do not bounce.** Ease-out curves only, under 250 ms, and nothing moves
  without a cause.
- **Evidence fills in the direction of causality:**
  - a proof chain lights up left to right (running, then backed up, then restore proven);
  - a request-path lens reads from the visitor to the container.
- **Explanations sit one click away.** Reasons and evidence open in place, so nobody is sent to
  another page to understand what they see.
- **Keyboard-first.** Every view is reachable by keyboard: `⌘K`, then `g o / a / d / p / s / i / r / l`.
- **Honest states.** A step that is not proven looks unfinished (dashed), never green.
