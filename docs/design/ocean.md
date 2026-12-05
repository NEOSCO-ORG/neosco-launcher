# Ocean workspace design

The launcher workspace follows the Ocean palette and visual grammar from
T3 Code (MIT). Only color tokens and layout principles are reused; no T3 Code
source is included.

## Layout

```text
top bar            52px
global rail        52px
environment pane   228px
application pane   304px
detail pane        fluid
```

## Typography

- UI: Inter Variable, with system sans fallback
- Mono: SF Mono, Menlo, Consolas fallback
- 11px metadata, 12px labels, 14px body, 16px titles, 20px page titles
- 1.4–1.5 line height

## Icons

- 16px default
- 20px navigation
- 14px inline
- 1.5px stroke
- rounded line icons

## Light palette

```css
--canvas:         oklch(0.974199 0.002856 241.597);
--sidebar:        oklch(0.939254 0.011930 241.729);
--surface-raised: oklch(0.951058 0.002962 258.339);
--border:         oklch(0.867646 0.013482 252.362);
--text:           oklch(0.222003 0.034790 328.979);
--text-muted:     oklch(0.541555 0.017468 323.531);
--accent:         oklch(0.536684 0.120219 247.010);
--accent-fg:      oklch(0.990339 0.008411 325.640);
```

## Dark palette

```css
--canvas:         oklch(0.242641 0.024125 250.573);
--sidebar:        oklch(0.290387 0.032043 247.274);
--surface-raised: oklch(0.348439 0.019942 253.696);
--border:         oklch(0.438653 0.039496 245.440);
--text:           oklch(0.990339 0.008411 325.640);
--text-muted:     oklch(0.652227 0.011490 273.310);
--accent:         oklch(0.758933 0.105833 241.548);
--accent-fg:      oklch(0.222003 0.034790 328.979);
```

Status colors use emerald, amber, red, and blue semantics; they are not used
for decoration.

## Shape

- 6px inputs/buttons
- 9px panels
- 12px dialogs
- 999px pills
- 1px borders, subtle shadows
- 4/8/12/16/24/32 spacing scale
