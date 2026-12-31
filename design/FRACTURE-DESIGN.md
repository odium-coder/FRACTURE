# FRACTURE · Desktop identity and interaction notes

An offline workbench for inspecting a file; not an “all clear” dashboard. The brand is an ivory skull split by angular negative space. Red belongs to explicitly named findings, not to the wordmark or to the blank screen.

## Native desktop layout (DIPs at 100%)
- 8-DIP base rhythm. Outer margin 32 at 960px+, 24 on smaller windows; content gap 16; panels 20–24 internal padding; 1px hairlines; 3–4px corner radius.
- Compact top strip: 32px icon, FRACTURE wordmark, RU/EN language switch aligned right. Actual window chrome stays native. No fake titlebar icons in live controls.
- Main heading and short plain-language sentence; full-width 'Выбрать файл' / 'Choose file' action as the most obvious control (button itself compact). Never indicate drag-and-drop unless it works. After choosing, show basename, size and plain current state. Copyable hash should wrap onto two lines instead of overflowing.
- When separate capabilities exist: clearly distinguish static file information from local scanner verdicts and imported guest activity. Only show the sections backed by real commands. Real guest data belongs after a run or import, not as fictional detections in the empty screen.
- Report export/control must reflect actual file state; read status labels before interpreting colors. Missing engines and unrecorded guest activity are unknown, not favorable findings. If a package is only prepared for a guest, say that it is prepared, not that a run was observed. Do not show threat percentages or fabricated grades.

## Tokens
| Role | Value |
|---|---|
| Window | #0C0D0F |
| Surface (cards, selected nav) | #16181C |
| Inset | #101114 |
| Hairline and border | #292C31 |
| Primary type + light CTA | #EAE8E3 |
| CTA text | #111216 |
| Secondary copy | #A3A6AE |
| Focus ring | #CFD6E0, 2px |
| Confirmed detection / destructive action | #FF6858, accompanied by label/icon |

Use Segoe UI Variable or Segoe UI (system fallback), Consolas for hashes. Heading: 28/34 semibold. Wordmark: 18/24 semibold, modest tracking. Section: 16/22 semibold. Normal copy: 14/20. Technical metadata: 12/18. No gradients, scan rings, fake scrolling terminals or greys so light that they compete with the file action.

Default hotkeys: only advertise supported keys. Keep a visible keyboard focus on buttons and language controls, a logical Tab order, and system colors in High Contrast. Keep actionable controls at least 36 DIP tall; use 44 for the file control. Let Russian strings expand ~30%, never clip. At 125–200% DPI stack long detail cards; scrolling is preferable to losing controls.

## Asset inventory
- `fracture-mark.svg`: editable, original vector; dark tile with transparent corners.
- `FRACTURE-avatar.png`: 1024-square RGBA artwork exported from that vector.
- `fracture.ico`: verified 16, 24, 32, 48, 64, 128, 256 pixel frames; same file integrated as `../assets/fracture.ico`.
- `fracture-icon-preview.png`: 256px inspection copy.

The vector avatar is original artwork, not an ImageGen output or an operational UI screenshot.
