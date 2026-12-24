# PkgCage design system

Status: built on branch `redesign`. It combines direction A, the evidence file, with two references the project owner chose: a particle animation driven by scroll and cursor, and a black page with large left aligned type and one red button. Direction scores are in [design/REVIEWS.md](design/REVIEWS.md).

## Idea

Every line on screen says who recorded it. When nobody recorded something, the gap keeps its place and says why it is empty. A gap can never look like a pass.

The idea comes from how PkgCage works: findings belong to a stage, the trace and the sink are separate witnesses, and an unfinished check is `incomplete`.

The picture that carries it is **the package**: a box made of points, with something red inside. The cursor is an inspection lens. Points under it move to its rim, so you can see in. On the landing page the same points become each step of one recorded run. In the workspace, the Overview shows the selected scan with the same box.

| Shape | Where | Meaning |
| --- | --- | --- |
| Box with red inside | Landing hero, Overview | Something reached the limit |
| Box with pink inside | Overview, a running scan | Not fully checked |
| Empty box | Overview | Nothing reached the limit, and all source code was read. Never called safe |
| Key | Step 1, sign in | The planted fake key |
| Open box | Step 3 | The install script starts |
| One solid line over a dashed outline | Step 4 | The trace held one line. The key read was not in it |
| Sink | Step 5 | Where the key turned up |
| 100 | Step 6 | The score for a leaked key |
| Dashed outline | Closing statement | The place kept for a missing record |

## Color

Colors are CSS custom properties in `frontend/styles/tokens.css`. The switch offers Auto, Light and Dark. Auto follows the system. The choice is saved in the browser and applied before the first paint.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `stage` | `#D8E0DD` | `#050706` | Behind the points |
| `board` | `#D8E0DD` | `#0B100F` | Page |
| `sheet` | `#F7F9F8` | `#161D1B` | Panels, rows, forms |
| `well` | `#E6EBE9` | `#202927` | Table headers, code, hover |
| `hairline` | `#C3CCC9` | `#2F3B38` | Dividers only |
| `edge` | `#5F6D69` | `#72827D` | Input and control borders |
| `ink` | `#15201E` | `#EEF3F1` | Text, underlined links, primary button in the workspace |
| `ink-2` | `#3F4C49` | `#A9B6B2` | Secondary text |
| `focus` | `#203F90` | `#A9BEFF` | Focus ring |
| `red` | `#C81B1C` | `#C81B1C` | The one call to action, public pages only, white text |
| `logged` | `#263633` | `#3B4C47` | Tab for recorded evidence |
| `canary` | `#F6DD4D` | `#E8CD42` | A planted key and the finding it causes, text `#17180C` |
| `gap` | `#F1C3D6` | `#4D2139` | Missing record, text `#481230` / `#FAD3E4`, edge `#8F2E61` / `#DC82AE` |
| `fail` | `#A41C1C` | `#B3261E` | Fail block, white text |

In the workspace, red only means failure, so the primary button there is ink.

Reserved: canary yellow is never a general warning, and gap pink is never decoration. Green is not used, because no result proves a package safe.

Measured in the browser on every route: the lowest text contrast is 5.79:1. Marks, control edges, focus rings and gap edges are at least 3:1 on every surface they use.

## Severity and state

Labels are always ink colored text. Only the mark carries color, so meaning never depends on it.

| State | Mark light | Mark dark | Shape | Label |
| --- | --- | --- | --- | --- |
| Critical | `#A41C1C` | `#FF6A5E` | Filled octagon | Critical |
| High | `#A84A00` | `#F3A764` | Filled triangle | High |
| Medium | `#6F5600` | `#D9BD58` | Half filled diamond | Medium |
| Low | `#4A5A5F` | `#A9B8BD` | Open circle | Low |
| Incomplete | `#8F2E61` | `#DC82AE` | Broken square with slash | Incomplete, with severity shown as "Low so far" |
| Allowlisted | `#0C595C` | `#7FCDC9` | Tag with a hole | Allowlisted |

| Verdict | Treatment |
| --- | --- |
| FAIL | Solid red block. Names the packages that reached the threshold |
| INCOMPLETE | Gap block with a dashed edge, same size as FAIL. Names what did not run |
| PASS | Outlined sheet block with ink text. Always lists what was not checked |
| PASS with incomplete packages (policy allows it) | Outlined block joined to a gap block: "Pass by policy, 2 packages not fully checked" |

Stage cells show rule IDs or one of: "No finding", "Not run", "Source not read", "Name checked only", "Not confirmed". On phones, a package without findings lists its missing checks in one line.

The Report folds packages without findings into one row, which names the checks they missed. Scan names never carry a verdict, because it can differ from the scan's own.

## Type

- Interface: Archivo variable. Evidence: Red Hat Mono, only for values copied from a log, lockfile, rule or script. Both use the Open Font License and are served from our own origin.
- Sizes in rem: 12/16, 14/20, 16/24, 18/28, 20/28, 24/32, 30/36, 36/40, 48/48, 60/60, 72/72. Landing headlines scale with the window, up to 120.
- Weights 400 to 600. Headings use the narrow width (66 to 85 percent). Sentence case, no italics.
- Scores are 20/28 with tabular figures.

## Space and shape

- Spacing: 2, 4, 8, 12, 16, 24, 32, 40, 48, 64, 80, 96. Container 1360. One page gutter, `--gutter`, for the header, the story and every section.
- Radius 4 on sheets, tabs and controls, 2 on marks, 0 on the red button. No shadows: board, then sheet, then well.
- Dashed edges mean "missing" and nothing else.
- Targets are at least 44 by 44 on mobile.

## Core components

- **Stage.** `scene.js` draws up to 14,000 points in plain WebGL, 7,000 on small screens and in the workspace. It stops when off screen or in a hidden tab. Without WebGL it draws one still frame. Screen readers skip it, and every fact is also text.
- **Result.** The verdict block next to the box for the selected scan, on Overview.
- **Source tab.** Attached to a line of evidence: Test script, Trace, Sink, Static, Reputation, Scoring rule. Filled when logged, outlined when it is setup or a rule.
- **Gap card.** Says what is missing, why, and what stands in for it. Used for the untraced key read, incomplete packages, timeouts, missing Docker, `--no-sandbox`, and known limits.
- **Results table.** Sorted by score. Columns: Package, Score, Severity, Reputation, Static, Sandbox, Status. The package name is a button that opens the evidence drawer. On mobile, name and score lead, status comes first for incomplete rows, and empty stages collapse to one line.
- **Score rule** (from direction C). In the drawer only: a 0 to 100 scale with each signal's points, the cap at 59 or the forced 100, and the gate read from policy (80, 60 or 30). Points past the gate use a taller bar as well as color.
- **Sink record** (from direction B). Field and value pairs for destination, request, match, encoding and action.
- **Dependency graph.** Same marks and gap treatment as the table, in both themes.

## Async states

| State | Treatment |
| --- | --- |
| Loading | Static outlines in the shape of the result. A scan shows one line, "Scan running", with elapsed time, and the box after 0.7 seconds. The API sends no stage progress, so none is shown |
| Empty | One sentence on what belongs here and one action |
| Error | What failed, the line or field if known, and how to recover. Input is kept |
| Incomplete | Gap treatment, never the pass treatment |

## Motion

- One curve, `cubic-bezier(0.22, 1, 0.36, 1)`. 200 ms for color, 500 ms for movement. Transform and opacity only.
- The landing page has one entrance, about 2 seconds long. The page is never hidden for more than 2.5 seconds, even if a library fails to load.
- Scrolling moves the points through the six recorded steps. Previous and Next buttons do the same, and six bars show the position. Every page with a moving scene has a Pause button. The choice is saved and applies to all of them.
- One large statement reveals word by word. Other sections don't animate.
- With `prefers-reduced-motion` there is no entrance, spin, smooth scroll or library download. Shapes switch without a transition.
- GSAP 3.15.1 (entrance) and Lenis 1.3.32 (scrolling) are copied into `frontend/vendor/` and load on the landing page only. No CSP change was needed.

## Accessibility

- Forced colors: real borders on buttons, tabs and swatches, and gaps keep their dashed edge.
- Real tables with scoped headers. On phones, rows restack as cards with their labels.
- The evidence drawer scrolls by keyboard. The graph moves with buttons as well as dragging, and a node that gets focus moves into view.
- Errors point to their field with `aria-describedby`. After an action, focus returns to the control that started it.
- The scan picker changes the scan in place. It never moves the page or the focus.
- Focus ring 3px with a 2px offset. Skip link. Text can double in size without overlap.
- Theme values are also written without `light-dark()` for older browsers.

## Copy rules

- Plain verbs. No "exhibit", "filed" or "on file".
- Say "if the sink matches a fake key", not "if a key leaves".
- Label recorded, simulated and rule based content each time it appears.
- Never publish detection rates, customers, prices or certifications on the landing page.
- Label replayed demo runs as simulated even while Docker is running.
- Don't say that roles restrict anything, that a real scan reads source outside npm and PyPI, or that a pull request can't change its own rules.
- State these limits: syscall tracing is partial (lines from child processes are not recorded), the pull request gate does not run the sandbox, runtime analysis covers npm and PyPI only, and HTTPS bodies are not decrypted.
