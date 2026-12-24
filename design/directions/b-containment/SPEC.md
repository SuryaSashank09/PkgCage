# Direction B: air gapped containment facility

## Concept

The page is the host, and the sandbox is a walled room drawn on it in plan view, with wall thickness showing how hard each boundary is. Anything that crosses a wall is a labeled plate sitting on that wall, so a reader can check what went in, what came out, and what has no way out.

## Color

Every token is one `light-dark()` pair. The theme switch only sets `color-scheme`.

| Name | Token | Light | Dark | Use |
|---|---|---|---|---|
| Enclosure grey | `--host` | `#D8DCD7` | `#151A1B` | Page, the host zone |
| Panel grey | `--panel` | `#ECEEEA` | `#1E2526` | Tables, verdict, plates |
| Wall | `--wall`, `--ink` | `#12181A` | `#ECEEEA` | Walls, text, primary button |
| Floor yellow | `--sbx` | `#F0BB2F` | `#DCA71F` | Only where package code runs, and rules from that stage |
| Sink petrol | `--sink` | `#1D4552` | `#1D4552` | Only the sink |
| Open blue | `--open` | `#10508C` | `#8FC4F5` | Unfinished work, focus ring |

Support: muted text `#465150` / `#A9B3AF`, line `#A9B1AC` / `#3B4646`, edge `#5F6B69` / `#7C8886`, incomplete floor `#D3E0EA` / `#1A2D3C`. Text on yellow is always `#12181A`, text on petrol `#F1F4F2`.

Severity: critical `#A8141A` / text `#FF8F84`, mark `#EF4A42`, fill `#C42A28`; high `#8A3D00` / `#F7AE78`; medium `#5C4A3A` / `#D2BDA8`; low `#465150` / `#A9B3AF`. The ramp loses saturation as it falls. Medium is brown, not amber, because yellow already means the sandbox.

There is no green pass color. A clean result uses ink text with the words "No findings".

## Type

- Interface: DINish 400, 500, 600. It is an open cut of the DIN lettering used on German road and plant signs. Fallback: Bahnschrift, DIN Alternate, Segoe UI, sans-serif.
- Evidence only: Overpass Mono 400, 600, from the highway sign family. Fallback: Cascadia Mono, SF Mono, Menlo, Consolas, monospace. Ligatures off, so logs read character by character.
- Both are SIL OFL, latin woff2, with licenses in `fonts/`.

| Role | Size / line | Weight |
|---|---|---|
| Verdict word | 72/72, mobile 60/60 | 600 |
| Page headline | 60/60, mobile 48/48 | 600 |
| Section heading | 36/40, mobile 30/36 | 600 |
| Room name, sub heading | 24/32 | 600 |
| Lead | 18/28 | 400 |
| Body, step title | 16/24 | 400, 600 |
| Evidence, meta | 14/20 | 400 |

## Spacing

Base 4. Scale 2, 4, 8, 12, 16, 24, 32, 40, 48, 64, 80, 96. Page gutter 40, mobile 16. Room padding 24 and 32. Table cells 12 by 16. Sections 64 to 96.

## Radius, border, elevation

- Radius is 0 everywhere. Rooms, plates and controls are cut square, so there is no nested radius to compute.
- Wall thickness has meaning: 1px is the host, 8px is an inner wall with a door, 16px (12px on mobile) is the outer wall with no route out.
- Dashed 2px means something is missing: an event the trace could not see, or a scan that did not finish. It is never decoration.
- No shadows. Depth is the step from host to panel. In dark, a 2px ink line separates the light wall from the floor.

## Landing page

```
[C PkgCage]                 Pipeline Limits Docs Sign in  [System|Light|Dark]

Install it          Recorded test run            Actions run, date, commit
in a sealed         ####[v Package archive copied in]#####################
room first          # Sandbox (yellow)              | Sink (petrol)      #
                    # 1 Fake key planted            | 4 Key arrives      #
Lead text           # 2 Install starts    logged    |   timestamp_ms     #
                    # 3 Key is read    - - - - - [36 bytes ->] canary    #
[Scan a lockfile]   #   Not logged     - - - - -    |   action           #
                    ##############################[v Sink log copied out]#
+-----------------------------------------------------------------------+
| Host            5 Finding raised          6 A scan would fail         |
+-----------------------------------------------------------------------+
Report section
Pipeline: 1 | 2 | 3 | 4 |## 5 ##| 6 | 7
What crosses each wall              Where the walls stop
```

## Scan screen

```
+ side nav +----------------------------------------------------------+
| Overview | Scan a lockfile                                          |
| Scan     | +-- Host -----------------+   #### Sandbox ############  |
| Report   | | File    [choose]        | > # Runs npm, PyPI         #  |
| Sandbox  | | Name    [            ]  |   # [x] Run the sandbox    #  |
| Policy   | | Content [            ]  |   ##########################  |
| ...      | | [ ] Offline             |                              |
|          | +-------------------------+   [Scan a lockfile]           |
|          | Error: line 14, field "version" is missing. Fix, resubmit |
+----------+----------------------------------------------------------+
```

- Sandbox off: the room loses its yellow floor and gets a dashed wall and the words "Sandbox off. Results will be incomplete."
- Loading: the seven stage strip. Finished stages carry the word "done", the current one "running". No percentage.
- Empty: the room outline with "No scan yet" and the primary button.

## Report and finding screen

```
+--------+ Scan, lockfile, threshold    | 16 packages: # H M: |||||||||||[ ]
| Fail   +-------------------------------------------------------------------
| exit 1 | [ ] 1 package is incomplete. Treat it as unchecked, not as clean.
+--------+-------------------------------------------------------------------
Package      Score   Severity    Role    Status        Rules
...                                      [Incomplete]  dashed row, blue floor

Finding drawer
+--------------------------------------------+
| lodah@4.17.21       # Critical  100        |
| Found on the host                          |  panel floor: REP and STA rules
|   rule, points, code snippet               |
| ## Found in the sandbox ################## |  yellow floor: SBX rules, trace
| ## Received by the sink ################## |  petrol floor: request record
| Allowlist form (never for a canary leak)   |
+--------------------------------------------+
```

Verdict header: fail is a red block, pass is a panel block with an ink border, incomplete is a blue floor with a dashed border and the word "Incomplete" where the verdict goes.

## Signature element

The containment plan: one 16px wall around two rooms, with crossing plates on the wall. It comes from the runner, which creates an `--internal` Docker network holding only the sandbox and sink containers, copies the archive in, and copies the sink log out. The same code repeats at three sizes: the hero plan, stage 5 in the pipeline, and the yellow or petrol floor behind evidence in a report, which tells you where that evidence was collected.

## Severity encoding

The mark is a piece of wall. A thicker wall is a worse result.

| State | Color light / dark | Shape | Label | Pattern |
|---|---|---|---|---|
| Critical | `#A8141A` / `#EF4A42` | Solid 16px block | Critical | Solid |
| High | `#8A3D00` / `#F7AE78` | 8px bar | High | Solid |
| Medium | `#5C4A3A` / `#D2BDA8` | 4px bar | Medium | Solid |
| Low | `#465150` / `#A9B3AF` | 2px bar | Low, or "Low so far" if incomplete | Solid |
| Incomplete | `#10508C` / `#8FC4F5` | Four open corners, no wall | Incomplete, filled tag plus reason | Dashed outline on a blue floor |
| Allowlisted | Ink | 4px bar with a gap, a door held open | Allowlisted | Broken bar, severity kept |

Incomplete and allowlisted are states on top of a band, so both are shown next to the severity and never replace it.

## Limits of this direction

- Yellow is reserved. Any other warning needs words and ink, not amber.
- `light-dark()` and `:has()` need a 2024 or newer browser.
- Mobile table rows become blocks. ARIA table roles in the markup keep the semantics.
