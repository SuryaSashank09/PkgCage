# Direction C: Precision engineering instrument

## Concept
Every number PkgCage reports sits on one ruled scale from 0 to 100 with a fixed gate at 60, so a reader measures a package instead of trusting a badge. What was not measured is hatched on that same scale, so a gap in coverage can never pass for a clean reading.

## Color
All tokens use `light-dark()`; the theme radios only change `color-scheme`.

| Name | Token | Light | Dark | Use |
|---|---|---|---|---|
| Bench | `--bench` | #E6E9E8 | #151819 | page |
| Plate | `--plate` | #F6F8F7 | #1D2122 | sheets, table |
| Inset | `--inset` | #ECEEED | #25292A | axis bands, row hover |
| Ink | `--ink` / `--ink-2` | #14191A / #465052 | #E8ECEA / #A9B3B3 | text, secondary text |
| Graduation | `--grad` / `--line` | #6F7A7B / #C2C9C9 | #7F8B8B / #3B4344 | ticks and bars, hairlines |
| Datum | `--datum` | #075E73 | #7CC4D6 | the gate, primary action, focus. Nothing else. |

Severity: critical #AB1F1C / #FF8D7E, high #A34300 / #F3A45F, medium #735600 / #D8BD5A, low #465052 / #A9B3B3. Incomplete and allowlisted have no hue; they use ink. Hatch line: #A3ACAC / #566161.

Rule: a bar is neutral up to the gate and takes its severity color only past 60. Color on a scale therefore always means "this fails at high".

## Type
- Interface: Sofia Sans variable (OFL, bundled, 40 KB), then Bahnschrift, DIN Alternate, system-ui. A DIN lineage face with flagged 1 and true tabular figures.
- Evidence only: Sometype Mono variable (OFL, bundled, 17 KB), then ui-monospace, Cascadia Mono, Consolas. Used for package names, rule ids, log lines, hashes.
- Weights 400, 500, 600. Tabular figures everywhere; proportional figures only at 60px and up.

| Role | Size/line |
|---|---|
| Verdict | 72/72 |
| Hero headline, single reading | 60/60 (headline 48/48 on mobile) |
| Section heading | 36/40 (30/36 on mobile) |
| Score in a row | 20/28 numeral in a 60px row |
| Case heading | 18/28 |
| Body | 16/24 |
| Table, evidence | 14/20 |
| Notes, axis, rule ids | 12/16 |

## Spacing
Base 4. Scale 2, 4, 8, 12, 16, 24, 32, 40, 48, 64, 80, 96. Cell padding 8 by 12, sheet padding 16 or 24, section gap 64 to 80. Row height 60 on desktop. Touch targets 44 on mobile.

## Radius, border, elevation
- Sheets 4, controls and tags 2, scales and cells 0.
- One hairline (`--line`) all the way round a sheet; internal divisions use the same hairline.
- No shadows. Depth is bench, plate, inset.
- Dashed outline is reserved for values that do not count: raw points over a cap, or an unmeasured span.

## Wireframes

Landing
```
[|o|] PkgCage  Pipeline Limits Docs            Sign in [System|Light|Dark]
Plant a fake key. If it leaves,              Reads your lockfile...
the package scores 100.                      [Scan a lockfile]
+ Recorded test run ------------------- GitHub Actions run ... commit +
| 1 Key planted | Channel | 2 Install | 3 Key read | 4 Posted | 5 Set |
| from script   | Trace   |-|-------- |////////////|--------- | 100 T |
| variable      |         | execve    |/ no line  /| nothing  |     | |
| package       | Sink    |-----------|------------|-|------- | gate= |
| postinstall   |         | nothing   | nothing    | POST     |     | |
+ in order, not to a time scale; two clocks, no interval ------------+
Report sample > How points become a score > CI setup > Pipeline > Limits
```

Scan screen
```
Scan a lockfile
+ Input ----------------------------+ Run conditions -----------------+
| [Choose file] or [paste]          | Threshold  0 ----|60------ 100  |
| Filename   [package-lock.json  ]  | Sandbox    (o) run ( ) skip     |
| Label      [                   ]  | Network    (o) online ( ) offline|
| error: line and field, inline     | Fixtures   4 demo files         |
+-----------------------------------+---------------------------------+
[Start scan]   Skipping the sandbox hatches that span in every row.
Progress: 1 Parse  2 Fetch  3 Reputation  4 Static  5 Sandbox  6 Score  7 Report
          done     done     running       waiting   waiting ...
```

Report and finding
```
Fail (72px)                       | Scan       scan_demo_pr42_fail
two packages at or past the gate  | Threshold  High, 60 and above
Critical 1  High 1  Medium 2  Low 12 | Incomplete 1  Allowlisted 1
Package          Score  0......|60....100  Severity Role Status Rules
lodah@4.17.21      100  =======|########|  Critical ...
chalks@5.3.0        59  ==|=|==|..         Medium   ...
native-fsevents     10  =|/////|////////|  Low      [Incomplete]
--- finding panel (right side, or full screen on mobile) ---
lodah@4.17.21     100   large scale, one segment per signal
signal | rule id | points | evidence (mono) | what to do
channels: Reputation measured, Static measured, Sandbox measured
```

## Signature: the score rule
A horizontal scale, 0 to 100, ticks every 5, gate line at 60. Its axis is the table column header, so one gate line drops through every row and the eye finds failures by crossing it. It comes straight from the scorer: signals carry fixed points, points add up, reputation only sums stop at 59, a canary leak forces 100, the threshold decides the exit code.

| Mechanism | Drawing |
|---|---|
| points add | bar cut into one segment per signal |
| capped at 59 | solid to 59, dashed outline on to the raw value |
| forced to 100 | one uncut bar, raw value in text because it is off the scale |
| not measured | hatched, dashed span from the known reading to 100 |
| zero | jaw at 0 with the words "no findings" |

The vertical version is used once per view, for a single reading (hero, finding panel). Scales are `aria-hidden`; the number, note, severity and status carry the same facts as text. In the recorded run the same hatch marks the key read that the trace cannot see.

All scales in one view must share left and right edges. Segment cuts must come from finding points in report data, never from estimates. Segment cuts on this page come from the points field of the demo report, and the individual values are not printed.

## Severity encoding
Glyph is a 16px square filled to its level, 1.5 stroke, so it reads without color.

| State | Color | Shape | Label | Pattern |
|---|---|---|---|---|
| Critical | red | square, full | Critical | solid bar past the gate |
| High | burnt orange | square, two thirds full | High | solid bar past the gate |
| Medium | ochre | square, half full | Medium | bar stays neutral, short of the gate |
| Low | slate | square, filled at the base | Low | bar stays neutral |
| Incomplete | none, ink reversed | dashed square with a slash | Incomplete, plus the reason | diagonal hatch from the reading to 100, "not measured" tag, lighter score, "partial reading" note |
| Allowlisted | none, ink | outlined square with a check | Allowlisted | score and bar unchanged; the exception never edits the reading |

Incomplete is the only status set as a reversed tag, so it is the loudest item in its column.

## Responsive
- 1241 and up: full matrix and table; the scale column narrows below 1400.
- 1240 and down: the run becomes a numbered list, empty channel cells drop out, table rows restack with a full width scale under the shared axis. No sideways scrolling.
- Table roles are declared in markup so restacking keeps table semantics.

## Motion
None. In the app, a scale may draw once from 0 to its reading in 200ms, off under `prefers-reduced-motion`.
