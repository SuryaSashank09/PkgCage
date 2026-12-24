# Direction A: forensic evidence file

## Concept
Every line in PkgCage is an exhibit, and every exhibit carries a tab that names who recorded it: test script, trace, sink, findings, or scoring rule. When nobody recorded something, a pink out card holds its place and keeps its exhibit number, so a gap can never read as a clean result.

Metaphor source: records rooms put an "out" card on the shelf where a file is missing. The colors come from archive board, white copies, yellow (canary) copies and pink copies of multipart forms.

## Color
Tokens are CSS custom properties written with `light-dark()`. The theme switch only sets `color-scheme` through `:root:has(#theme-dark:checked)`.

| Name | Token | Light | Dark | Use |
|---|---|---|---|---|
| Archive board | `--board` | #C9D2CF | #0E1413 | Page ground |
| White copy | `--sheet` | #F7F9F8 | #1A2321 | Sheets, leaves, rows |
| Record ink | `--ink` | #15201E | #E7EEEC | Text. Secondary text: #3F4C49 / #A9B6B2 |
| Carbon | `--carbon` | #203F90 | #B4C5FF | Primary action, links, focus ring. Nothing else |
| Canary copy | `--canary` | #F6DD4D | #E8CD42 | The planted key and the finding it sets off. Text on it: #17180C |
| Pink copy | `--pink` | #F1C3D6 | #4D2139 | Out cards. Edge #8F2E61 / #DC82AE, text #481230 / #FAD3E4 |

Support: logged tab #263633 / #D3DEDB, header well #E6EBE9 / #25302D, hairline #C3CCC9 / #35423F, control edge #5F6D69 / #72827D. FAIL block #A41C1C / #A3231F with white text.

Two reserved colors: canary is never a warning, pink is never decoration.

## Severity and state encoding

| State | Light | Dark | Shape | Label | Pattern on the card strip |
|---|---|---|---|---|---|
| Critical | #A41C1C | #FF9389 | Filled octagon | Critical | Solid fill |
| High | #A84A00 | #F3A764 | Filled triangle | High | Diagonal stripes |
| Medium | #6F5600 | #D9BD58 | Diamond, lower half filled | Medium | Horizontal bars |
| Low | #4A5A5F | #A9B8BD | Open circle | Low | Outline only |
| Incomplete | #8F2E61 | #DC82AE | Broken square with a slash | Incomplete | Taller pink card, dashed edge |
| Allowlisted | #0C595C | #7FCDC9 | Tag with a hole | Allowlisted | Keeps its severity pattern, tag in the tally |

Incomplete and allowlisted are flags on top of a severity band, so the tally lists them apart from the four bands.

Verdict block: FAIL is a solid red block. INCOMPLETE is an out card, pink with a dashed edge, at the same size. PASS is an outlined white copy block with ink text, and it always states what was not checked. No green anywhere.

## Type
- Interface: Archivo variable (OFL, bundled, 90 KB). One family. Width does the work that a second face would do: 68% to 85% for headings and exhibit numbers, 100% for text and controls.
- Evidence: Red Hat Mono variable (OFL, bundled, 22 KB). Only for values copied from a log, lockfile, rule or script.
- Stacks: `"Archivo", "Franklin Gothic Medium", "Segoe UI", sans-serif` and `"Red Hat Mono", "Cascadia Mono", Consolas, monospace`.

| Role | Size | Weight | Width |
|---|---|---|---|
| Hero | 72/72, mobile 48/48 | 600 | 68% |
| Verdict | 60/60 | 600 | 72% |
| Section heading | 48/48, mobile 36/40 | 600 | 72% |
| Exhibit number | 30/36 | 500 | 68% |
| File title, reason | 24/32 | 600 | 80 to 85% |
| Lede | 18/28, mobile 16/24 | 400 | 100% |
| Leaf title, body | 16/24 | 600, 400 | 100% |
| Record text, table | 14/20 | 400 to 600 | 100% |
| Tab detail, column head, note | 12/16 | 400 to 500 | 100% |

Sentence case. Uppercase only for literal output such as FAIL and rule IDs.

## Space, radius, edges
- Base 4. Scale: 2, 4, 8, 12, 16, 24, 32, 40, 48, 64, 80, 96.
- Container 1280, page margin 80, then 32 under 1240, then 16 under 720. Sheet padding 24, mobile 16.
- Radius 4 on sheets, tabs, buttons and out cards. 2 on marks and the verdict block. Nothing larger.
- No shadows. Depth is board, then sheet, then well.
- Hairlines separate rows. Dashed edges mean "missing" and are used for nothing else.
- Out cards stick out past the left edge of their sheet: 24 on landing, 16 in tables, 8 on mobile.

## Signature: the out card
Source mechanism: `analysis_status: incomplete` with its `incomplete_reason`, the blind spots of the syscall trace, and the pull request gate that never starts the sandbox.

Anatomy: the position or number the record would have had, what is missing, why, and what stands in for it if anything does.

Appears as: exhibit 4 in the recorded run, the whole row for `native-fsevents-mac`, one card on the 16 card strip, the three limits filed under step 5, and in the app for timeouts, missing Docker and `--no-sandbox`.

"Not run" and "No finding" are different values. The fixture marks chalks, axois, express and lodash as complete with `sandboxed: false`, so their sandbox cell reads "Not run".

## Wireframes

Landing, 1440
```
PkgCage                       Pipeline  Limits  Docs  Sign in   Auto Light Dark
Let the package        +--------------------------------------+
steal a fake key       | Recorded test run     Exhibits 1 to 7|
before it meets        | 1  Fake key planted                  |[Test script]
a real one             | 2  Package put in place              |[Test script]
                       | 3  Install starts                    |[Trace  t_ms ]
Lede                 +-- 4  Key read: nothing on file ----------- No source --+
[Scan a lockfile]    +--------------------------------------------------------+
                       | 5  Fake key arrives at the sink      |[Sink        ]
Key to the             | 6  Finding filed                     |[Findings    ]
four marks             | 7  What the rule does with it        |[Scoring rule]
                       +--------------------------------------+
Then: report file, step register with the three limits, CI steps, footer
```

Scan screen
```
Sidebar | Open a new file
        | +- Lockfile ------------------------+  What this file will hold
        | | [Choose file]  or paste contents  |  1 Parse lockfile      [will run]
        | | Name   Label                      |  2 Fetch, verify hash  [will run]
        | | Error: line 14, field "version"   |  3 Reputation          [will run]
        | +-----------------------------------+  4 Static analysis     [will run]
        | [ ] Skip the sandbox               +-- 5 Sandbox and sink   nothing ---+
        | [ ] Work offline                   +-- because "Skip" is checked ------+
        | [Scan this lockfile]                   6 Score and gate      [will run]
        | Or open one of the 4 demo files
```
Checking "Skip the sandbox" swaps step 5 for an out card before the scan starts. While it runs, each step fills in as its result arrives. No percentages.

Report and finding
```
Sidebar | [FAIL ] Two packages reached the threshold     Scan, lockfile, threshold
        | [exit1] One more record is incomplete          [HTML] [JSON] [SBOM]
        | [####][////][====][====][    ]{ pink }[    ]...  tally, click to filter
        | Package     Score  Severity  Reputation  Static  Sandbox  Status
        | lodah       100    Critical  REP-        STA-    SBX-     Complete
        +--- native-fsevents 10  Low   No finding  STA-    Nothing  Incomplete
        |
        | Drawer: lodah@4.17.21                                   [Close]
        | Exhibit 1  Finding title, points, snippet      |[Reputation ]
        | Exhibit 2  Decoded layers                      |[Static     ]
        +-- Exhibit 3  Key read: nothing on file ------------- No source --+
        | Exhibit 4  POST to sink, canary mark           |[Sink       ]
        | How the score adds up: raw, cap or force, final|[Scoring rule]
```

## Responsive
- Under 1240 the hero stacks. Under 1160 table rows become labeled slips in three columns, and in one column under 720. ARIA table roles stay in the markup so the restack keeps its semantics.
- Under 720 source tabs move from the side of a leaf to its top edge. Every nav and theme target is 44 tall.

## Notes for the build
- `#scanner`, `#docs` and `#login` are routes of the real app and have no target in this static page.
- `light-dark()` needs a 2024 or newer browser. For older ones, write the dark values again under a media query.
- Motion: 200 ms background color change on buttons and nav links, off with reduced motion. Nothing else moves. The recorded run is a readable list, so any step through control must leave all seven exhibits visible.
