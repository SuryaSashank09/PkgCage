# Phase 2 design reviews

Three reviewers worked separately on the same screenshots and code.

| Direction | Security trust | Anti template | Usability and accessibility | Total |
| --- | --- | --- | --- | --- |
| **A. Evidence file** | 8 | 7 | 8 | **23 / 30** |
| B. Containment facility | 6.5 | 7.5 | 6.5 | 20.5 / 30 |
| C. Precision instrument | 6 | 6 | 7 | 19 / 30 |

Two reviewers ranked A first. The anti template reviewer ranked B first by half a point. No direction triggered an automatic rejection.

## A. Evidence file

**Strengths.** Every line names its source. The gap card makes missing evidence the loudest object on the page. It is the only direction that separates "Not run" from "No finding". The verdict names both failing packages. It holds up best when text size doubles.

| Must fix | Raised by | Answer in DESIGN.md |
| --- | --- | --- |
| Lede claims the report marks everything it could not see | Security | Copy rules |
| Static column says "No finding" where the fixture had no source to read | Security | "Not run" and "Not recorded" are separate values |
| "Exhibits", "filed", "nothing on file" read as costume | Anti template | Plain verbs |
| Dark theme: tabs outshine evidence, lavender button, two clashing reds | Anti template | New `logged`, `action` and `fail` values, ink colored labels |
| Buttons, swatches and tabs lose meaning in forced colors | Accessibility | Real borders |
| Mobile incomplete card shows "Low" before "Incomplete" | Accessibility | Status first, "Low so far" |
| No visible way to open evidence | Accessibility | Package name is a button |

Smaller defects: scores too small, 16 card strip does not scale, legend needs decoding, limits repeat as three cards, headline breaks badly on mobile.

## B. Containment facility

**Strengths.** The hero is the real architecture and the most memorable of the three. Fastest sink record to scan. Best wording for incomplete results.

**Must fix.** "One leaked fake key fails the build" is not true of the PR gate, and "records everything" is not true of HTTPS. The verdict never says what failed. Severity bars look alike. Mobile rows lose their labels. The focus ring drops to 1.2:1 on yellow. Page overflows when text doubles. Risk of drifting into a current heavy border trend.

## C. Precision instrument

**Strengths.** Best explanation of the score, with one gate line through every row. Fastest scan for the worst package. Best mobile rows.

**Must fix.** Headline is false for keys sent over HTTPS. "Score is set" implies the test ran the scorer. The gate is drawn at 60 although policy can change it. Color past the gate is too close to neutral (1.4:1 to 1.6:1). The hero reads as a spreadsheet. Closest of the three to a default AI layout.

## Taken into A

- From B: sink record as field and value pairs, "Low so far", "not final", status first on mobile.
- From C: larger scores, name and score first on mobile, and the score rule inside the evidence drawer.
- Not taken: yellow rooms, thick walls, the hero matrix.

# Review of the finished build, 24 Dec 2026

Three independent reviewers saw the rendered pages at 1440 and 360 px in light and dark. One round of fixes followed. The fixes were checked with browser tests, not by a second review.

| Reviewer | Score before fixes |
| --- | --- |
| Security trust | 5 / 10 |
| Anti template | 7 / 10, and 7 / 10 for visual impact |
| Usability and accessibility | 6 / 10 |

## Fixed

| Finding | Raised by | Fix |
| --- | --- | --- |
| Demo results lose their "simulated" label while Docker is running | Security | Recognized by the image name that only replayed runs have. Findings are labeled too |
| Unread source shown as "No finding" for five ecosystems | Security | "Source not read" and "Name checked only". A pass names the checks that did not happen |
| "Tracing is partial" hides that child process lines are dropped | Security | Said plainly. Step 4 now shows one line and a gap |
| Benchmark, signup, docs and scoring table claim too much | Security | Reworded, and all 20 signals are listed |
| Lens misses the red payload, weak closing frame, uneven page edges | Anti template | New lens path, dashed outline, one gutter |
| Overview has no order, graph unreadable, report table noisy | Anti template | New Overview layout, readable graph, folded rows |
| Expired session loads forever. A busy server signs the user out | Accessibility | Goes to sign in with a message. Only a rejected token ends a session |
| Drawer can't be read by keyboard | Accessibility | The evidence area takes focus and scrolls |
| Scan picker moves the user | Accessibility | Changes in place |
| No pause on sign in and Overview. Top bar covers focus. Graph needs dragging | Accessibility | Saved Pause button, scroll padding, move buttons |
| Phones hide "Not run" | Accessibility | One line per package |

## Not changed

- The trust zone diagram moved from Overview to Sandbox, where it already was. Overview links to it.
- Security log entries are not grouped, because an audit log should show each event. It opens with 15.

## Backend issues for the owner

The backend was frozen for this work, so the interface describes these instead of hiding them.

1. `sandbox_sim.py` drops trace lines that start with `[pid N]`, so only the first process is recorded.
2. PkgCage's own `sh` launch gives every sandboxed package 30 points.
3. Nothing checks roles. Changing the policy, the allowlist or deleting a scan needs no sign in.
4. Without a policy file on the base branch, the action uses the one from the pull request.
5. The fake AWS secret contains the word "Canary", so malware can spot it.
6. `allow_incomplete: true` turns an incomplete scan into a pass with exit code 0.
