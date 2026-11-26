# Project instructions

## Architecture documentation is mandatory

`docs/ARCHITECTURE.md` is the single source of truth for this system's
architecture. It is a living document.

**Before finishing any task that changes structure, update
`docs/ARCHITECTURE.md` in the same change.** Structural changes are:

- adding/removing/renaming a module or package under `src/detection_engine/`
- adding a new log source, alert sink, or rule category
- moving a component from 🔲 Planned to ✅ Built — update **both** the status
  table (§3) and the roadmap (§10), and replace the planned section's
  description with what was actually built
- changing how two layers communicate (e.g. stdout → API → DB)
- introducing a new external dependency that becomes part of the diagram
- discovering a new limitation → add it to §11

Also update the `Last updated:` line at the top with today's date and the
current commit short SHA.

Not structural, no update needed: typo fixes, test-only changes, refactors
entirely inside one existing module, dependency version bumps.

If a change makes a diagram wrong, fix the diagram — do not leave a correct
paragraph next to a stale picture.

## Honesty rule for the docs

Never describe a planned component as if it exists. Everything in
`docs/ARCHITECTURE.md` is labelled ✅ Built or 🔲 Planned, and that labelling
must stay accurate. This document is used for presentations.

## Core design invariant

AI never decides whether an event is malicious, never writes or modifies
detection rules, and never executes remediation. Detection is 100%
deterministic (YAML rules + hand-written condition parser, no `eval()`).
Any proposal that violates this must be flagged, not implemented silently.
