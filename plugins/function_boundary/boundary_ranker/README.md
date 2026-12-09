# `boundary_ranker` — function boundary ranker

The **ranker** for `function_boundary`. Rewards boundary hypotheses that
verifiers have independently confirmed.

On every update for an item it reads the item's verification stamps and, for
each hypothesis that at least one verifier has `PASS`ed, sets

    score = raw_conf + 0.5 * PASS verifiers  (+ 1.0 more once two or more)

It counts distinct verifiers, not stamps: tools that agree on a boundary share
one hypothesis, so a verifier may stamp it again each time another tool joins.

Hypotheses with no `PASS` stamp keep the weighted score their producer earned
(`confidence * weight`); the ranker does not touch them.

Stamps are stored on the item (`verifications`, keyed by `target_id`), not on the
hypotheses carried in the update event, so the ranker fetches the item with
`xbin.get_analysis(...)` rather than reading the event.

Rankers are the only components allowed to set scores or ordering. With this
plugin running the category card shows a **`Ranker: boundary_ranker`** badge;
without it the category falls back to the baseline consensus math.

- **Base image:** `python:3.11-slim` (self-contained)
- **Weight:** `1.0`
