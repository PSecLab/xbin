# Verification

Producers post competing hypotheses; **verifiers** test them and attach
immutable `PASS` / `FAIL` / `ABSTAIN` stamps; **rankers** read the stamps and
set scores; the orchestrator stores, guards and schedules. This page is the
contract that keeps that safe when checks run asynchronously and long after
the results they check were posted. Nothing here names a tool: what a check
does is the verifier plugin's business (see each plugin's README).

## What a stamp is bound to

A check is created for one item of one binary under one interpretation of its
bytes, and it stays bound to that:

| Identity | Where it comes from |
|---|---|
| `binary_id` | sha256 of the binary's bytes |
| `context_id` | fingerprint of how the bytes are read: format, architecture, bits, endianness, address convention (`evidence.context_id`) |
| `category`, `item_key`, `hypothesis_id` | the item and the exact candidate checked (not "the top one") |
| `payload_digest` | the exact producer payload, when the check read fields beyond the shared claim |
| receipt `scope`, `check_id`/`check_version`, `property`, `inputs_digest` | what was checked, by which algorithm, with which references |

`SubmitVerification` carries `binary_id`, `context_id` and `payload_digest`
(the SDK fills them from the frozen task or the event being handled). The
handler checks them **under the item's lock** and rejects the stamp as
`stale` if the item now describes another binary or context, or the payload
is not one of the hypothesis's payloads. `UpdateRank` carries `binary_id`,
`context_id` and the item `expected_revision` the ranker read; a rank computed
from an older revision is rejected, and the ranker recomputes on the newer
revision's event. A late producer result about an *earlier* upload cannot
replace an item that already describes a later one (uploads are ordered by
`seq`).

Every content change to an item (new hypothesis, new producer, new payload,
new stamp, a stale mark) increments its `revision`. A rank does not, so a
ranker can set several scores from one reading.

## Payload variants

Producers that make the same claim share one hypothesis, but their payloads
(types, programs, block sizes, names) can differ. Each hypothesis keeps

- `payloads`: digest -> `{data, producers}` for every distinct payload,
- `producer_payload`: each producer's latest digest,
- `selected_payload`: the one the standard view serves (initially the first),
  which only a ranker changes (`UpdateRank.selected_payload`),
- `base_score`: the producers' own combined score, never overwritten by a
  ranker (rankers start from it, so repeated events cannot compound a bonus).

A producer that reposts the same claim with a changed payload keeps its vote,
gets a new digest, and the event says `payload_changed`; old stamps stay on
the old payload.

## Receipts

`evidence` carries a versioned JSON receipt (`schema_version: 1`). A receipt
that names version 1 but is malformed is rejected; anything else (plain
text, unversioned JSON) is **legacy** evidence: stored and shown, never
counted.

| Field | Meaning |
|---|---|
| `check_id`, `check_version` | stable algorithm identity |
| `scope` | `{"kind": claim \| subclaim \| payload \| field \| artifact, ...locator}` |
| `property` | the proposition actually checked |
| `method` | `preflight`/`schema`/`format`/`build` (no semantic weight), `bytes`, `metadata`, `static`, `data_flow`, `execution`, `differential_execution`, `solver`, `reference`, `provenance`, `diagnostic` |
| `effect` | `support`, `contradiction`, `diagnostic` or `none` for the claim |
| `summary`, `reason_code` | one sentence; a machine reason (`UNSUPPORTED_*`, `MISSING_*`, `BUDGET_EXHAUSTED`, `CHECKER_ERROR`, ...) |
| `conditional` | true when the result holds only under an unproven assumption (a forced state, an unresolved predecessor) |
| `assumptions`, `dependencies`, `provenance`, `coverage`, `witness`, `cost` | as named; `dependencies` entries are `{category, item_key, hypothesis_id?, payload_digest?, essential}` |
| `inputs_digest` | digest of the reference, rule set, corpus or snapshot used |

The verdict says whether the named obligation held; the effect says what that
means for the claim. A **usable contradiction** (`evidence.contradicts_claim`)
is a current, identity-bound `FAIL` with effect `contradiction`, claim or
subclaim scope, a non-preflight method, and not `conditional`. A `FAIL` about
one payload's field is reported as a payload failure, never as a
contradiction of the shared claim. Unsupported or undecidable questions are
`ABSTAIN` with a reason, never a preflight `PASS`.

### Duplicates and inconsistency

The check identity (binary, context, category, item, hypothesis, payload,
scope, check id/version, property, inputs, verifier) deduplicates: the same
identity with the same verdict is accepted as a `duplicate` and adds nothing.
The same identity with a different verdict is kept, both stamps are flagged
`inconsistent`, and neither counts.

### Freshness

A check that consumed another item's answer lists it in `dependencies` with
`essential: true`. When that item's leading answer (or its selected payload)
changes, or the item moves to another binary, the orchestrator marks the
dependent stamps `stale` (kept for audit), bumps the dependent item's
`dep_epoch`, and publishes a `recheck` event once; a verifier then checks the
item again. Stamps without that dependency, e.g. an observation of the
original bytes, are untouched.

## Scheduling and budgets

A verifier declares what it may spend in `xbin-plugin.toml`:

```toml
[verification]
profile        = "best_effort"   # preflight | best_effort | extended
budget_seconds = 60              # per binary, setup included
check_seconds  = 5               # per experiment
max_candidates = 3               # payloads examined per dispute
solver         = false           # optional small solver queries
requires       = []              # named prerequisites, for its README and preflight
enabled        = true
```

| Profile | Meaning | Defaults |
|---|---|---|
| `preflight` | applicability and exact data facts only; no execution or solver work; no semantic weight | 5 s per binary, 0.1 s per check |
| `best_effort` (default) | bounded substantive checks with the installed adapters | 60 s per binary, 5 s per experiment, 3 candidates |
| `extended` | operator-enabled deeper checking | 600 s per binary, 30 s per experiment, 8 candidates |

The operator can force a profile (`XBIN_VERIFY_PROFILE`), enable solver use
(`XBIN_VERIFY_SOLVER=1`) and disable verifiers by name
(`XBIN_VERIFY_DISABLE=a,b`). `[accepts]` applies to verifiers and rankers as
it does to producers: one that cannot handle the binary is planned as skipped.

### The verify phase

After the producers finish a round, the plan enters `verifying` and sends
each live verifier a `verify` RUN. The SDK schedules every item of its
category, runs the frozen tasks on its bounded queue within the budget, and
reports an outcome:

| Outcome | Meaning |
|---|---|
| `complete` | every scheduled item checked, no abstentions or errors |
| `partial` | budget exhausted, some checks abstained or failed, or work was deferred |
| `unavailable` | the verifier is not running |
| `stopped` | it never reported (`XBIN_VERIFY_TIMEOUT`, default 900 s) |
| `failed` | the drain itself crashed |
| `event_driven` | an older, event-only verifier: it checks as results arrive and has no drain |

Then the planner decides refinement: a **usable contradiction of the leading
claim triggers refinement even if other checks passed**, and the refinement
request carries the failing checks and their witnesses. After the last round
is verified the plan completes. The plan summary reports `producers_complete`
and `verification` (`not_planned`, `pending`, `running`, `drained`, `partial`)
separately; `libxbin` has `wait_for_plan` (everything) and
`wait_for_verification`.

## Writing a verifier

Implement `on_verify(task)`. The SDK calls it on a background thread with a
`xbin.VerificationTask`: the item's hypotheses and every payload, frozen when
the item was scheduled (on a new candidate or payload, on a `recheck`, or by a
`verify` drain). Check the candidates against the original binary — all of
them, not just the leading one — and submit one receipt per obligation:

```python
@xbin.plugin(name="my_checker", category="indirect_branch", is_validator=True)
class MyChecker:
    def on_verify(self, task):
        path = task.binary_path                  # the original bytes
        for hyp in task.hypotheses:
            ...                                   # bounded by task.time_left()
            task.submit(hyp["id"], "FAIL", {
                "check_id": "table_slice", "check_version": "1",
                "scope": {"kind": "claim"}, "property": "contains_computed_targets",
                "method": "execution", "effect": "contradiction",
                "summary": "index 6 computes 0x5100, absent from this target set",
                "reason_code": "COMPUTED_TARGET_MISSING",
                "witness": {"index": 6, "read": "0x5018", "target": "0x5100"}})
```

An exception inside `on_verify` becomes an `ABSTAIN` (`CHECKER_ERROR`) for the
task's hypotheses; other tasks carry on. Agreement between producers is a
scheduling hint, never evidence: check consensus claims too.

## Ranking

Rankers read stamps from the item (`xbin.get_analysis`) and apply them through
`update_rank(..., binary_id=, expected_revision=, selected_payload=, basis=)`.
The baseline rule each ranker plugin documents:

1. start from `base_score` (clamped to `[0, 1]`), never from a previous rank;
2. use only current, identity-bound receipts on the ranked proposition;
3. a candidate with a usable contradiction scores `-1 + 0.25 * base`, below
   every uncontradicted candidate, however many PASS stamps it has;
4. otherwise `base + 0.25 * (S - min S)`, where `S` is the share of the
   allowlisted check groups that support it (support shared by all candidates
   gives no advantage; repeated observations of one origin count once);
5. evidence that conflicts on the same property is left out and shown as a
   conflict; when every candidate is contradicted the item says so
   (`checks.all_contradicted`) and nothing is called verified.

The view's `basis` (`rank_basis`) tells consumers why.

## What consumers see

Every answer in `/api/v1/functions` (and `libxbin.Answer`) carries
`verification`: `state` (`absent`, `pending`, `unavailable`, `partial`,
`complete`, `stale`, `legacy`), the claim properties `supported` /
`contradicted` / in `conflicts`, `payload_failures`, counts, and each check's
verdict, property, scope, method, effect, summary, assumptions, whether a
witness is available, and whether it is conditional. Each finding has
`checks.all_contradicted`. `verified_by` / `rejected_by` remain for
compatibility and mean only "stamped PASS / FAIL". `RESOLVED` remains a
score-margin status; it is not verification.
