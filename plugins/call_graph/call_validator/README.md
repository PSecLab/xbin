# `call_validator` — call graph verifier

Runs on the verification base image (`plugins/_bases/verification`).

Call-graph verifier: the direct calls a function's own code makes.

Two facts are established separately (x86-64 System V):

* **ownership** -- which call instructions this function executes with its
  own live frame: Function Interface Analysis from the entry (``vfia``). A
  call reached only after an earlier call counts when every earlier callee is
  shown to return normally; otherwise it is undecided, never attributed.
  Code of a tail-called function is never this function's;
* **destination** -- the decoded displacement of each owned ``call``.

``calls.direct_callees`` (claim: the set of callees)
    FAIL when an owned direct call's destination is missing from the set.
    The witness is the call instruction, the frame it runs in and how it was
    reached. PASS when every path was followed and the set lists every owned
    direct callee. Listed callees no owned call reaches (tail jumps, other
    functions' calls, indirect calls) are reported, never refuted.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/call_graph/call_validator
```
