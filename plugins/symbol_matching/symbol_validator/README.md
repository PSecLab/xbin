# `symbol_validator` — symbol name verifier

Runs on the verification base image (`plugins/_bases/verification`).

Symbol-name verifier: proposed names against the binary's own symbol
tables (``symbols.name``; aliases count, version suffixes ignored). The
check is ``vnames.check_name`` in the verification base, shared with
``signature_validator``; see it for the exact PASS/FAIL/ABSTAIN rules.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/symbol_matching/symbol_validator
```
