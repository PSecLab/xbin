# `signature_validator` — signature match verifier

Runs on the verification base image (`plugins/_bases/verification`).

Signature-matching verifier (``signatures.name``): the binary's own symbols
are evidence about a library match, but only conditionally, and without them
no reference is available (``REFERENCE_UNAVAILABLE``). The check is
``vnames.check_name`` in the verification base.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/signature_matching/signature_validator
```
