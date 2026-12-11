# `string_validator` — strings verifier

Runs on the verification base image (`plugins/_bases/verification`).

Strings verifier: the bytes stored at the address.

``strings.bytes`` (claim: ``value`` and ``encoding``)
    The claimed value, encoded as claimed, is compared with the file-backed
    bytes at the address. FAIL when they differ (the witness shows what is
    stored there, decoded); PASS when they match. A ``utf8``/``ascii`` value
    that matches but runs on into more printable characters is a prefix, not
    the stored string: FAIL ``STRING_CONTINUES``. ABSTAIN when the address
    is in no loaded segment (``NOT_MAPPED``: e.g. a non-allocated section)
    or in zero-initialised memory (``NOT_FILE_BACKED``).
``strings.section`` (field)
    PASS/FAIL against the section that contains the address.
``strings.referenced_by`` (field, support only)
    PASS for each listed address whose instruction computes or loads the
    string's address (RIP-relative or absolute, x86); never FAIL: references
    through tables or multi-instruction sequences are not followed.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/strings/string_validator
```
