# `export_validator` — exports verifier

Runs on the verification base image (`plugins/_bases/verification`).

Exports verifier: the symbols the binary defines for others.

Per the standard, an ELF export is a GLOBAL or WEAK defined FUNC/OBJECT
symbol in ``.dynsym`` or ``.symtab``. These checks read exactly those tables.

``exports.address`` (claim: the symbol's address)
    PASS when the name is defined at that address; FAIL when it is defined
    only elsewhere, or not defined at all.
``exports.kind`` / ``exports.size`` (fields)
    PASS/FAIL against the symbol's type and size.

PE export directories and Mach-O export tries abstain (``UNSUPPORTED_FORMAT``).

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/exports/export_validator
```
