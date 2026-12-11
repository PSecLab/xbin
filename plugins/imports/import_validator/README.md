# `import_validator` — imports verifier

Runs on the verification base image (`plugins/_bases/verification`).

Imports verifier: the ELF dynamic linker's own records.

An ELF binary imports a symbol exactly when its dynamic symbol table holds it
undefined; the version-needed table names the library and version it binds
to; relocations name the GOT slots that refer to it, and a PLT stub jumps
through one. Those are the facts the loader reads, so these checks are exact.

``imports.present`` (claim: the binary imports the name)
    PASS when ``.dynsym`` holds the name undefined; FAIL when it does not (or
    the binary has no dynamic symbol table: nothing is imported).
``imports.version`` / ``imports.library`` / ``imports.address`` / ``imports.kind`` (fields)
    PASS/FAIL against the version-needed entry, the relocation slots and PLT
    stub, and the symbol type. ELF binds a library to a symbol only through
    symbol versioning: an unversioned import's library is ABSTAIN.

PE and Mach-O abstain (``UNSUPPORTED_FORMAT``); loader observation (which
library actually satisfies the import at run time) is not implemented.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/imports/import_validator
```
