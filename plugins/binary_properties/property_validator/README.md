# `property_validator` — binary properties verifier

Runs on the verification base image (`plugins/_bases/verification`).

Binary-properties verifier: what the ELF headers and tables record.

Exact (``metadata_exact``; unconditional either way):

======== ==============================================================
entry    ``e_entry``
pie      ``DF_1_PIE``, or ``ET_DYN`` with an interpreter; ``ET_EXEC`` is not.
         A shared object (``ET_DYN``, no interpreter, no ``DF_1_PIE``) ABSTAINs.
nx       ``PT_GNU_STACK`` without ``PF_X``; ABSTAIN when the header is absent
         (the kernel's default then depends on architecture and version).
relro    ``PT_GNU_RELRO`` absent: none; with ``BIND_NOW``: full; else partial.
stripped no ``.symtab``.
static   no interpreter and no ``DT_NEEDED``; shared objects ABSTAIN.
debug_info  a ``.debug_info``/``.zdebug_info`` section.
======== ==============================================================

Symbol evidence (exact when the symbol is there; its absence is conditional):

* ``canary`` -- the binary imports or defines ``__stack_chk_fail``/``__stack_chk_guard``.
* ``fortify`` -- it imports a ``__*_chk`` function other than ``__stack_chk_fail``.

Without the symbol a ``true`` claim FAILs conditionally (assumption: checks are
reached through the dynamic symbol table, which a static or stripped static
binary need not keep), and a static binary ABSTAINs.

Descriptive (never unconditional): ``compiler`` against the ``.comment``
records (each object's compiler is recorded, so a clang binary also lists
GCC's crt files: a name found supports, a name missing contradicts only
conditionally); ``os`` against the GNU ABI tag note and ``EI_OSABI``.
``language`` and ``packer`` ABSTAIN (``NO_EXACT_SOURCE``).

PE and Mach-O ABSTAIN (``UNSUPPORTED_FORMAT``).

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/binary_properties/property_validator
```
