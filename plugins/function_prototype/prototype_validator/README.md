# `prototype_validator` — function prototype verifier

Runs on the verification base image (`plugins/_bases/verification`).

Function-prototype verifier: the interface the original code uses
(x86-64 System V).

Callee side -- over the local graph from the entry (direct transfers, calls
continuing), a register is *used* when some path reads it before writing it.
Pushes (alignment and saves), zeroing idioms (``xor r,r``) and anything after
a call (which clobbers argument registers) do not count:

* integer argument registers ``rdi, rsi, rdx, rcx, r8, r9`` and vector
  registers ``xmm0-7`` used at entry give a lower bound on how many
  integer/pointer and floating parameters the function takes;
* ``al`` used at entry is the System V variadic convention (the count of
  vector registers holding variable arguments).

Caller side -- a direct call site that reads ``rax``/``eax``/``al`` right after
the call, before writing it, uses a return value.

``prototype.shape`` (claim: arity and variadic)
    FAIL when the candidate's parameters cannot hold the argument registers
    the function reads (e.g. it reads ``rdx`` -- a third integer argument --
    and the candidate declares two), or when the function reads ``al`` and
    the candidate is not variadic. Witness: the reading instruction and the
    path's start. PASS when its parameters cover every argument register read.
    ABSTAIN for aggregate (by-value struct) parameters, whose register
    classification needs layouts, or when the function looks variadic and
    its register reads say nothing about the fixed arity.

``prototype.return_used`` (field: ``return_type``)
    FAIL when the candidate says ``void`` and a caller uses ``rax`` after the
    call. PASS when a non-void candidate's value is used.

Reading fewer registers is not evidence of fewer parameters (an unused
parameter is never read), so no upper bound is refuted.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/function_prototype/prototype_validator
```
