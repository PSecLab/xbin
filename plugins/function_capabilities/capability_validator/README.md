# `capability_validator` — capability verifier

Runs on the verification base image (`plugins/_bases/verification`).

Function-capabilities verifier: API calls the function makes.

A capability ("create process", "send data on socket") is behaviour; its
proof would need the behaviour to be observed. What can be checked exactly is
narrower: whether the function's own code calls an API that the capability
needs. The function's instructions come from its local graph (direct
transfers from the entry); a call is resolved to an import through its PLT
stub or GOT slot (ELF, x86).

``capabilities.api`` (subclaim: one capability, ``locator.capability``)
    PASS when the function calls an API listed for the capability's
    namespace or name (the witness is the call). Otherwise ABSTAIN:
    ``NO_API_EVIDENCE`` (a rule exists but no listed API is called here --
    the API may be reached through a helper or resolved at run time),
    ``NO_RULE`` (the capability is not about an API: constants, loops,
    byte patterns). Never FAIL.

```bash
docker run --rm -v "$PWD":/repo -w /repo xbin-verification:latest \
    python -m pytest plugins/function_capabilities/capability_validator
```
