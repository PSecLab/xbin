"""Symbol-name verifier: proposed names against the binary's own symbol
tables (``symbols.name``; aliases count, version suffixes ignored). The
check is ``vnames.check_name`` in the verification base, shared with
``signature_validator``; see it for the exact PASS/FAIL/ABSTAIN rules.
"""
import xbin

from vnames import NameValidator


@xbin.plugin(name="symbol_validator", category="symbol_matching", display_name="Symbol Validator",
             description="Checks proposed function names against the binary's own symbol tables (aliases count).",
             is_validator=True)
class SymbolValidator(NameValidator):
    CATEGORY = "symbol_matching"


if __name__ == "__main__":
    xbin.start_worker()
