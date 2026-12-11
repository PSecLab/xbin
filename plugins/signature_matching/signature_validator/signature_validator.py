"""Signature-matching verifier (``signatures.name``): the binary's own symbols
are evidence about a library match, but only conditionally, and without them
no reference is available (``REFERENCE_UNAVAILABLE``). The check is
``vnames.check_name`` in the verification base.
"""
import xbin

from vnames import NameValidator


@xbin.plugin(name="signature_validator", category="signature_matching", display_name="Signature Validator",
             description="Checks library-function matches against the binary's own symbols where it keeps them; "
                         "abstains otherwise (no reference signature set).",
             is_validator=True)
class SignatureValidator(NameValidator):
    CATEGORY = "signature_matching"


if __name__ == "__main__":
    xbin.start_worker()
