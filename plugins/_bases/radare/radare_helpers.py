"""Shared by the radare2 plugins (in the `xbin-radare` base image at
/opt/xbin_radare, on PYTHONPATH).

radare2 loads a binary at the addresses in its own headers -- link-time
virtual addresses, xbin's standard -- so results need no translation.
"""
import contextlib

import r2pipe


@contextlib.contextmanager
def session(path, analysis="aaa"):
    """An r2pipe session on ``path``, analysed with ``analysis`` (``aaa``:
    functions, calls, arguments and types; ``aa`` is cheaper)."""
    r2 = r2pipe.open(path, flags=["-2"])        # -2: keep radare2's stderr out of the worker log
    try:
        if analysis:
            r2.cmd(analysis)
        yield r2
    finally:
        r2.quit()


def is_import_stub(func):
    """radare2 names the stubs it creates for imported functions ``sym.imp.*``
    (and on some formats ``imp.*``): those are the import's, not this binary's."""
    name = func.get("name") or ""
    return name.startswith(("sym.imp.", "imp.", "loc.imp."))


def functions(r2):
    """The functions radare2 found that are code of this binary (import stubs
    left out), as ``aflj`` gives them."""
    return [f for f in (r2.cmdj("aflj") or []) if not is_import_stub(f)]


def function_at(r2, addr):
    """radare2's function starting exactly at ``addr``; if analysis did not
    find one there, try defining one. ``None`` if that fails too."""
    def lookup():
        return [f for f in (r2.cmdj(f"afij @ {addr}") or []) if f.get("offset") == addr]
    found = lookup()
    if not found:
        r2.cmd(f"af @ {addr}")
        r2.cmd(f"afva @ {addr}")                 # arguments and locals of the new function
        found = lookup()
    return found[0] if found else None
