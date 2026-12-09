"""Shared by the angr plugins (in the `xbin-angr` base image at /opt/xbin_angr,
on PYTHONPATH).

angr maps a position-independent binary away from its link-time base (often to
0x400000); xbin keys every result by link-time addresses, so every address that
leaves a worker goes through ``Loaded.addr``.
"""
import logging

# angr reports at import that its optional native emulator is missing; xbin's
# plugins analyse statically and never use it.
logging.getLogger("angr.state_plugins.unicorn_engine").setLevel(logging.CRITICAL)

import angr  # noqa: E402


class Loaded:
    """An angr project of one binary, its fast CFG, and address translation."""

    def __init__(self, path, **cfg_options):
        self.proj = angr.Project(path, auto_load_libs=False)
        self.main = self.proj.loader.main_object
        self.delta = self.main.mapped_base - self.main.linked_base
        options = dict(normalize=True, data_references=True, resolve_indirect_jumps=True)
        options.update(cfg_options)
        self.cfg = self.proj.analyses.CFGFast(**options)
        self.kb = self.cfg.kb

    def addr(self, mapped):
        """A mapped address as xbin's canonical link-time address string.
        Thumb functions carry bit 0 in angr; the standard clears it."""
        return hex((mapped - self.delta) & ~1 if self._thumb(mapped) else mapped - self.delta)

    def mapped(self, link_addr):
        """A link-time address (int or 0x-string) as angr's mapped address."""
        value = int(link_addr, 16) if isinstance(link_addr, str) else int(link_addr)
        return value + self.delta

    def _thumb(self, mapped):
        return self.proj.arch.name.startswith("ARM") and mapped & 1

    def own(self, mapped):
        """Is ``mapped`` inside this binary (not an import's extern stub)?"""
        return self.main.contains_addr(mapped)

    def functions(self, include_plt=False):
        """This binary's own functions: no SimProcedures, syscalls, externs
        or (unless asked) PLT stubs."""
        for func in self.kb.functions.values():
            if func.is_simprocedure or func.is_syscall or not self.own(func.addr):
                continue
            if func.is_plt and not include_plt:
                continue
            if func.is_alignment:                 # padding angr groups into a "function"
                continue
            yield func
