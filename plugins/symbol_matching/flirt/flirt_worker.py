"""FLIRT signature matching for xbin.

FLIRT signatures describe the first bytes of known library functions, so they
are matched at function starts. This plugin does not find functions itself: it
takes the starts other tools post to `function_boundary`, reads the bytes there
and posts every signature that matches to `symbol_matching`, in the standard
format -- keyed by the function's address, `{known_function, library}`.
"""
import os

import xbin

BOUNDARIES = "function_boundary"
CATEGORY = "symbol_matching"
WINDOW = 0x10000          # bytes handed to the matcher, from the function start


class Image:
    """Maps link-time virtual addresses -- what xbin keys results by -- to the
    bytes in the file: ELF program headers, PE sections, else the raw file
    loaded at 0."""

    def __init__(self, path):
        with open(path, "rb") as f:
            self.blob = f.read()
        self.regions = []                      # (vaddr, size, file offset)
        if self.blob[:4] == b"\x7fELF":
            from io import BytesIO
            from elftools.elf.elffile import ELFFile
            for seg in ELFFile(BytesIO(self.blob)).iter_segments():
                if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
                    self.regions.append((seg["p_vaddr"], seg["p_filesz"], seg["p_offset"]))
        elif self.blob[:2] == b"MZ":
            import pefile
            pe = pefile.PE(data=self.blob, fast_load=True)
            base = pe.OPTIONAL_HEADER.ImageBase
            for s in pe.sections:
                self.regions.append((base + s.VirtualAddress, s.SizeOfRawData, s.PointerToRawData))
        if not self.regions:
            self.regions.append((0, len(self.blob), 0))

    def read(self, addr, n):
        for vaddr, size, off in self.regions:
            if vaddr <= addr < vaddr + size:
                start = off + addr - vaddr
                return self.blob[start:start + min(n, vaddr + size - addr)]
        return b""


@xbin.plugin(
    name="flirt_matcher",
    category=CATEGORY,
    display_name="FLIRT Matcher",
    description="Names functions by matching IDA FLIRT signatures at the starts other tools find.",
)
class FlirtWorker:
    def __init__(self):
        self.sig_dir = os.getenv("XBIN_FLIRT_SIG_DIR", "/app/signatures")
        self.matchers = []                     # (library, compiled matcher)
        self.image = None
        self.done = set()
        self._load_signatures()

    def _load_signatures(self):
        if not os.path.isdir(self.sig_dir):
            print(f"[flirt] no signature directory at {self.sig_dir}")
            return
        import flirt
        for root, _, files in os.walk(self.sig_dir):
            for name in sorted(files):
                if not name.endswith(".sig"):
                    continue
                try:
                    with open(os.path.join(root, name), "rb") as f:
                        sigs = flirt.parse_sig(f.read())
                    self.matchers.append((name[:-4], flirt.compile(sigs)))
                except Exception as e:
                    print(f"[flirt] skipping {name}: {e}")
        print(f"[flirt] loaded {len(self.matchers)} signature libraries")

    def on_new_binary(self, binary_path, requested_goals):
        if requested_goals and CATEGORY not in requested_goals:
            print(f"[flirt] {CATEGORY} not requested; skipping")
            return
        try:
            self.image = Image(binary_path)
        except Exception as e:
            print(f"[flirt] cannot map {binary_path}: {e}")
            self.image = None
            return
        self.done = set()
        # Functions whose boundaries were found before this event arrived (read
        # through the standard per-function view); later ones come as updates.
        view = xbin.functions() or {}
        for fn in view.get("functions") or []:
            if BOUNDARIES in fn.get("findings", {}):
                self._match(fn["address"])

    def on_update(self, category, item_key, new_hypothesis, top_hypothesis):
        if category == BOUNDARIES and new_hypothesis and self.image:
            self._match(item_key)

    def match(self, addr):
        """``[(name, library)]`` of every signature matching at ``addr``."""
        buf = self.image.read(addr, WINDOW)
        found = []
        for library, matcher in self.matchers:
            for sig in matcher.match(buf) if buf else ():
                for name, kind, offset in sig.names:
                    if kind == "public" and offset == 0:
                        found.append((name, library))
                        break
        return found

    def _match(self, item_key):
        addr = xbin.canonical_address(item_key)
        if addr is None or addr in self.done:
            return
        self.done.add(addr)
        names = {}
        for name, library in self.match(int(addr, 16)):
            names.setdefault(name, library)    # first library to name it
        for name, library in names.items():
            # Several matches compete as separate hypotheses -- the board decides.
            xbin.post_result(item_key=addr, data={"known_function": name, "library": library},
                             confidence=1.0 / len(names))


if __name__ == "__main__":
    xbin.start_worker()
