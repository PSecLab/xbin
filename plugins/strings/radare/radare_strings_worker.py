import os

import xbin

CATEGORY = "strings"
# radare2's string types -> (standard encoding, Python codec)
ENCODINGS = {"ascii": ("ascii", "utf-8"), "utf8": ("utf8", "utf-8"), "utf16le": ("utf16le", "utf-16le"),
             "wide": ("utf16le", "utf-16le"), "utf32le": ("utf32le", "utf-32le"),
             "utf16be": ("utf16be", "utf-16be"), "utf32be": ("utf32be", "utf-32be")}


def strings(r2):
    """``(address, data)`` per string in the data sections. ``izj`` escapes
    control characters in its text, so each string is decoded from its bytes."""
    for s in r2.cmdj("izj") or []:
        enc = ENCODINGS.get(s.get("type"))
        if not enc or not s.get("size"):
            continue
        raw = bytes.fromhex(r2.cmd(f"p8 {s['size']} @ {s['vaddr']}").strip() or "")
        try:
            text = raw.decode(enc[1]).rstrip("\x00")
        except UnicodeDecodeError:
            continue
        if text:
            yield hex(s["vaddr"]), {"value": text, "encoding": enc[0], "length": len(text),
                                    "section": s.get("section") or None}


@xbin.plugin(
    name="radare_strings",
    category=CATEGORY,
    display_name="radare2 Strings",
    description="Reports the strings radare2 finds in the binary's data sections (`izj`)."
)
class RadareStringsWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import radare_helpers as R
        if requested_goals and CATEGORY not in requested_goals:
            return
        with R.session(binary_path, analysis=None) as r2:
            posted = sum(xbin.post_result(item_key=key, data=data, confidence=0.85) for key, data in strings(r2))
        print(f"[SUCCESS] radare2 posted {posted} strings for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()
