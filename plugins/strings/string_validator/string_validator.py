"""Strings verifier: the bytes stored at the address.

``strings.bytes`` (claim: ``value`` and ``encoding``)
    The claimed value, encoded as claimed, is compared with the file-backed
    bytes at the address. FAIL when they differ (the witness shows what is
    stored there, decoded); PASS when they match. A ``utf8``/``ascii`` value
    that matches but runs on into more printable characters is a prefix, not
    the stored string: FAIL ``STRING_CONTINUES``. ABSTAIN when the address
    is in no loaded segment (``NOT_MAPPED``: e.g. a non-allocated section)
    or in zero-initialised memory (``NOT_FILE_BACKED``).
``strings.section`` (field)
    PASS/FAIL against the section that contains the address.
``strings.referenced_by`` (field, support only)
    PASS for each listed address whose instruction computes or loads the
    string's address (RIP-relative or absolute, x86); never FAIL: references
    through tables or multi-instruction sequences are not followed.
"""
import xbin

from vcheck import open_binary
from vreceipt import Clock, abstain, receipt

CATEGORY = "strings"
VERSION = "1"
CHECK = "strings.bytes"
PROP = "the claimed value, in the claimed encoding, is stored at this address"
CODECS = {"ascii": ("ascii", 1), "utf8": ("utf-8", 1), "utf16le": ("utf-16-le", 2), "utf16be": ("utf-16-be", 2),
          "utf32le": ("utf-32-le", 4), "utf32be": ("utf-32-be", 4)}


def _stored(img, va, n):
    """File-backed bytes at ``va`` (``None`` if unmapped, ``b""`` if not file-backed)."""
    for r in img.regions:
        if r.start <= va < r.start + r.size:
            off = va - r.start
            if off >= r.file_size:
                return b""
            take = min(n, r.file_size - off)
            return img.data[r.file_offset + off:r.file_offset + off + take]
    return None


def _show(raw, codec, unit):
    raw = raw[:len(raw) - len(raw) % unit]
    try:
        return raw.decode(codec, "backslashreplace")
    except Exception:
        return raw.hex()


def check_string(img, dec, va, candidates):
    clock = Clock()
    prov = {"image": img.context()}
    out = []
    section = img.section_of(va) if hasattr(img, "section_of") else None
    for hid, data in candidates:
        data = data or {}
        enc = str(data.get("encoding") or "").lower()
        value = data.get("value")
        common = dict(provenance=prov, inputs={"address": va, "value": value, "encoding": enc, "image": img.digest})
        if enc not in CODECS or not isinstance(value, str):
            out.append((hid, "ABSTAIN", abstain(CHECK, VERSION, PROP, "UNKNOWN_ENCODING",
                                                f"encoding `{enc}` is not one the standard defines", **common)))
            continue
        codec, unit = CODECS[enc]
        try:
            want = value.encode(codec)
        except UnicodeEncodeError as e:
            out.append((hid, "FAIL", receipt(CHECK, VERSION, PROP, "metadata_exact", "contradiction",
                                             f"the value cannot be {enc}: {e.reason}", "NOT_ENCODABLE", **common)))
            continue
        got = _stored(img, va, len(want) + 4 * unit)
        if got is None:
            out.append((hid, "ABSTAIN", abstain(CHECK, VERSION, PROP, "NOT_MAPPED",
                                                f"{va:#x} is in no loaded segment", method="bytes", **common)))
            continue
        if got == b"" or (len(got) < len(want) and not got.strip(b"\0")):
            out.append((hid, "ABSTAIN", abstain(CHECK, VERSION, PROP, "NOT_FILE_BACKED",
                                                f"{va:#x} is zero-initialised memory: no string is stored there",
                                                method="bytes", **common)))
            continue
        here = got[:len(want)]
        if here != want:
            k = next((i for i in range(min(len(here), len(want))) if here[i] != want[i]), min(len(here), len(want)))
            out.append((hid, "FAIL", receipt(
                CHECK, VERSION, PROP, "bytes", "contradiction",
                f"byte {k} differs: {va:#x} holds {_show(got[:len(want)], codec, unit)!r} as {enc}",
                "BYTES_DIFFER", witness={"stored_hex": got[:len(want)].hex(), "first_difference": k,
                                         "stored_decoded": _show(got[:len(want)], codec, unit)}, **common)))
            continue
        nxt = got[len(want):len(want) + unit]
        if unit == 1 and nxt and 0x20 <= nxt[0] < 0x7f:
            out.append((hid, "FAIL", receipt(
                CHECK, VERSION, PROP, "bytes", "contradiction",
                f"the bytes match but the string continues ({_show(got, codec, unit)!r}...): the value is a prefix",
                "STRING_CONTINUES", witness={"stored_hex": got.hex()}, **common)))
            continue
        terminated = nxt == b"\0" * unit
        out.append((hid, "PASS", receipt(
            CHECK, VERSION, PROP, "bytes", "support",
            f"{len(want)} stored bytes at {va:#x} are the value in {enc}"
            + ("" if terminated else " (not NUL-terminated)"),
            "BYTES_MATCH", witness={"stored_hex": want[:64].hex(), "terminated": terminated}, **common)))
        if data.get("section") and section:
            ok = data["section"] == section
            out.append((hid, "PASS" if ok else "FAIL", receipt(
                "strings.section", VERSION, "the section matches", "metadata_exact",
                "support" if ok else "contradiction", f"{va:#x} is in `{section}`",
                "FIELD_MATCHES" if ok else "FIELD_DIFFERS", scope="field", locator={"field": "section"},
                witness={"claimed": data["section"], "binary": section}, provenance=prov)))
        refs = [r for r in (data.get("referenced_by") or [])][:16]
        if refs and dec is not None and img.arch in ("x86_64", "x86"):
            seen = []
            for ref in refs:
                try:
                    insn = dec.decode(int(str(ref), 16))
                except ValueError:
                    insn = None
                if insn is not None and _refers(insn, va):
                    seen.append(insn.text())
            if seen:
                out.append((hid, "PASS", receipt(
                    "strings.referenced_by", VERSION, "the listed code refers to the string", "decode", "support",
                    f"{len(seen)} of {len(refs)} listed reference(s) compute or load {va:#x} directly",
                    "DIRECT_REFERENCE", scope="field", locator={"field": "referenced_by"},
                    witness={"instructions": seen[:8]}, provenance=prov)))
    for _, _, r in out:
        r["cost"] = clock.cost()
    return out


def _refers(insn, va):
    for op in insn.ops:
        if op.kind == "imm" and op.imm == va:
            return True
        if op.kind == "mem" and op.base == "rip" and insn.next + op.disp == va:
            return True
        if op.kind == "mem" and not op.base and not op.index and op.disp == va:
            return True
    return False


@xbin.plugin(name="string_validator", category=CATEGORY, display_name="String Validator",
             description="Checks proposed strings against the bytes stored at their address.", is_validator=True)
class StringValidator:
    def on_verify(self, task):
        img, dec, _, problem = open_binary(task.binary_id, task.binary_path)
        hyps = task.hypotheses[:max(1, task.max_candidates)]
        if img is None:
            r = abstain(CHECK, VERSION, PROP, problem[0], problem[1])
            for h in hyps:
                task.submit(h["id"], "ABSTAIN", r)
            return
        for hid, verdict, r in check_string(img, dec, int(task.item_key, 16),
                                            [(h["id"], h.get("data")) for h in hyps]):
            task.submit(hid, verdict, r)


if __name__ == "__main__":
    xbin.start_worker()
