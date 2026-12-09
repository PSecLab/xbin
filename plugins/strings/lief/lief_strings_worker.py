import os

import xbin

CATEGORY = "strings"
MIN_LENGTH = int(os.getenv("XBIN_STRINGS_MIN_LENGTH", "4"))


@xbin.plugin(
    name="lief_strings",
    category=CATEGORY,
    display_name="LIEF Strings",
    description="Finds the string literals in the binary's data sections (ASCII, UTF-8, UTF-16LE)."
)
class LiefStringsWorker:
    def on_new_binary(self, binary_path: str, requested_goals: list):
        import lief_helpers as L
        if requested_goals and CATEGORY not in requested_goals:
            return
        parsed = L.Parsed(binary_path)
        posted = 0
        for address, value, encoding, section in parsed.strings(MIN_LENGTH):
            posted += xbin.post_result(item_key=hex(address), confidence=0.9,
                                       data={"value": value, "encoding": encoding, "length": len(value),
                                             "section": section})
        print(f"[SUCCESS] LIEF posted {posted} strings for {os.path.basename(binary_path)}")


if __name__ == "__main__":
    xbin.start_worker()
