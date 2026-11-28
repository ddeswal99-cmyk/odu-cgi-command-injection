#!/usr/bin/env python3
"""Check the local tools used by the firmware analysis scripts.

Run:
    python3 scripts/doctor.py

The inspection checks are enough to verify and decrypt a package. The rebuild
checks are optional and are only needed for the lab appendix.
"""

from __future__ import annotations

import importlib.util
import shutil
import sys


def has_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def has_command(name: str) -> bool:
    return shutil.which(name) is not None


def report(label: str, ok: bool, required: bool, hint: str = "") -> bool:
    state = "OK" if ok else ("MISSING" if required else "optional")
    print(f"[{state:8}] {label}")
    if not ok and hint:
        print(f"           {hint}")
    return ok or not required


def main() -> int:
    print("Python:", sys.version.split()[0])
    print("Platform:", sys.platform)
    print()

    ok = True
    print("Inspection")
    ok &= report(
        "cryptography",
        has_module("cryptography"),
        True,
        "python3 -m pip install -r scripts/requirements.txt",
    )
    for cmd in (
        "ubireader_extract_images",
        "ubireader_extract_files",
        "ubireader_display_info",
        "ubireader_list_files",
    ):
        ok &= report(
            cmd,
            has_command(cmd),
            False,
            "install ubireader-ng: python3 -m pip install ubireader-ng",
        )
    for cmd in ("sha256sum", "cmp", "file", "readelf"):
        report(cmd, has_command(cmd), False, "install the matching host utility")

    print()
    print("Lab rebuild (optional)")
    for cmd in ("mkfs.ubifs", "ubinize", "qemu-arm-static"):
        report(
            cmd,
            has_command(cmd),
            False,
            "use a target-matched tool or a user-mode emulator/sysroot",
        )

    print()
    if ok:
        print("Ready for package inspection.")
        print("Next: python3 scripts/decrypt_extract.py --help")
        return 0

    print("Install the required item(s) above, then run this check again.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
