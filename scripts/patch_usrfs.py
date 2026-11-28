#!/usr/bin/env python3
"""Patch the target usrfs tree for the modified/unlocked web UI.

Changes:
  * all cm/*.html and js/*.js: COMMERCIAL, WWAN_IP_PASS_MODE and EoGRE
    placeholders -> unlocked/router-mode values
  * www/cgi-bin/FXcgiMain: constrain the PIN-lock command's `pin_setting`
    argument to one character (the only valid values are 0/1), closing the
    command-injection path in req_PINLockSave.cgi
  * web_ui_block.conf: empty by default
  * lighttpd.conf: remove both /foxusr/web_ui_block.conf includes, so the
    vendor web-UI gate cannot block the web UI

No ACS card, menu item, JavaScript, or acs_off.cgi is added.

The patched tree is intended to be rebuilt into usrfs.ubifs with mkfs.ubifs
and inserted into the signed system UBI image (same size / same CRC32).
"""

import argparse
import pathlib
import re
import shutil


PIN_OLD = b'3gcmif pin_setting -p1 "%s" -p2 "%s" 2>/dev/null'
# Must be no longer than PIN_OLD: this is a binary in-place overwrite, not an
# insert.  pin_code is validated as 4-8 digits by check_pin, so removing its
# quotes is safe; pin_setting is limited to one character.
PIN_NEW = b'3gcmif pin_setting -p1 "%.1s" -p2 %s 2>/dev/null'
assert len(PIN_NEW) <= len(PIN_OLD), (len(PIN_NEW), len(PIN_OLD))

LIGHTTPD_BLOCK = (
    '\n\t$HTTP["url"] =~ "^/cgi-bin/(cm|cgi)($|/)" {\n'
    '\t\tinclude "/foxusr/web_ui_block.conf"\n'
    '\t}'
)


def patch_html(path: pathlib.Path) -> bool:
    text = path.read_text(errors="surrogateescape")
    orig = text
    text = re.sub(r"~\*COMMERCIAL:[01]~", "0", text)
    text = re.sub(r"~\*WWAN_IP_PASS_MODE:[01]~", "0", text)
    text = re.sub(r"~\*EoGRE_Enabled(?::[01])?~", "0", text)
    if text != orig:
        path.write_text(text, errors="surrogateescape")
        return True
    return False


def patch_pin(path: pathlib.Path) -> None:
    data = bytearray(path.read_bytes())
    count = data.count(PIN_OLD)
    if count != 1:
        raise SystemExit(f"{path}: expected 1 PIN format string, found {count}")
    idx = data.index(PIN_OLD)
    before = len(data)
    # Overwrite exactly the old string; pad the remainder with NULs.  Never
    # insert bytes: this binary has no spare ELF section space and shifting
    # .rodata corrupts every later string/reference.
    data[idx:idx + len(PIN_OLD)] = PIN_NEW + b"\0" * (len(PIN_OLD) - len(PIN_NEW))
    if len(data) != before:
        raise SystemExit(f"{path}: PIN patch changed binary size")
    if data[idx + len(PIN_OLD)] != 0:
        raise SystemExit(f"{path}: PIN string is not NUL-terminated")
    path.write_bytes(data)
    print(f"PIN patch: {path} size={len(data)} newlen={len(PIN_NEW)}")


def enable_web_ui(usrfs: pathlib.Path) -> None:
    # The stock file contains a redirect-to-404 rule.  Empty is the
    # "enabled" state used by the vendor enable API.
    (usrfs / "web_ui_block.conf").write_bytes(b"")

    conf = usrfs / "lighttpd.conf"
    text = conf.read_text()
    count = text.count(LIGHTTPD_BLOCK)
    if count == 0:
        # Already patched (idempotent).
        if 'include "/foxusr/web_ui_block.conf"' in text:
            raise SystemExit(f"{conf}: web UI block include present but block form unknown")
    elif count == 2:
        text = text.replace(LIGHTTPD_BLOCK, "\n\t# web UI block disabled: UI is always enabled")
        conf.write_text(text)
    else:
        raise SystemExit(f"{conf}: expected 2 web UI block includes, found {count}")

    if 'include "/foxusr/web_ui_block.conf"' in text:
        raise SystemExit(f"{conf}: web UI block include still present")
    if text.count("{") != text.count("}"):
        raise SystemExit(f"{conf}: unbalanced braces after web UI patch")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="work/usrfs")
    ap.add_argument("--dst", default="work/usrfs_patched")
    args = ap.parse_args()

    src = pathlib.Path(args.src)
    dst = pathlib.Path(args.dst)
    if not src.is_dir():
        print(f"missing source: {src}")
        return 1
    if dst.exists():
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst, symlinks=True)

    # Remove a stale ACS-off CGI from an older patched tree if one exists.
    stale = dst / "www" / "cgi-bin" / "cgi" / "acs_off.cgi"
    if stale.exists() or stale.is_symlink():
        stale.unlink()

    changed = []
    for path in sorted((dst / "www" / "cm").glob("*.html")):
        if patch_html(path):
            changed.append(path.name)
    for path in sorted((dst / "www" / "js").glob("*.js")):
        if patch_html(path):
            changed.append(path.name)

    patch_pin(dst / "www" / "cgi-bin" / "FXcgiMain")
    enable_web_ui(dst)

    # Hard checks: no ACS card/menu/JS and no web UI gate.
    for needle in ('id="acs"', "acs_off", "ACS OFF", "adm-sw.html#acs"):
        for path in dst.rglob("*"):
            if path.is_file() and needle in path.read_text(errors="ignore"):
                raise SystemExit(f"unexpected {needle!r} in {path}")

    print("patched:", ", ".join(changed) if changed else "nothing")
    print("PIN format:", PIN_NEW.decode())
    print("web_ui_block.conf:", (dst / "web_ui_block.conf").stat().st_size, "bytes")
    print("lighttpd web_ui_block includes:", (dst / "lighttpd.conf").read_text().count("web_ui_block.conf"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
