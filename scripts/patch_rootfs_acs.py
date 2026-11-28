#!/usr/bin/env python3
"""Point the ACS/TR-069 client at a local URL in a rootfs tree.

This is a template for the common configuration points:
  * etc/ath/cwmpcfg (default URL plus an unconditional boot-time override)
  * etc/cfg/main/cwmp_V01.cfg (URL, InitServer_0_URL, CRS URL list)
  * sbin/cwmpCPE (hard-coded fallback URL, NUL-padded in place)

Adjust the path/URL patterns for the package you are working on.

Usage:
    python3 patch_rootfs_acs.py --rootfs work/rootfs \
        --acs-url http://127.0.0.1/
"""

import argparse
import pathlib
import re


def patch_cwmpcfg(path: pathlib.Path, url: str) -> bool:
    text = path.read_text()
    original = text
    # Replace any existing default assignment.
    text = re.sub(
        r'(cfg -a ACSSERVERURL=\$\{ACSSERVERURL:=")[^"]*("\})',
        lambda m: m.group(1) + url + m.group(2),
        text,
    )
    override = "cfg -a ACSSERVERURL=" + url
    if override not in text:
        marker = "# output to cwmpEvent.dat for broker"
        if marker not in text:
            raise SystemExit(f"{path}: cwmpEvent marker not found")
        text = text.replace(
            marker,
            "# Force the ACS to the local endpoint every boot.\n"
            + override
            + "\n\n"
            + marker,
            1,
        )
    if text != original:
        path.write_text(text)
        return True
    return False


def patch_cwmp_v01(path: pathlib.Path, url: str) -> bool:
    lines = path.read_text().splitlines(keepends=True)
    changed = False
    out = []
    for line in lines:
        if line.startswith("URL="):
            new = "URL=" + url + "\n"
        elif line.startswith("InitServer_0_URL="):
            new = "InitServer_0_URL=" + url + "\n"
        elif line.startswith("X_RJIL_COM_CRSURLList="):
            new = "X_RJIL_COM_CRSURLList=" + url.split("://")[-1].rstrip("/") + "\n"
        else:
            out.append(line)
            continue
        if new != line:
            changed = True
        out.append(new)
    if changed:
        path.write_text("".join(out))
    return changed


def patch_cwmpcpe(path: pathlib.Path, url: str) -> bool:
    data = bytearray(path.read_bytes())
    # Match a typical http(s) fallback ending in /ACS, without assuming host.
    matches = list(re.finditer(rb"https?://[^\x00]*?/ACS", data))
    if not matches:
        print(f"{path}: no fallback /ACS URL found; not changed")
        return False
    changed = False
    for m in matches:
        old = m.group(0)
        new = url.encode()
        if len(new) > len(old):
            raise SystemExit(f"{path}: replacement URL longer than original")
        data[m.start():m.end()] = new + b"\0" * (len(old) - len(new))
        changed = True
    if changed:
        path.write_bytes(data)
    return changed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", default="work/rootfs")
    ap.add_argument("--acs-url", default="http://127.0.0.1/")
    args = ap.parse_args()

    root = pathlib.Path(args.rootfs)
    if not root.is_dir():
        print(f"missing rootfs: {root}")
        return 1

    changed = []
    for rel, func in (
        ("etc/ath/cwmpcfg", patch_cwmpcfg),
        ("etc/cfg/main/cwmp_V01.cfg", patch_cwmp_v01),
        ("sbin/cwmpCPE", patch_cwmpcpe),
    ):
        path = root / rel
        if path.exists() and func(path, args.acs_url):
            changed.append(rel)

    print("ACS patches:", ", ".join(changed) if changed else "none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
