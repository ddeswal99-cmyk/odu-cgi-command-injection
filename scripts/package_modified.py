#!/usr/bin/env python3
"""Package a modified system image into the signed vendor firmware update file.

The package header and its RSA-2048 signature are left untouched.  The
modified system image must have the same size and CRC32 as the original
system image (the CRC32 is covered by the signed header).  Only the
encrypted image body is replaced.

The public key is read from public_key.pem next to this script unless
--public-key is supplied.

Usage:
    python3 package_modified.py \
        --package original.bin \
        --system system.bin \
        --out modified.bin
"""

import argparse
import struct
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except Exception:
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

KEY = bytes(24)
IV = b"\x01" * 8
IV_INT = int.from_bytes(IV, "big")
HEADER_SIZE = 0x100
SIGNATURE_SIZE = 0x100
DATA_START = 0x200

PAIRS = [
    (0x04, 0x08), (0x10, 0x14), (0x1C, 0x20), (0x28, 0x2C),
    (0x34, 0x38), (0x40, 0x44), (0x4C, 0x50), (0x58, 0x5C),
    (0x64, 0x68), (0x88, 0x8C), (0xAC, 0xB0), (0x94, 0x98),
    (0xB8, 0xBC), (0xC4, 0xC8), (0xD0, 0xD4), (0x7C, 0x80),
    (0xA0, 0xA4),
]
NAMES = [
    "sbl", "tz", "tz_devcfg", "xbl_config", "multi_image", "aop",
    "qhee", "abl", "uefi", "boot", "system", "qdsp",
    "multi_image_qti", "ipa_fw", "xbl_ramdump", "vendor", "sec",
]

def crc32(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF


def enc16(buf: bytes) -> bytes:
    enc = Cipher(TripleDES(KEY), modes.ECB()).encryptor()
    out = bytearray()
    for off in range(0, len(buf), 16):
        c0 = enc.update(
            (int.from_bytes(buf[off:off + 8], "big") ^ IV_INT).to_bytes(8, "big")
        )
        c1 = enc.update(
            (int.from_bytes(buf[off + 8:off + 16], "big")
             ^ int.from_bytes(c0, "big")).to_bytes(8, "big")
        )
        out += c0 + c1
    return bytes(out)


def dec16(buf: bytes) -> bytes:
    dec = Cipher(TripleDES(KEY), modes.ECB()).decryptor()
    out = bytearray()
    for off in range(0, len(buf), 16):
        c0 = buf[off:off + 8]
        c1 = buf[off + 8:off + 16]
        p0 = (int.from_bytes(dec.update(c0), "big") ^ IV_INT).to_bytes(8, "big")
        p1 = (int.from_bytes(dec.update(c1), "big")
              ^ int.from_bytes(c0, "big")).to_bytes(8, "big")
        out += p0 + p1
    return bytes(out)


def image_offsets(hdr: bytes):
    off = DATA_START
    result = []
    for name, (so, co) in zip(NAMES, PAIRS):
        size = struct.unpack_from(">I", hdr, so)[0]
        crc = struct.unpack_from(">I", hdr, co)[0]
        if size == 0:
            result.append((name, off, 0, crc))
            continue
        result.append((name, off, size, crc))
        off += (size + 15) // 16 * 16
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--package", default="original.bin")
    ap.add_argument("--system", default="system.bin")
    ap.add_argument("--out", default="modified.bin")
    ap.add_argument("--public-key", default=str(Path(__file__).with_name("public_key.pem")))
    args = ap.parse_args()

    pkg = bytearray(Path(args.package).read_bytes())
    system = Path(args.system).read_bytes()
    hdr = bytes(pkg[:HEADER_SIZE])

    images = image_offsets(hdr)
    entry = next((x for x in images if x[0] == "system"), None)
    if not entry:
        print("system image not found")
        return 1
    _, sys_off, sys_size, sys_crc = entry
    print(f"system offset=0x{sys_off:x} size={sys_size} crc=0x{sys_crc:08x}")
    if len(system) != sys_size:
        print(f"system size mismatch: {len(system)} != {sys_size}")
        return 1
    if crc32(system) != sys_crc:
        print(f"system CRC mismatch: 0x{crc32(system):08x} != 0x{sys_crc:08x}")
        return 1
    pad = (-len(system)) % 16
    cipher = enc16(system + b"\0" * pad)
    if sys_off + len(cipher) > len(pkg):
        print("system image exceeds package")
        return 1
    if len(cipher) != (sys_size + 15) // 16 * 16:
        print("encrypted system length is inconsistent")
        return 1

    old_header_crc = struct.unpack_from(">I", hdr, 0xFC)[0]
    if crc32(hdr[:0xFC]) != old_header_crc:
        print("original header CRC is bad")
        return 1
    pub = serialization.load_pem_public_key(Path(args.public_key).read_bytes())
    sig = bytes(pkg[HEADER_SIZE:HEADER_SIZE + SIGNATURE_SIZE])
    pub.verify(sig, hdr, padding.PKCS1v15(), hashes.SHA256())
    print("header signature: OK (before)")

    pkg[sys_off:sys_off + len(cipher)] = cipher
    print("re-encrypted system image inserted")

    # Verify the new package.
    new_hdr = bytes(pkg[:HEADER_SIZE])
    if crc32(new_hdr[:0xFC]) != old_header_crc:
        print("new header CRC changed unexpectedly")
        return 1
    pub.verify(bytes(pkg[HEADER_SIZE:HEADER_SIZE + SIGNATURE_SIZE]),
               new_hdr, padding.PKCS1v15(), hashes.SHA256())
    print("header signature: OK (after)")

    for name, off, size, crc in images:
        if size == 0:
            continue
        ct_len = (size + 15) // 16 * 16
        plain = dec16(bytes(pkg[off:off + ct_len]))[:size]
        got = crc32(plain)
        ok = got == crc
        print(f"  {name:16s} size={size:9d} crc=0x{got:08x} {'OK' if ok else 'BAD'}")
        if not ok:
            return 1
        if name == "system" and plain != system:
            print("system plaintext mismatch")
            return 1

    Path(args.out).write_bytes(pkg)
    print(f"wrote {args.out} ({len(pkg)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
