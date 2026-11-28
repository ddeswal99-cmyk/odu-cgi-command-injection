#!/usr/bin/env python3
"""Verify, decrypt and extract a signed firmware update package.

The script is written for the package family used by this bundle:

  * 0x100-byte header, 0x100-byte RSA signature over the header
  * header CRC32 in the last four header bytes
  * 16-byte-aligned encrypted image bodies
  * 3DES block cipher with the package key/IV schedule
  * descriptor table entries contain big-endian size and CRC32 values

Change the descriptor table names/offsets if the package schema differs.
The public key is read from public_key.pem next to this script unless
--public-key is supplied.

Usage:
    python3 decrypt_extract.py --package original.bin --out extracted
    python3 decrypt_extract.py --package original.bin --out extracted --extract-ubi
    python3 decrypt_extract.py --package original.bin --out extracted --no-verify
"""

import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except Exception:
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

HEADER_SIZE = 0x100
SIGNATURE_SIZE = 0x100
DATA_START = 0x200
DEFAULT_KEY = bytes(24)
DEFAULT_IV = b"\x01" * 8

# Descriptor size/CRC offsets for this package family.  Adjust only after
# validating the header layout of the package in front of you.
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


def crc32(buf: bytes) -> int:
    return zlib.crc32(buf) & 0xFFFFFFFF


def dec16(buf: bytes, key: bytes, iv: bytes) -> bytes:
    dec = Cipher(TripleDES(key), modes.ECB()).decryptor()
    iv_int = int.from_bytes(iv, "big")
    out = bytearray()
    for off in range(0, len(buf), 16):
        c0 = buf[off:off + 8]
        c1 = buf[off + 8:off + 16]
        p0 = (int.from_bytes(dec.update(c0), "big") ^ iv_int).to_bytes(8, "big")
        p1 = (int.from_bytes(dec.update(c1), "big") ^ int.from_bytes(c0, "big")).to_bytes(8, "big")
        out += p0 + p1
    return bytes(out)


def image_offsets(header: bytes):
    off = DATA_START
    images = []
    for name, (size_off, crc_off) in zip(NAMES, PAIRS):
        size = struct.unpack_from(">I", header, size_off)[0]
        crc = struct.unpack_from(">I", header, crc_off)[0]
        images.append((name, off, size, crc))
        if size:
            off += (size + 15) // 16 * 16
    return images


def load_public_key(path: Path):
    return serialization.load_pem_public_key(path.read_bytes())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--package", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--public-key", default=str(Path(__file__).with_name("public_key.pem")))
    ap.add_argument("--key", default=DEFAULT_KEY.hex(), help="cipher key as hex")
    ap.add_argument("--iv", default=DEFAULT_IV.hex(), help="initial IV as hex")
    ap.add_argument("--no-verify", action="store_true", help="skip RSA signature verification")
    ap.add_argument("--extract-ubi", action="store_true", help="run ubireader_extract_images on system.bin")
    args = ap.parse_args()

    package = Path(args.package)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    data = package.read_bytes()
    if len(data) < DATA_START:
        raise SystemExit("package too small")
    header = data[:HEADER_SIZE]
    header_crc = struct.unpack_from(">I", header, 0xFC)[0]
    if crc32(header[:0xFC]) != header_crc:
        raise SystemExit("header CRC32 mismatch")

    signature_ok = False
    if not args.no_verify:
        key = load_public_key(Path(args.public_key))
        try:
            key.verify(data[SIGNATURE_SIZE:SIGNATURE_SIZE * 2], header,
                       padding.PKCS1v15(), hashes.SHA256())
            signature_ok = True
        except Exception as exc:
            raise SystemExit(f"signature verification failed: {exc}")

    key = bytes.fromhex(args.key)
    iv = bytes.fromhex(args.iv)
    manifest = {
        "package": str(package),
        "package_size": len(data),
        "package_sha256": hashlib.sha256(data).hexdigest(),
        "header_crc32": f"0x{header_crc:08x}",
        "signature_verified": signature_ok,
        "images": [],
    }

    for name, off, size, expected_crc in image_offsets(header):
        if size == 0:
            manifest["images"].append({"name": name, "offset": off, "size": 0, "crc32": "0x00000000"})
            continue
        cipher_len = (size + 15) // 16 * 16
        if off + cipher_len > len(data):
            raise SystemExit(f"{name}: body exceeds package")
        plain = dec16(data[off:off + cipher_len], key, iv)[:size]
        got_crc = crc32(plain)
        if got_crc != expected_crc:
            raise SystemExit(f"{name}: CRC32 0x{got_crc:08x} != 0x{expected_crc:08x}")
        (out / f"{name}.bin").write_bytes(plain)
        manifest["images"].append({
            "name": name,
            "offset": off,
            "size": size,
            "crc32": f"0x{got_crc:08x}",
            "sha256": hashlib.sha256(plain).hexdigest(),
        })
        print(f"{name:16s} offset=0x{off:08x} size={size:9d} crc=0x{got_crc:08x}")

    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    system = out / "system.bin"
    if args.extract_ubi and system.exists():
        tool = shutil.which("ubireader_extract_images")
        if not tool:
            print("ubireader_extract_images not found in PATH; skipped UBI extraction")
        else:
            subprocess.run([tool, "-o", str(out / "ubi"), str(system)], check=False)

    print(f"wrote {out} ({len(manifest['images'])} descriptors)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
