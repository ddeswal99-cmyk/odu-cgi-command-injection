#!/usr/bin/env python3
"""Finish a 2-volume ubinize image for the signed target system slot.

ubinize cannot create the stock empty systemrw/persist volumes from a
zero-length image, so the two-volume image is completed here:

  * copy the stock volume-table records for systemrw (3) and persist (4)
    into both layout-volume copies (PEB 0 and PEB 1)
  * pad the image to the exact signed system size
  * alter four bytes in the free area of layout PEB 0 so the whole-image
    CRC32 equals the signed descriptor value

The volume-table records carry their own CRC32 and are copied verbatim from
the stock image.  The signed 0x100-byte package header is not touched.

Usage:
    python3 finish_ubi.py \
        --ubi rebuilt/rootfs_usrfs.ubi \
        --stock stock-system.bin \
        --out rebuilt/system.bin \
        --target-size <signed-system-size> \
        --target-crc <signed-system-crc> \
        --peb-size 262144
"""

import argparse
import struct
import zlib
from pathlib import Path

DEFAULT_PEB = 262144
DEFAULT_VTBL_OFF = 0x2000
DEFAULT_VTBL_REC = 172
DEFAULT_PATCH_OFF = 0xA000


def ub_crc(buf: bytes) -> int:
    return (~zlib.crc32(buf)) & 0xFFFFFFFF


def add_empty_volumes(img: bytearray, stock: bytes, peb_size: int,
                      vtbl_off: int, vtbl_rec: int) -> None:
    for idx in (3, 4):
        rec = stock[vtbl_off + idx * vtbl_rec:vtbl_off + (idx + 1) * vtbl_rec]
        if len(rec) != vtbl_rec or rec[12] != 1:
            raise SystemExit(f"stock table record {idx} is not a dynamic volume")
        if struct.unpack_from(">I", rec, 168)[0] != ub_crc(rec[:168]):
            raise SystemExit(f"stock table record {idx} CRC is bad")
        for peb in (0, 1):
            off = peb * peb_size + vtbl_off + idx * vtbl_rec
            if off + vtbl_rec > len(img):
                raise SystemExit("rebuilt image is too small for the volume table")
            img[off:off + vtbl_rec] = rec

    # Volume 2 is intentionally unused; keep the empty record from ubinize.
    for peb in (0, 1):
        off = peb * peb_size + vtbl_off + 2 * vtbl_rec
        if off + vtbl_rec > len(img):
            raise SystemExit("rebuilt image is too small for the volume table")
        if img[off + 12] != 0 or img[off + 14:off + 16] != b"\0\0":
            raise SystemExit("volume-table slot 2 is not empty")


def force_crc(img: bytearray, target: int, patch_off: int) -> None:
    if img[patch_off:patch_off + 4] != b"\xff" * 4:
        raise SystemExit(f"CRC patch area at {patch_off:#x} is not erased")
    base = bytearray(img)
    base[patch_off:patch_off + 4] = b"\0" * 4
    c0 = zlib.crc32(base) & 0xFFFFFFFF

    cols = []
    for bit in range(32):
        probe = bytearray(base)
        probe[patch_off + (bit // 8)] = 1 << (bit % 8)
        cols.append((zlib.crc32(probe) & 0xFFFFFFFF) ^ c0)

    need = (target ^ c0) & 0xFFFFFFFF
    rows = []
    for row_bit in range(32):
        row = 0
        for col in range(32):
            if (cols[col] >> row_bit) & 1:
                row |= 1 << col
        if (need >> row_bit) & 1:
            row |= 1 << 32
        rows.append(row)

    pivot_cols = []
    r = 0
    for col in range(32):
        p = next((i for i in range(r, 32) if (rows[i] >> col) & 1), None)
        if p is None:
            continue
        rows[r], rows[p] = rows[p], rows[r]
        for i in range(32):
            if i != r and ((rows[i] >> col) & 1):
                rows[i] ^= rows[r]
        pivot_cols.append(col)
        r += 1

    for i in range(r, 32):
        if (rows[i] & ((1 << 32) - 1)) == 0 and ((rows[i] >> 32) & 1):
            raise SystemExit("CRC32 system is inconsistent")

    sol = 0
    for i, col in enumerate(pivot_cols):
        if (rows[i] >> 32) & 1:
            sol |= 1 << col

    word = bytearray(4)
    for bit in range(32):
        if (sol >> bit) & 1:
            word[bit // 8] |= 1 << (bit % 8)
    img[patch_off:patch_off + 4] = word

    got = zlib.crc32(img) & 0xFFFFFFFF
    if got != target:
        raise SystemExit(f"CRC patch failed: {got:#x} != {target:#x}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ubi", required=True, help="ubinize output with rootfs+usrfs only")
    ap.add_argument("--stock", required=True, help="stock system UBI for table records")
    ap.add_argument("--out", required=True, help="finished system image")
    ap.add_argument("--target-size", type=lambda s: int(s, 0), required=True,
                    help="system size from the signed package header")
    ap.add_argument("--target-crc", type=lambda s: int(s, 0), required=True,
                    help="system CRC32 from the signed package header")
    ap.add_argument("--peb-size", type=lambda s: int(s, 0), default=DEFAULT_PEB,
                    help="physical erase block size (default: 262144)")
    ap.add_argument("--vtbl-offset", type=lambda s: int(s, 0), default=DEFAULT_VTBL_OFF,
                    help="volume-table offset inside a layout PEB (default: 0x2000)")
    ap.add_argument("--vtbl-record", type=int, default=DEFAULT_VTBL_REC,
                    help="volume-table record size (default: 172)")
    ap.add_argument("--patch-offset", type=lambda s: int(s, 0), default=DEFAULT_PATCH_OFF,
                    help="four erased bytes used for the CRC32 adjustment")
    args = ap.parse_args()

    if args.target_size <= 0 or args.target_size % args.peb_size:
        raise SystemExit("target size must be a positive multiple of the PEB size")
    table_end = args.vtbl_offset + 5 * args.vtbl_record
    if args.patch_offset < table_end or args.patch_offset + 4 > args.peb_size:
        raise SystemExit("patch offset must be in erased PEB-0 space after the volume table")

    img = bytearray(Path(args.ubi).read_bytes())
    stock = Path(args.stock).read_bytes()
    if len(stock) < args.target_size:
        raise SystemExit(f"{args.stock} is smaller than the target size")
    if len(img) > args.target_size:
        raise SystemExit(f"{args.ubi} is too large: {len(img)} > {args.target_size}")
    add_empty_volumes(img, stock, args.peb_size, args.vtbl_offset, args.vtbl_record)
    if len(img) < args.target_size:
        img += b"\xff" * (args.target_size - len(img))
    force_crc(img, args.target_crc, args.patch_offset)

    Path(args.out).write_bytes(img)
    print(f"wrote {args.out} size={len(img)} crc={zlib.crc32(img) & 0xFFFFFFFF:#010x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
