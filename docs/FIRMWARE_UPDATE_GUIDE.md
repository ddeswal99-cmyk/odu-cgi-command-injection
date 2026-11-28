# Appendix: offline firmware package analysis and rebuild

> **Supporting lab material.** Start with the vulnerability analysis in
> [`FIRMWARE_UPDATE_VERIFICATION.md`](FIRMWARE_UPDATE_VERIFICATION.md). This
> appendix documents how the package format and offline checks were studied
> and how a lab image can be reproduced for verification. It is not a
> universal bypass and it is not a remote exploit guide.

This appendix documents the signed update-package format and the offline
analysis/rebuild workflow used in the accompanying security research. It is
written for firmware you own or are explicitly authorized to analyze. Every
package-specific value must be derived from the file in front of you.

For the command-injection advisory, see
[`COMMAND_INJECTION.md`](COMMAND_INJECTION.md).

## Security context: command injection

The defensive changes used in this research target CGI handlers that place
request fields into shell commands. The common pattern is a `sprintf`-built
command passed to `system()` or `popen()`, with insufficient validation of
IP, MAC, hostname, tunnel-name, or PIN-selector fields. The fix is to validate
strictly, prefer `execve` with an argument vector, and apply binary patches as
same-length in-place overwrites so the ELF layout is not shifted.

The detailed root-cause analysis, affected handler patterns, remediation
guidance, and lab-only verification plan are in
[`COMMAND_INJECTION.md`](COMMAND_INJECTION.md). No weaponized or destructive
tooling is included; the demo PoC is limited to authorized lab use.

The bundle intentionally contains **no firmware update images, no extracted
filesystems, no dumps, and no private keys**. You must supply the original
update package and the public key that matches it. The included
`public_key.pem` is a vendor
verification key for the package family these scripts were tested against;
replace it if your package uses a different key.

> Only analyze or reproduce firmware for devices you own or are explicitly
> authorized to service. Keep a known-good recovery path available before
> writing anything to a device.

## Contents

| Path | Purpose |
|---|---|
| `scripts/decrypt_extract.py` | Verify the package header/signature, decrypt every image body, check CRCs, and optionally extract the system UBI image. |
| `scripts/package_modified.py` | Replace the encrypted system body in the original package and verify the result. Header and signature stay byte-identical. |
| `scripts/finish_ubi.py` | Complete a two-volume `ubinize` image: copy empty-volume table records, pad to the signed size, and match the signed whole-image CRC32 for lab verification. |
| `scripts/patch_usrfs.py` | Template for web UI unlock, static index, web-UI gate removal, and the PIN command-injection fix. |
| `scripts/patch_rootfs_router.py` | Template for making Router mode the boot default and disabling the alternate tunnel/bridge mode. |
| `scripts/patch_rootfs_acs.py` | Template for pointing the ACS/TR-069 client at a local URL and removing the remote default. |
| `scripts/public_key.pem` | RSA public key used to verify the package header signature. |
| `scripts/requirements.txt` | Python dependencies. |
| `examples/ubi.ini` | Example `ubinize` volume configuration. |

## 1. Host setup

Use a disposable working directory. Do not work inside the release bundle.

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r scripts/requirements.txt
```

`ubireader-ng` provides the `ubireader_*` commands used below:

```bash
command -v ubireader_extract_images
command -v ubireader_extract_files
command -v ubireader_display_info
command -v ubireader_list_files
```

`mkfs.ubifs` and `ubinize` must match the target's page size, erase-block
size, and CPU architecture. If they are target binaries, run them through a
matching user-mode emulator and sysroot:

```bash
QEMU=qemu-arm-static
SYSROOT="$PWD/work/sysroot"

$QEMU -L "$SYSROOT" ./tools/mkfs.ubifs --help
$QEMU -L "$SYSROOT" ./tools/ubinize --help
```

The sysroot must contain the target dynamic loader and the libraries that
`mkfs.ubifs`/`ubinize` need. If native host tools are available with the same
geometry support, use them instead.

Create a workspace:

```bash
mkdir -p work/decrypted work/volumes work/rootfs work/usrfs \
         work/rebuilt work/output
cp -a original.bin work/original.bin
sha256sum work/original.bin | tee work/original.sha256
```

Keep `work/original.bin` read-only for the rest of the process.

## 2. Package layout used by these scripts

The package family handled here has a fixed layout:

```text
0x0000  header, 0x100 bytes
0x0100  signature, 0x100 bytes (RSA-2048, PKCS#1 v1.5, SHA-256)
0x0200  encrypted image bodies, in descriptor order
```

Each image body is independently encrypted. The cipher construction is a
3DES-EDE ECB primitive used in 16-byte blocks with an 8-byte chaining value:

```text
c0 = E(p0 XOR IV)
c1 = E(p1 XOR c0)
```

The IV is reset for every image body. The package family uses a 24-byte key
and an 8-byte IV; both are constants in the scripts. Confirm the key/IV and
chaining rule on a package that decrypts to a valid descriptor CRC before
trusting them for a different build.

Bodies start on 16-byte boundaries. The encrypted length is the signed size
rounded up to a multiple of 16:

```text
cipher_len = (size + 15) // 16 * 16
```

The descriptor table is a list of big-endian 32-bit pairs. The scripts use the
following names and header offsets:

| Name | Size offset | CRC32 offset |
|---|---:|---:|
| `sbl` | `0x04` | `0x08` |
| `tz` | `0x10` | `0x14` |
| `tz_devcfg` | `0x1c` | `0x20` |
| `xbl_config` | `0x28` | `0x2c` |
| `multi_image` | `0x34` | `0x38` |
| `aop` | `0x40` | `0x44` |
| `qhee` | `0x4c` | `0x50` |
| `abl` | `0x58` | `0x5c` |
| `uefi` | `0x64` | `0x68` |
| `boot` | `0x88` | `0x8c` |
| `system` | `0xac` | `0xb0` |
| `qdsp` | `0x94` | `0x98` |
| `multi_image_qti` | `0xb8` | `0xbc` |
| `ipa_fw` | `0xc4` | `0xc8` |
| `xbl_ramdump` | `0xd0` | `0xd4` |
| `vendor` | `0x7c` | `0x80` |
| `sec` | `0xa0` | `0xa4` |

The header CRC32 covers `header[0x000:0x0fc]` and is stored big-endian at
`0x0fc`. The signature covers exactly the 0x100-byte header, not the bodies.

If your package has a different table, update `PAIRS` and `NAMES` in **both**
`decrypt_extract.py` and `package_modified.py`. Keep them identical; a
mismatch will decrypt the wrong bytes or compute the wrong offsets.

## 3. Verify and decrypt the original package

Always verify the original before modifying anything:

```bash
python3 scripts/decrypt_extract.py \
  --package work/original.bin \
  --out work/decrypted
```

The script:

1. checks the header CRC32;
2. verifies the RSA signature over the header with `public_key.pem`;
3. walks the descriptor table;
4. decrypts each body;
5. checks each body's CRC32 against the signed value;
6. writes each image plus `manifest.json`.

Expected output includes one line per image:

```text
system           offset=0x<offset> size=<size> crc=0x<crc>
```

The exact offset, size, and CRC are package-specific. Record the `system`
values:

```bash
python3 - <<'PY'
import json
m = json.load(open("work/decrypted/manifest.json"))
print("signature_verified:", m["signature_verified"])
for img in m["images"]:
    if img["name"] == "system":
        print("size:", img["size"])
        print("crc32:", img["crc32"])
        print("sha256:", img["sha256"])
PY
```

Use these as `TARGET_SIZE` and `TARGET_CRC` later. They are covered by the
signed header and must not change.

`manifest.json` also contains the package SHA-256. Keep it with the build
notes.

### Exploratory extraction

If the signature does not verify because you are testing a different key, the
decryptor can still be used for inspection:

```bash
python3 scripts/decrypt_extract.py \
  --package work/original.bin \
  --out work/decrypted-noverify \
  --no-verify
```

`--no-verify` skips only the signature check. Descriptor CRCs are still
checked. Never ship an image produced from an unverified package without a
separate explanation of why the header is trusted.

### Optional UBI extraction

```bash
python3 scripts/decrypt_extract.py \
  --package work/original.bin \
  --out work/decrypted \
  --extract-ubi
```

This runs `ubireader_extract_images` on `system.bin` and puts the volumes
under `work/decrypted/ubi/`. If the command is not on `PATH`, extract manually
in the next step.

## 4. Inspect the system UBI

```bash
ubireader_display_info work/decrypted/system.bin \
  | tee work/volumes/system-info.txt
```

Record:

* physical erase-block (PEB) size;
* logical erase-block (LEB) size;
* minimum I/O size;
* subpage size;
* total PEB count;
* volume names, IDs, types, flags;
* LEB counts for `rootfs` and `usrfs`;
* which volumes are empty;
* the UBI image sequence number, if the platform checks it.

Extract the volume images:

```bash
ubireader_extract_images \
  -o work/volumes \
  work/decrypted/system.bin
```

Then extract the filesystems:

```bash
ROOTFS_UBIFS=$(find work/volumes -name '*vol-rootfs.ubifs' | head -1)
USRFS_UBIFS=$(find work/volumes -name '*vol-usrfs.ubifs' | head -1)

ubireader_extract_files -o work/rootfs "$ROOTFS_UBIFS"
ubireader_extract_files -o work/usrfs  "$USRFS_UBIFS"
```

If the image contains empty `systemrw` or `persist` volumes, their extracted
files are zero bytes. Do not try to rebuild them with `mkfs.ubifs`. They are
volume-table entries without data, and `finish_ubi.py` restores their records.

### Trust the extracted tree, not only the listing

Some UBIFS tools report a `file_leng` that sums stale or duplicated data
nodes. That value can be larger than the current file. For decisions:

* use the actual extracted file size;
* read ELF headers for binaries;
* compare current paths against the stock tree;
* treat a listing-only discrepancy as a tool artifact until confirmed.

Also check permissions from the volume image, because extraction on a
non-root host can drop ownership or mode bits:

```bash
ubireader_list_files -P /www "$USRFS_UBIFS" | head
ubireader_list_files -P /etc "$ROOTFS_UBIFS" | head
```

## 5. Patch the filesystems

Copy the extracted trees before patching. Keep the extracted originals for
comparison.

```bash
cp -a work/rootfs work/rootfs.stock
cp -a work/usrfs  work/usrfs.stock
```

The patch scripts are templates. Read each one before running it and confirm
that the strings, paths, and counts match your build.

### 5.1 Web UI and PIN patch

```bash
python3 scripts/patch_usrfs.py \
  --src work/usrfs \
  --dst work/usrfs_patched
```

This template does four things:

* replaces UI placeholder tokens with unlocked/router-mode values;
* applies a same-length PIN command fix in the web CGI binary;
* empties the web-UI block file so the UI is enabled;
* removes the corresponding `lighttpd.conf` includes.

The PIN replacement is deliberately length-preserving:

```text
old: 3gcmif pin_setting -p1 "%s" -p2 "%s" 2>/dev/null
new: 3gcmif pin_setting -p1 "%.1s" -p2 %s 2>/dev/null
```

It constrains the first argument to one character and removes quoting from the
second, closing the command-injection path while keeping the binary size
unchanged. The new string must be no longer than the old one. The script
checks that exactly one occurrence exists and that the following byte is NUL.

The lighttpd patch expects exactly two matching include blocks. If it reports
a different count, inspect `lighttpd.conf` and adapt the block text; do not
force a replacement that leaves unbalanced braces.

### 5.2 ACS / TR-069 patch

```bash
python3 scripts/patch_rootfs_acs.py \
  --rootfs work/rootfs \
  --acs-url "$ACS_URL"
```

Set `ACS_URL` to the local endpoint you want, for example a loopback HTTP
URL. The script updates:

* the default assignment and an unconditional boot-time override in
  `etc/ath/cwmpcfg`;
* `URL`, `InitServer_0_URL`, and the CRS URL list in
  `etc/cfg/main/cwmp_V01.cfg`;
* the hard-coded fallback URL in `sbin/cwmpCPE`, using a NUL-padded in-place
  overwrite.

If a file is absent, the script skips it. If the fallback URL in `cwmpCPE` is
longer than the original, the script refuses; find a shorter local URL or
relocate the string properly instead of inserting bytes.

### 5.3 Router-mode patch

```bash
python3 scripts/patch_rootfs_router.py --rootfs work/rootfs
```

This template sets the XML defaults to Router mode, enables LAN statistics,
clears the alternate IPA configuration, and inserts boot-time `sed`
enforcement into:

* `etc/initscripts/pre_mount_foxusr.sh`
* `etc/broker/brokerinit`

The boot-time enforcement matters because a previous setting in the writable
data volume can otherwise survive an update. Confirm the marker text and the
surrounding shell block match your build before relying on the patch.

### 5.4 Manual patches and new files

For any additional change:

* keep text file line endings and permissions;
* run `sh -n` on every modified shell script;
* run `python3 -m py_compile` on every modified Python file;
* keep binary patches same-length and in-place;
* verify bytes after the patch are unchanged;
* verify ELF section and program headers still fit inside the file;
* add a static `index.html` if the web server has no directory index and the
  root path must work;
* remove debug pages, logs, test credentials, and remote-access services from
  production images.

A safe binary overwrite looks like this:

```python
old = b"exact old bytes"
new = b"shorter or equal replacement"
assert len(new) <= len(old)
i = data.index(old)
data[i:i + len(old)] = new + b"\0" * (len(old) - len(new))
assert len(data) == original_size
```

Do **not** use a slice assignment with a longer replacement. It shifts every
following byte and can corrupt string tables, section offsets, and code
references even though the program still appears to be a valid ELF.

Set important modes explicitly after patching:

```bash
chmod 0755 work/usrfs_patched/www/cgi-bin/<cgi-binary>
chmod 0644 work/usrfs_patched/www/index.html
chmod 0400 work/rootfs/etc/shadow
```

Use the stock modes as the source of truth; the values above are examples.

### 5.5 Remove debug and remote-access items

Check for and remove, if present:

* SSH server binaries, host keys, units, and `authorized_keys`;
* `telnetd`, `inetd`, passwordless `nc` listeners, and shell-on-port units;
* firewall rules that open ports 22 or 23;
* diagnostic CGI pages, diagnostic scripts, and web diagnostic logs;
* debug-only root password hashes or extra accounts;
* debug logging services and verbose boot flags.

Stock client binaries such as `nc` and `telnet` may remain if they are part of
the vendor image; a client is not a listener. Verify that no service or unit
starts them in server mode.

## 6. Rebuild the UBIFS volumes

Use the geometry from the stock image. Example variables:

```bash
PEB_SIZE=<peb-size>
LEB_SIZE=<leb-size>
MIN_IO=<min-io-size>
SUBPAGE=<subpage-size>
ROOTFS_LEBS=<rootfs-leb-count>
USRFS_LEBS=<usrfs-leb-count>
TOTAL_PEBS=<total-peb-count>
UBI_SEQ=<image-sequence>
```

Every value above is a placeholder. Replace each one with the value reported
for your package before running a command.

Build rootfs:

```bash
$QEMU -L "$SYSROOT" ./tools/mkfs.ubifs \
  -U -F \
  -m "$MIN_IO" \
  -e "$LEB_SIZE" \
  -c "$ROOTFS_LEBS" \
  -r work/rootfs \
  -o work/rebuilt/rootfs.ubifs
```

Build usrfs:

```bash
$QEMU -L "$SYSROOT" ./tools/mkfs.ubifs \
  -U -F \
  -m "$MIN_IO" \
  -e "$LEB_SIZE" \
  -c "$USRFS_LEBS" \
  -r work/usrfs_patched \
  -o work/rebuilt/usrfs.ubifs
```

Notes:

* `-U` squashes ownership. Use it when the stock image uses squashed UIDs, or
  when extraction lost ownership. Do not use it if specific owners matter.
* `-F` fixes free-space accounting. Use the same flags as the stock build;
  adding flags blindly can change the superblock.
* `-c` is the maximum LEB count for the volume, not a byte size.
* `-m` is the minimum I/O size and must match the target.
* `-e` is the LEB size, normally PEB size minus two erase-block headers.

Pad each image to its full volume size with `0xFF`:

```bash
python3 - work/rebuilt/rootfs.ubifs "$ROOTFS_LEBS" "$LEB_SIZE" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
lebs = int(sys.argv[2])
leb_size = int(sys.argv[3])
data = path.read_bytes()
need = lebs * leb_size
if len(data) > need:
    raise SystemExit(f"{path}: {len(data)} > {need}")
path.write_bytes(data + b"\xff" * (need - len(data)))
print(f"{path}: {len(data)} -> {need}")
PY
```

Repeat for `usrfs.ubifs` with `USRFS_LEBS`. A padded file must be exactly
`volume_lebs * leb_size`.

If `mkfs.ubifs` reports that the filesystem does not fit, the extracted tree
is larger than the stock volume. Remove generated files, verify that stale
extraction output was not copied into the tree, or adjust the volume layout
only if the signed system size allows it.

## 7. Build the UBI image

Create a `ubinize` configuration based on `examples/ubi.ini`. Run `ubinize`
from `work/` so the relative image paths resolve:

```ini
[rootfs]
mode=ubi
image=rebuilt/rootfs.ubifs
vol_id=0
vol_type=dynamic
vol_name=rootfs

[usrfs]
mode=ubi
image=rebuilt/usrfs.ubifs
vol_id=1
vol_type=dynamic
vol_name=usrfs
vol_flags=autoresize
```

Run:

```bash
cd work

$QEMU -L "$SYSROOT" ../tools/ubinize \
  -o rebuilt/rootfs_usrfs.ubi \
  -p "$PEB_SIZE" \
  -m "$MIN_IO" \
  -s "$SUBPAGE" \
  -Q "$UBI_SEQ" \
  ubi.ini
```

Use the stock volume IDs, names, types, and flags. `autoresize` belongs on the
last data volume only if stock uses it. If `ubinize` warns that a volume size
was not specified, that is informational; the volume grows to fit the image.

`-Q` sets the UBI image sequence number. Use the stock value if the platform
checks it; otherwise it can be omitted so `ubinize` generates one. Keep the
value consistent across all volumes in the image.

The two-volume result normally lacks the stock empty `systemrw`/`persist`
volume-table records. Do not try to create zero-length image files for them.
They are handled in the next step.

## 8. Finish the system image and match the signed CRC

`finish_ubi.py` performs three operations:

1. copies the stock volume-table records for the empty volumes into both
   layout-volume copies;
2. pads the image to the exact signed system size;
3. changes four bytes in erased free space so the whole-image CRC32 equals the
   value in the signed header.

Run it with the size and CRC recorded from the package header:

```bash
cd ..
python3 scripts/finish_ubi.py \
  --ubi work/rebuilt/rootfs_usrfs.ubi \
  --stock work/decrypted/system.bin \
  --out work/rebuilt/system.bin \
  --target-size "$TARGET_SIZE" \
  --target-crc "$TARGET_CRC" \
  --peb-size "$PEB_SIZE" \
  --patch-offset 0xa000
```

`--patch-offset` must point to four `0xFF` bytes in the free area of layout
PEB 0, outside the volume table and outside every EC/VID header. The default
is a starting point, not a universal constant. If the script reports that the
area is not erased, choose another four-byte-aligned offset in the free area.

How the CRC adjustment works: CRC32 is linear over GF(2), so the effect of
each of the 32 bits in the four free bytes can be measured independently. The
script builds a 32x32 linear system, solves it for the required delta, writes
the four bytes, and verifies the result. It does not brute-force 2^32 values.

Verify the result before packaging:

```bash
stat -c '%s %n' work/rebuilt/system.bin
python3 - <<'PY'
import zlib
from pathlib import Path
p = Path("work/rebuilt/system.bin")
b = p.read_bytes()
print("size:", len(b))
print("crc32: 0x%08x" % (zlib.crc32(b) & 0xffffffff))
PY
ubireader_display_info work/rebuilt/system.bin | head -40
```

The size must equal `TARGET_SIZE`, the CRC must equal `TARGET_CRC`, and the
volume table must still list every expected volume. If the CRC patch landed
in metadata, the UBI info command will fail; rebuild and choose a different
free offset.

## 9. Repackage a lab image

```bash
python3 scripts/package_modified.py \
  --package work/original.bin \
  --system work/rebuilt/system.bin \
  --out work/output/modified.bin
```

Add `--public-key path/to/key.pem` if the header uses a key other than the
bundled `public_key.pem`.

The script:

* verifies the original header CRC and signature;
* locates the `system` descriptor;
* requires the new system image to have exactly the signed size and CRC;
* encrypts the new body with the same cipher/key/IV schedule;
* writes it at the original offset;
* re-verifies the header CRC, signature, and every image CRC.

The header and signature are not rewritten. Every non-system body remains
byte-identical to the original. If the sizes differ, this method cannot be
used: the signed descriptor would no longer match. Options then are to build
an image that fits the signed slot, or to obtain a correctly signed header
from the vendor. Do not edit the header in place and expect the signature to
remain valid.

## 10. Verify the final package

Run every check on the final file, not on an intermediate image.

### 10.1 Package integrity

```bash
ls -l work/output/modified.bin
sha256sum work/output/modified.bin

cmp -n 512 work/original.bin work/output/modified.bin \
  && echo "header and signature unchanged"

python3 scripts/decrypt_extract.py \
  --package work/output/modified.bin \
  --out work/verify/decrypted

cmp work/verify/decrypted/system.bin work/rebuilt/system.bin \
  && echo "system body matches rebuilt image"
```

The first 0x200 bytes must be identical to the original. All image CRCs must
verify. The decrypted system image must be byte-identical to the rebuilt one.

### 10.2 UBI and filesystem integrity

```bash
ubireader_display_info work/verify/decrypted/system.bin | tee work/verify/ubi.txt

ubireader_extract_images \
  -o work/verify/volumes \
  work/verify/decrypted/system.bin

ROOTFS_UBIFS=$(find work/verify/volumes -name '*vol-rootfs.ubifs' | head -1)
USRFS_UBIFS=$(find work/verify/volumes -name '*vol-usrfs.ubifs' | head -1)

ubireader_extract_files -o work/verify/rootfs "$ROOTFS_UBIFS"
ubireader_extract_files -o work/verify/usrfs  "$USRFS_UBIFS"
```

Compare against the patched trees:

```bash
diff -r --no-dereference work/rootfs work/verify/rootfs
diff -r --no-dereference work/usrfs_patched work/verify/usrfs
```

If the extraction tool changes device nodes or timestamps, filter those paths
out of the comparison rather than assuming a real content difference.

### 10.3 Content delta

Compare the final tree against the stock tree and list every difference:

```bash
diff -rq --no-dereference work/rootfs.stock work/verify/rootfs
diff -rq --no-dereference work/usrfs.stock  work/verify/usrfs
```

Every difference must be intentional. There must be no missing paths and no
unexpected new files. Check the intended list against the patch scripts.

### 10.4 Modes, scripts, and binaries

```bash
ubireader_list_files -P /www "$USRFS_UBIFS" | grep -E 'index.html|FXcgiMain'
ubireader_list_files -P /etc "$ROOTFS_UBIFS" | grep -E 'shadow|gshadow'

sh -n work/verify/rootfs/etc/initscripts/pre_mount_foxusr.sh
sh -n work/verify/rootfs/etc/broker/brokerinit

readelf -h work/verify/usrfs/www/cgi-bin/FXcgiMain
readelf -S work/verify/usrfs/www/cgi-bin/FXcgiMain >/dev/null
```

For binary patches, confirm:

* the file size is unchanged from stock;
* only the intended bytes differ;
* the bytes after the patched string are unchanged;
* ELF section/program headers are inside the file;
* the binary still has the expected interpreter/architecture.

### 10.5 Security and production checks

```bash
find work/verify/rootfs work/verify/usrfs \
  \( -iname '*dropbear*' -o -iname '*sshd*' -o -iname '*telnetd*' \
     -o -iname '*inetd*' -o -iname 'authorized_keys' \) -print

grep -RIn --include='*.service' \
  -E 'dport 22|dport 23|telnetd|sshd|dropbear' \
  work/verify/rootfs/etc/systemd work/verify/rootfs/lib/systemd 2>/dev/null
```

Also confirm:

* no diagnostic pages, scripts, or web diagnostic logs remain;
* no test root password or extra account remains;
* the stock root hash is restored;
* no debug firewall rules open ports 22 or 23;
* no listener starts from an init script, unit, or inetd-style config;
* every modified shell script passes `sh -n`;
* the static root index points at the real login page.

Do not grep the whole tree for the word `password`: stock UI pages, help text,
and configuration files legitimately contain it. Search the specific
authentication files and scripts instead.

### 10.6 Boot test

Offline checks prove the package is internally consistent. They do not prove
the device boots. If a device test is part of the work:

* confirm the recovery path first;
* keep the original package available;
* flash only the intended update package, not a raw partition image, unless
  the recovery tool explicitly expects raw storage;
* capture the first boot log;
* verify web UI, login, network mode, and the patched behavior;
* check that no unwanted listener appears.

If the first boot fails, stop and use the recovery path. Do not repeat the
same write blindly.

## 11. Cleanup and release hygiene

Before publishing the finished file:

```bash
find . -name '__pycache__' -type d -prune -exec rm -rf {} +
find work -maxdepth 2 -type f -name '*.log' -delete
```

Keep out of the release directory:

* the original package, unless redistribution is allowed;
* decrypted bodies and extracted filesystems;
* UBI/UBIFS intermediate images;
* device dumps and boot logs;
* private keys, credentials, hostnames, addresses, and serial numbers;
* personal build paths and shell history.

Record in the release notes:

```text
package name
package size
SHA-256
system size
system CRC32
base package SHA-256
patch list
verification performed
whether a live boot test was performed
```

## 12. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| `header CRC32 mismatch` | Wrong header size/offset, or the file is truncated. | Recheck the package length and CRC field; do not edit the header to make it pass. |
| `signature verification failed` | Wrong public key, different signature scheme, or modified header. | Use the matching vendor public key. For inspection only, use `--no-verify`; do not ship an unverified result. |
| `CRC32 ... != ...` on an image | Wrong key/IV/chaining, wrong descriptor offsets, or a truncated body. | Recheck the decryptor against a known-good package; fix the descriptor table before patching. |
| `system size mismatch` in packaging | Rebuilt image is not the signed slot size. | Pad or trim to the exact signed size. Do not change the descriptor. |
| `system CRC mismatch` in packaging | `finish_ubi.py` was not run, used the wrong target CRC, or the CRC patch hit metadata. | Rebuild the UBI, rerun `finish_ubi.py` with the header values, and verify the output CRC. |
| `CRC patch area ... is not erased` | Chosen offset is used by metadata or volume data. | Pick another four-byte-aligned erased area in layout PEB 0. |
| `CRC32 system is inconsistent` | The four bytes do not have 32 independent effects, or the target is unreachable. | Choose a different aligned free area; verify the area is really erased. |
| UBI volume table invalid | Empty-volume records missing, wrong PEB size, or table CRC damaged. | Rerun `finish_ubi.py` with the correct stock image and PEB size. |
| Volume mount failure | Wrong LEB/PEB geometry, wrong max-LEB count, or missing volume flags. | Compare with stock `ubireader_display_info`; rebuild with stock geometry. |
| Files missing after rebuild | Extraction produced stale dentries or the wrong tree was used. | Compare actual extracted paths with stock; rebuild from the verified tree. |
| Web UI returns 500 | Binary patch inserted bytes, wrong ownership for a non-root service, missing root index, or stale data volume. | Verify binary size/ELF, modes/ownership, static index, and the writable volume state. |
| Web UI 404 on `/` | No directory index and no static `index.html`. | Add a static redirect to the real login page. |
| UI still blocked | The web-UI gate file or lighttpd include remains. | Check `web_ui_block.conf` is empty and no include remains; verify the running volume is the new one. |
| PIN patch refused | The expected string was not found exactly once, or the new string is longer. | Inspect the binary for the build-specific string; do not insert bytes. |
| `mkfs.ubifs` does not fit | Tree larger than the volume, generated files included, or wrong `-c`. | Remove generated files; verify the LEB count; do not shrink stock volumes without checking the signed size. |
| `ubinize` cannot open image | Wrong relative path. | Run from `work/` or use absolute paths in `ubi.ini`. |
| `qemu: could not open ...` / exec format | Wrong emulator or sysroot. | Use the target architecture emulator and a sysroot with the matching loader and libraries. |
| Device does not boot | Package is valid but the modified userspace or kernel interface is incompatible. | Use recovery; compare against a known-good stock boot; revert the last change and retest. |

## 13. Adapting the scripts to another package

Check and update, in this order:

1. **Header and descriptor table** - `PAIRS`/`NAMES` in
   `decrypt_extract.py` and `package_modified.py`; header size, signature size,
   data start, CRC offset.
2. **Cipher** - algorithm, key, IV, chaining, padding, and whether the IV
   resets per body or per block.
3. **Signature** - key, padding, digest, and what byte range is signed.
4. **UBI geometry** - PEB, LEB, minimum I/O, subpage, total PEBs, sequence.
5. **Volume table** - volume IDs, names, flags, empty volumes, and record
   size/offset.
6. **Filesystem layout** - rootfs/usrfs mount points, web root, CGI paths,
   init scripts, and service manager.
7. **Patch strings** - confirm each old string exists exactly once before
   replacing it; use same-length overwrites for binaries.

Never reuse a size, CRC, offset, key, or patch string from a different build
just because the model name looks similar. Verify against the package in hand.

## 14. Quick command sequence

With the variables from the sections above already set:

```bash
# 1. decrypt and inspect
python3 scripts/decrypt_extract.py --package work/original.bin --out work/decrypted

# 2. extract
ubireader_extract_images -o work/volumes work/decrypted/system.bin
ROOTFS_UBIFS=$(find work/volumes -name '*vol-rootfs.ubifs' | head -1)
USRFS_UBIFS=$(find work/volumes -name '*vol-usrfs.ubifs' | head -1)
ubireader_extract_files -o work/rootfs "$ROOTFS_UBIFS"
ubireader_extract_files -o work/usrfs  "$USRFS_UBIFS"

# 3. patch
python3 scripts/patch_usrfs.py --src work/usrfs --dst work/usrfs_patched
python3 scripts/patch_rootfs_acs.py --rootfs work/rootfs --acs-url "$ACS_URL"
python3 scripts/patch_rootfs_router.py --rootfs work/rootfs

# 4. rebuild filesystems (fill in the geometry and LEB counts)
$QEMU -L "$SYSROOT" ./tools/mkfs.ubifs -U -F -m "$MIN_IO" \
  -e "$LEB_SIZE" -c "$ROOTFS_LEBS" -r work/rootfs \
  -o work/rebuilt/rootfs.ubifs
$QEMU -L "$SYSROOT" ./tools/mkfs.ubifs -U -F -m "$MIN_IO" \
  -e "$LEB_SIZE" -c "$USRFS_LEBS" -r work/usrfs_patched \
  -o work/rebuilt/usrfs.ubifs

# 5. pad, ubinize, finish
#    (pad both images to volume_lebs * leb_size with 0xff first)
cd work
$QEMU -L "$SYSROOT" ../tools/ubinize -o rebuilt/rootfs_usrfs.ubi \
  -p "$PEB_SIZE" -m "$MIN_IO" -s "$SUBPAGE" -Q "$UBI_SEQ" ubi.ini
cd ..

python3 scripts/finish_ubi.py \
  --ubi work/rebuilt/rootfs_usrfs.ubi \
  --stock work/decrypted/system.bin \
  --out work/rebuilt/system.bin \
  --target-size "$TARGET_SIZE" \
  --target-crc "$TARGET_CRC" \
  --peb-size "$PEB_SIZE"

# 6. package
python3 scripts/package_modified.py \
  --package work/original.bin \
  --system work/rebuilt/system.bin \
  --out work/output/modified.bin

# 7. verify
sha256sum work/output/modified.bin
python3 scripts/decrypt_extract.py \
  --package work/output/modified.bin \
  --out work/verify/decrypted
cmp work/verify/decrypted/system.bin work/rebuilt/system.bin
```

## 15. What this bundle does not contain

* firmware update files;
* extracted rootfs/usrfs trees or UBI volumes;
* raw flash dumps or fastboot images;
* private signing keys;
* SSH host private keys or `authorized_keys`;
* root passwords or other credentials;
* device-specific build logs;
* personal paths, hostnames, or account names.

The vendor public key is included only for signature verification. It cannot
be used to sign a modified header.
