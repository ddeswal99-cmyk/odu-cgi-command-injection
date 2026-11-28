# Sanitized analysis scripts

These scripts are templates for offline analysis of a signed firmware update
package and for rebuilding a modified system image. They are not a turnkey
exploit and they contain no firmware images, credentials, private keys, or
target addresses.

Read the main [firmware update guide](../docs/FIRMWARE_UPDATE_GUIDE.md) before
running anything. Always work on copies and keep the original package.

## Files

| Script | Purpose |
|---|---|
| `decrypt_extract.py` | Verify the header/signature, decrypt image bodies, check CRCs, and optionally extract the system UBI. |
| `package_modified.py` | Insert a rebuilt system body into the original signed package and verify every descriptor. |
| `finish_ubi.py` | Restore empty volume records, pad to the signed system size, and match the signed whole-image CRC for lab verification. |
| `patch_usrfs.py` | Template for the PIN same-length fix, web-UI unlock, and web-UI gate removal. |
| `patch_rootfs_router.py` | Template for Router-mode defaults and boot-time enforcement. |
| `patch_rootfs_acs.py` | Template for pointing an ACS/TR-069 client at a local endpoint. |
| `public_key.pem` | Vendor public key for header-signature verification. |
| `requirements.txt` | Python dependencies. |

The optional SSH/telnet development module from the original working bundle is
deliberately not included here. It is not needed for the vulnerability
analysis and would add remote-access binaries.

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r scripts/requirements.txt
```

`ubireader-ng` provides the `ubireader_*` commands. `mkfs.ubifs` and
`ubinize` must match the target CPU and filesystem geometry; use a matching
emulator/sysroot if they are target binaries.

## Safety notes

* Use a disposable workspace under `work/`.
* Keep the original package read-only.
* Never commit firmware, extracted filesystems, dumps, logs, host keys, or
  credentials.
* Confirm the target architecture and geometry before running a rebuild.
* A valid CRC/signature does not prove the device will boot. Keep a recovery
  path.
* The command-injection fixes in these templates are defensive. Test only on
  devices you own or are authorized to service.

## Quick examples

```bash
# Verify and extract
python3 scripts/decrypt_extract.py \
  --package original.bin \
  --out work/decrypted

# Repackage a rebuilt system image
python3 scripts/package_modified.py \
  --package original.bin \
  --system work/rebuilt/system.bin \
  --out work/output/modified.bin
```

See the full guide for the UBI/UBIFS rebuild, CRC adjustment, and final
verification sequence.

## Credit

Research and sanitized tooling by **ddeswal99-cmyk**.
