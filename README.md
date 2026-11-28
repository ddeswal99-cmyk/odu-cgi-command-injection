# ODU Firmware Security Notes

Security advisory and sanitized research toolkit for a vendor ODU firmware family.

A small, sanitized research repository about two security issues in a vendor
ODU firmware family:

1. **Command injection in the web management CGI** — request fields reach
   shell command strings without safe validation.
2. **Weak update verification** — the update signature covers a header that
   contains only CRC32 body checks, so the signature does not directly
   authenticate the image bodies.

This repository is written for defensive review, coordinated disclosure, and
authorized lab work. It contains no firmware images, live-device details,
credentials, host keys, or weaponized payloads.

**Credit:** research, analysis, and tooling by **ddeswal99-cmyk**.

## Start here

| If you want to… | Read |
|---|---|
| Understand the web command-injection issue | [Command injection analysis](docs/COMMAND_INJECTION.md) |
| Understand the firmware update verification weakness | [Update verification analysis](docs/FIRMWARE_UPDATE_VERIFICATION.md) |
| Reproduce the offline analysis in a lab | [Offline package appendix](docs/FIRMWARE_UPDATE_GUIDE.md) |
| Use the sanitized scripts | [Scripts README](scripts/README.md) |
| Report or disclose something | [Security policy](SECURITY.md) |

## 1. Command injection in the web CGI

The web management application has CGI handlers that place request fields
into shell command strings. The fields are not consistently shell-escaped or
validated. A user who can reach the management interface can supply command
substitution or command separators in fields used for:

* LAN static address Add / Modify / Delete;
* EoGRE tunnel configuration;
* PIN lock selection.

The command is executed through `system()` / `popen()` wrappers, normally as
`root`. The issue is authenticated, but default credentials and EoGRE/LAN
bridging can make it reachable from the local network.

The detailed field-by-field analysis, root cause, impact, remediation, and
lab-only verification plan are in
[`docs/COMMAND_INJECTION.md`](docs/COMMAND_INJECTION.md). No working exploit
payloads are included.

## 2. Firmware update verification weakness

The analyzed update package has a fixed signed header and encrypted image
bodies. The signature covers the header. The header contains a CRC32 for each
body, but no cryptographic hash or signature over the body itself.

That creates a gap:

* the signature can remain valid while a body is replaced;
* the replacement must match the signed body size;
* the replacement CRC32 must match the signed value;
* CRC32 is linear and can be adjusted in free space in some image formats;
* version / anti-rollback metadata is separate from the system body and may
  still report the old version.

In short, “signature OK” is not the same as “the body is the vendor’s original
body.” The full trust-model analysis and recommended vendor fixes are in
[`docs/FIRMWARE_UPDATE_VERIFICATION.md`](docs/FIRMWARE_UPDATE_VERIFICATION.md).

The offline parsing, verification, and lab rebuild workflow is in
[`docs/FIRMWARE_UPDATE_GUIDE.md`](docs/FIRMWARE_UPDATE_GUIDE.md). That appendix
is supporting material for authorized research, not a remote exploit guide.

## What’s included

```text
.
├── README.md
├── SECURITY.md
├── LICENSE
├── SHA256SUMS
├── docs/
│   ├── COMMAND_INJECTION.md
│   ├── FIRMWARE_UPDATE_VERIFICATION.md
│   └── FIRMWARE_UPDATE_GUIDE.md
├── examples/
│   └── ubi.ini
└── scripts/
    ├── decrypt_extract.py
    ├── finish_ubi.py
    ├── package_modified.py
    ├── patch_rootfs_acs.py
    ├── patch_rootfs_router.py
    ├── patch_usrfs.py
    ├── public_key.pem
    ├── requirements.txt
    └── README.md
```

The scripts are sanitized templates:

* no firmware, extracted filesystems, or dumps;
* no usernames, hostnames, live addresses, passwords, or host keys;
* no private signing keys;
* no weaponized command-injection payloads;
* vendor public verification key only.

## Using the scripts

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r scripts/requirements.txt

python3 scripts/decrypt_extract.py \
  --package original.bin \
  --out work/decrypted
```

See [`scripts/README.md`](scripts/README.md) and the
[offline appendix](docs/FIRMWARE_UPDATE_GUIDE.md) for the full workflow.

## Responsible use

These materials are for firmware you own or are explicitly authorized to
analyze. Keep a recovery path, work on copies, and do not test destructive
payloads against production devices.

The update-verification issue should be reported through the vendor’s security
process before publication. The command-injection issue should be handled the
same way. See [`SECURITY.md`](SECURITY.md).

## Disclosure status

| Field | Value |
|---|---|
| Advisory ID | `ODU-CGI-2026-01` (placeholder) |
| CVE | Pending / not assigned |
| Vendor notification | To be completed |
| Affected build range | `<vendor build range>` |
| Public disclosure | Not yet scheduled |

## Credit

Research, analysis, sanitization, and tooling by
[**ddeswal99-cmyk**](https://github.com/ddeswal99-cmyk).

## License

Original scripts and documentation are released under the MIT License. The
vendor public key in `scripts/public_key.pem` remains the vendor’s material.
