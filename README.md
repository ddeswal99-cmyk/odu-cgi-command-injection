# ODU Firmware Security Research

Research notes on the update-verification model and web management CGI of a
vendor ODU firmware family.

This is a **security research snapshot**, not a vendor advisory and not a
turnkey exploit kit. It records how the update format was studied, what the
trust model does and does not protect, and where request data reaches shell
commands in the web interface. The repository contains no firmware images,
live-device details, credentials, host keys, or exploit payloads.

**Credit:** research, analysis, and tooling by
[**ddeswal99-cmyk**](https://github.com/ddeswal99-cmyk).

## Abstract

Two independent security questions are examined:

1. **Does a valid vendor update signature guarantee that the image bodies are
   the vendor’s original bodies?**
2. **Can request fields in the web management CGI reach a shell with
   insufficient validation?**

The update format signs a fixed header. The header carries sizes and CRC32
values for the image bodies, but not a cryptographic digest or per-body
signature. That separates “the header is authentic” from “the body is
authentic.” The CGI review found several handlers that build shell commands
from JSON fields, including LAN static-address operations, EoGRE settings, and
PIN-lock selection.

The detailed analysis is intentionally split into linked documents so the
main notes stay readable.

## Research questions

* What exactly does the vendor signature cover?
* Which integrity checks does the device perform on the decrypted bodies?
* Can the signed metadata stay valid while body content changes?
* Where does version/anti-rollback information come from, and is it bound to
  the body?
* Which web handlers pass request data into `system()`/`popen()`?
* What would a robust update-verification design look like?

## Method

The work is primarily **static and offline**:

* parse the package header and descriptor table;
* verify the header CRC and vendor RSA signature;
* decrypt bodies and compare their CRC32 values with the signed metadata;
* inspect UBI/UBIFS volume structure and version-reporting paths;
* disassemble CGI handlers and trace request fields to shell sinks;
* reproduce the packaging constraints with sanitized scripts in a lab;
* verify every conclusion against the final package rather than intermediate
  files.

Live-device testing was limited to authorized lab hardware where noted in the
working notes. This public repository does not include target addresses,
device identifiers, credentials, or destructive test payloads.

## Findings

### Finding 1 — update verification has a body-integrity gap

The signature covers the header. The header contains only CRC32 values for
the bodies. CRC32 is an error-detection value, not a cryptographic commitment.
A same-size body can be replaced while the original header and signature remain
valid if the body CRC is made to match.

The practical result is that a verifier which checks only “header CRC +
signature” can report success while the body differs. The trust-model
analysis, preconditions, limits, and recommended fixes are in
[`docs/FIRMWARE_UPDATE_VERIFICATION.md`](docs/FIRMWARE_UPDATE_VERIFICATION.md).

### Finding 2 — web CGI command construction

Several CGI handlers concatenate request fields into shell command strings.
Some fields have validators; others do not. Double quotes do not prevent
command substitution, and some fields are not quoted at all. The handlers run
through `system()`/`popen()` wrappers, normally as `root`.

The affected handler patterns, root cause, impact, remediation, and lab-only
verification plan are in
[`docs/COMMAND_INJECTION.md`](docs/COMMAND_INJECTION.md). No working exploit
payloads are included.

## Why this matters

The two findings are different classes of problem:

* the update issue is about **integrity and trust** — a valid signature is not
  a complete statement about the installed content;
* the CGI issue is about **input handling** — request data becomes part of a
  shell command.

Together they show why “the package verified” and “the web page is
authenticated” are not sufficient security boundaries by themselves.

## Scope and limitations

* The analyzed package family uses a fixed header signature and CRC32 body
  checks. Other products with similar-looking headers may verify differently.
* The update weakness requires an accepted update path and matching size/CRC.
  It is not a claim of unauthenticated remote code execution.
* The CGI issue requires access to the management interface. Default
  credentials and EoGRE/LAN bridging can increase exposure.
* This repository does not claim that a vendor has shipped a fix or assigned a
  CVE.
* The lab appendix documents reproduction mechanics for authorized research;
  it is not a universal bypass.

## Reproducibility

The sanitized scripts parse and verify the package format and provide lab
templates for rebuilding an image. They are deliberately free of firmware,
credentials, and personal data.

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r scripts/requirements.txt

python3 scripts/decrypt_extract.py \
  --package original.bin \
  --out work/decrypted
```

See [`scripts/README.md`](scripts/README.md) and the
[offline appendix](docs/FIRMWARE_UPDATE_GUIDE.md). The scripts are templates:
offsets, geometry, keys, and patch strings must be derived from the package
being studied.

## Repository map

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

The scripts are sanitized:

* no firmware, extracted filesystems, or dumps;
* no usernames, hostnames, live addresses, passwords, or host keys;
* no private signing keys;
* no exploit payloads;
* only the vendor public verification key.

## Open questions

* Does the verifier enforce a cryptographic body digest on every product
  revision?
* Is the version/rollback counter bound to the signed body or stored
  separately?
* Does secure boot measure the same bytes that the update agent writes?
* Which CGI endpoints are present, stubbed, or reachable in each build?
* Can the validators be made strict enough without breaking normal
  provisioning workflows?

These are good starting points for follow-up research and coordinated
disclosure.

## Responsible disclosure

These notes are for firmware you own or are explicitly authorized to analyze.
Keep a recovery path, work on copies, and avoid destructive tests on
production devices.

Please follow the vendor’s security process before publication. See
[`SECURITY.md`](SECURITY.md) for the disclosure and lab-use policy.

## Research status

| Field | Value |
|---|---|
| Research ID | `ODU-FW-2026-01` (working label) |
| CVE | None assigned |
| Vendor notification | Vendor has been notified |
| Scope | `<vendor build range>` |
| Publication | Research snapshot; no public advisory scheduled |

## Credit

Research, analysis, sanitization, and tooling by
[**ddeswal99-cmyk**](https://github.com/ddeswal99-cmyk).

## License

Original scripts and documentation are released under the MIT License. The
vendor public key in `scripts/public_key.pem` remains the vendor’s material.
