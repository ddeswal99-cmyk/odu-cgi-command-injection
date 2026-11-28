# Jio JODU5174x ODU Firmware Security Research

This repository documents security research on the **Jio JODU5174x ODU
family**, specifically the **JODU51740** and **JODU51741** builds and their
v28/v48 update packages.

The research covers two findings:

1. **The update signature does not directly authenticate the image bodies.**
2. **Several web management CGI fields can reach a shell command.**

The vendor has been notified. This is a research snapshot, not a vendor
advisory and not an exploit kit. It contains no firmware images, live-device
details, credentials, host keys, or destructive/weaponized payloads. A
demonstration-only PoC is included for authorized lab use.

## Detailed explanation

The package family uses a fixed signed header followed by encrypted image
bodies. The signature verifies the header. The header contains a size and a
CRC32 for each body, but no cryptographic hash or signature over the body
itself.

```text
vendor signature
      |
      v
   header -----> sizes + CRC32
      |
      v
 encrypted body -----> CRC32 check -----> flash
```

### Finding 1: update verification trusts the header too much

The verifier can report a valid signature while the body content differs from
the vendor’s original bytes, because:

- the RSA signature covers the header, not the bodies;
- CRC32 is an error-detection value, not a cryptographic fingerprint;
- a replacement body only needs the same signed size and CRC32;
- CRC32 is linear and can be adjusted in unused image space in some formats;
- version / anti-rollback metadata is stored separately from the system body,
  so the device may still report the old firmware version.

“Signature OK” therefore means “the header is authentic,” not “every image
body is exactly what the vendor signed.”

The full trust-model analysis, preconditions, limitations, and recommended
vendor fixes are in
[`docs/FIRMWARE_UPDATE_VERIFICATION.md`](docs/FIRMWARE_UPDATE_VERIFICATION.md).

### Finding 2: web CGI fields can become shell commands

Several web management handlers copy request fields into command strings and
run them through `system()` / `popen()` wrappers. The affected patterns
include LAN static-address Add/Modify/Delete, EoGRE tunnel settings, and PIN
lock selection.

```text
web form field -> CGI handler -> command string -> /bin/sh -c -> process (root)
```

Some fields are length-bounded or format-checked; others are not. Double
quotes do not prevent command substitution, and some fields are not quoted at
all.

The issue is authenticated, but default credentials and EoGRE/LAN bridging can
make the management surface reachable from the local network.

The handler-level analysis, root cause, impact, remediation, and lab-only
verification plan are in
[`docs/COMMAND_INJECTION.md`](docs/COMMAND_INJECTION.md). A demonstration-only
PoC is included; it is limited to authorized lab use and benign proof
commands.

### Why this matters

The two findings are different classes of problem:

- the update issue is about **integrity and trust** — a valid signature is not
  a complete statement about the installed content;
- the CGI issue is about **input handling** — request data becomes part of a
  shell command.

Both show why “the package verified” and “the web page requires login” are not
sufficient security boundaries by themselves.

## TL;DR and glossary for newcomers

### If you only remember two things

- **Update check:** the vendor signs the envelope and a packing list, not each
  item inside. CRC32 is a packing-list checksum, not a cryptographic seal.
- **Web UI:** a form value should stay data. If it is pasted into a shell
  command, parts of it may be treated as code.

### Mini glossary

| Term | Plain meaning |
|---|---|
| **Header** | Fixed metadata at the start of the update package: sizes, CRCs, version fields. |
| **Signature** | A cryptographic proof that the header came from the vendor’s key. |
| **Body / image** | The actual firmware content: bootloader, kernel, filesystem, modem. |
| **CRC32** | A 32-bit error-detection checksum. Good for accidents, not for security. |
| **SHA-256** | A cryptographic hash suitable for integrity checks. |
| **UBI / UBIFS** | Flash volume layer and filesystem used by the system images. |
| **CGI** | The web server program that handles form submissions. |
| **Command injection** | Untrusted text becoming part of a shell command. |
| **`system()` / `popen()`** | C calls that run a command through a shell. |
| **Secure boot** | A boot chain that verifies signatures before running the next stage. |
| **Anti-rollback** | A policy that blocks installing an older firmware version. |

A longer list is in [`docs/GLOSSARY.md`](docs/GLOSSARY.md).

## Beginner guide: reproduce the analysis

### What you need

- Linux, macOS, or WSL;
- Python 3.9 or newer;
- a firmware package you own or are explicitly authorized to analyze;
- optional: `ubireader-ng` for filesystem extraction;
- optional for lab rebuilds: target-matched `mkfs.ubifs`, `ubinize`, and a
  user-mode emulator.

You do **not** need firmware to read the research. You only need a package for
the inspection steps.

### Step 1 — clone and set up

```bash
git clone https://github.com/ddeswal99-cmyk/odu-cgi-command-injection.git
cd odu-cgi-command-injection

python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r scripts/requirements.txt
```

### Step 2 — check your environment

```bash
python3 scripts/doctor.py
```

The checker prints `OK` or `MISSING` for Python modules and command-line
tools. Fix the required items before continuing.

### Step 3 — verify and decrypt an authorized package

Keep the package outside the repository:

```text
work/original.bin
```

Then run:

```bash
python3 scripts/decrypt_extract.py \
  --package work/original.bin \
  --out work/decrypted
```

The script checks the header CRC, vendor signature, and every image CRC, then
writes `manifest.json` and the decrypted image bodies.

### Step 4 — read the result

```bash
python3 - <<'PY'
import json
m = json.load(open("work/decrypted/manifest.json"))
print("signature verified:", m["signature_verified"])
for image in m["images"]:
    print(image["name"], image["size"], image["crc32"])
PY
```

A valid result means the package is internally consistent. It does not prove
the device will boot, and it does not prove the body bytes are the vendor’s
signed bytes. That distinction is the research finding.

### Step 5 — go deeper

| Goal | Read |
|---|---|
| Walk through setup and expected output | [`docs/QUICKSTART.md`](docs/QUICKSTART.md) |
| Review the update-check weakness | [`docs/FIRMWARE_UPDATE_VERIFICATION.md`](docs/FIRMWARE_UPDATE_VERIFICATION.md) |
| Review the command injection | [`docs/COMMAND_INJECTION.md`](docs/COMMAND_INJECTION.md) |
| Reproduce the offline lab workflow | [`docs/FIRMWARE_UPDATE_GUIDE.md`](docs/FIRMWARE_UPDATE_GUIDE.md) |
| Read the research questions and method | [`docs/RESEARCH_NOTES.md`](docs/RESEARCH_NOTES.md) |

### What each Python script does

| Script | What it does | When to use it |
|---|---|---|
| `scripts/doctor.py` | Checks Python modules and command-line tools. | First run on a new machine. |
| `scripts/decrypt_extract.py` | Verifies the header/signature and image CRCs, then writes decrypted bodies and a manifest. | First inspection of an authorized package. |
| `scripts/poc_cmd_injection.py` | Demonstration-only command-injection proof: local mock by default; authorized lab mode can run commands and capture output to a device file. | Authorized lab verification. |
| `scripts/package_modified.py` | Puts a rebuilt system body back into the original package and re-verifies every descriptor. | Lab-only repackaging after a rebuild. |
| `scripts/finish_ubi.py` | Completes a two-volume UBI image and matches the signed system slot size/CRC. | Lab-only rebuild verification. |
| `scripts/patch_usrfs.py` | Template for the same-length PIN fix, web-UI unlock, and gate removal. | Defensive patch reference. |
| `scripts/patch_rootfs_router.py` | Template for Router-mode defaults and boot-time enforcement. | Defensive patch reference. |
| `scripts/patch_rootfs_acs.py` | Template for pointing the ACS/TR-069 client at a local endpoint. | Defensive patch reference. |

All scripts are sanitized templates. They contain no firmware images,
credentials, private keys, host keys, or personal data. Rebuild scripts are
only for authorized lab work.

### Demonstration-only command-injection PoC

> **Warning:** This is for demonstration and authorized lab use only. Do not
> run it against production devices, third-party systems, or networks you do
> not control. Lab mode can run arbitrary commands; you are responsible for
> choosing safe proof commands.

Run the demonstration locally without touching a device:

```bash
python3 scripts/poc_cmd_injection.py --mode demo
```

Run an authorized lab proof:

```bash
python3 scripts/poc_cmd_injection.py --mode lab \
  --base-url https://<lab-device> \
  --username <lab-user> \
  --insecure \
  --i-have-authorization \
  --command "id"
```

The real CGI does not return command output, so output is redirected to
`/tmp/p` on the device by default. Read it through a serial console or another
authorized access method. Use `--command "sleep 5" --no-capture` to prove
execution by timing.

Full instructions, examples, cleanup, and limitations are in
[`docs/POC_GUIDE.md`](docs/POC_GUIDE.md). See also
[`docs/COMMAND_INJECTION.md`](docs/COMMAND_INJECTION.md) for the analysis.

## Credit

Research, analysis, sanitization, and tooling by
[**ddeswal99-cmyk**](https://github.com/ddeswal99-cmyk).

## Legal and responsible-use disclaimer

This project is independent security research. It is **not affiliated with,
endorsed by, or sponsored by Jio Platforms Limited or any vendor**.

Use these materials only on firmware and devices you own or are explicitly
authorized to test. Do not use them to access devices you do not own, disrupt
networks, or bypass authorization.

Firmware modification can brick a device or void its warranty. Keep a
known-good recovery path, work on copies, and verify every package offline
before flashing. The authors provide no warranty and accept no liability for
damage, data loss, or legal consequences arising from use of these materials.

The update issue and the command-injection issue should be handled through the
vendor’s security and coordinated-disclosure process. The demonstration PoC is
limited to authorized lab use; no stealth, persistence, or exfiltration
tooling is provided. See
[`SECURITY.md`](SECURITY.md) for the full policy.
