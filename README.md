# ODU Firmware Security Research

A plain-language starting point for two firmware security issues in a vendor
ODU device family:

1. **The update check trusts the package header more than the image bodies.**
2. **Some web management form fields can reach a shell command.**

This is a security research snapshot, not a vendor advisory and not an exploit
kit. It contains no firmware images, live-device details, credentials, host
keys, or exploit payloads.

**Credit:** research, analysis, and tooling by
[**ddeswal99-cmyk**](https://github.com/ddeswal99-cmyk).

## New here? Start with these

| I want to… | Go to |
|---|---|
| Get the one-page version | You are here |
| Set up and inspect a package | [Quick start](docs/QUICKSTART.md) |
| Learn the unusual terms | [Glossary](docs/GLOSSARY.md) |
| Read the research questions and method | [Research notes](docs/RESEARCH_NOTES.md) |
| Understand the update-check weakness | [Update verification note](docs/FIRMWARE_UPDATE_VERIFICATION.md) |
| Understand the web command injection | [Command injection note](docs/COMMAND_INJECTION.md) |
| Use the scripts | [Scripts README](scripts/README.md) |
| Report or disclose something | [Security policy](SECURITY.md) |

## The short version

### Update check

Think of a signed envelope with a packing list inside. The vendor signs the
envelope and the list says how big each item is and what its CRC32 is. The
items themselves are not individually signed.

A CRC32 is an error-detection value, not a cryptographic fingerprint. If an
item can be replaced with the same size and the same CRC32, the envelope and
signature can still look valid. That is the gap described in
[Update verification](docs/FIRMWARE_UPDATE_VERIFICATION.md).

### Web command injection

Think of a form field that is copied into a command line. If the field is not
strictly validated, shell metacharacters can turn a value into a command. The
same pattern appears in several CGI handlers; some fields are quoted, some are
not, and quoting alone does not stop command substitution inside double quotes.

The full handler-by-handler analysis and defensive fix are in
[Command injection](docs/COMMAND_INJECTION.md).

## Who this is for

* security researchers reviewing embedded firmware;
* firmware and QA engineers who verify update packages;
* defenders who need to explain the risk to a product team;
* anyone learning how signed updates and CGI input handling can fail.

You do not need exploit development experience to read the notes. You do need
authorization and a recovery path if you test hardware.

## Try it in five minutes

```bash
git clone https://github.com/ddeswal99-cmyk/odu-cgi-command-injection.git
cd odu-cgi-command-injection

python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r scripts/requirements.txt

python3 scripts/doctor.py
python3 scripts/decrypt_extract.py --help
```

To inspect a package you are authorized to analyze:

```bash
python3 scripts/decrypt_extract.py \
  --package work/original.bin \
  --out work/decrypted
```

The script checks the header CRC, vendor signature, and every image CRC, then
writes `manifest.json` and the decrypted bodies. A valid result means the
package is internally consistent; it does not prove the body bytes are the
vendor’s signed bytes.

Full setup, expected output, and common errors:
[Quick start](docs/QUICKSTART.md).

## What is included

```text
.
├── README.md
├── SECURITY.md
├── LICENSE
├── SHA256SUMS
├── docs/
│   ├── QUICKSTART.md
│   ├── GLOSSARY.md
│   ├── RESEARCH_NOTES.md
│   ├── COMMAND_INJECTION.md
│   ├── FIRMWARE_UPDATE_VERIFICATION.md
│   └── FIRMWARE_UPDATE_GUIDE.md
├── examples/
│   └── ubi.ini
└── scripts/
    ├── doctor.py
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
* no exploit payloads;
* vendor public verification key only.

## Research approach

The analysis is primarily static and offline: parse the package, verify the
header and body checks, inspect UBI/UBIFS structure, and trace CGI request
fields to shell sinks. The deeper questions, method, limitations, and open
issues are in [Research notes](docs/RESEARCH_NOTES.md).

## Scope and limits

* The update weakness requires an accepted update path and matching size/CRC;
  it is not unauthenticated remote code execution.
* The CGI issue requires access to the management interface; default
  credentials and EoGRE/LAN bridging can increase exposure.
* Other products with similar-looking packages may verify differently.
* No vendor fix or CVE is claimed.
* The [lab appendix](docs/FIRMWARE_UPDATE_GUIDE.md) is for authorized research,
  not a universal bypass.

## Safety first

* Work on copies and keep a recovery path.
* Do not flash a production device with an unverified image.
* Do not include firmware, dumps, credentials, or personal data in issues or
  pull requests.
* Follow the vendor’s disclosure process. See [SECURITY.md](SECURITY.md).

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
