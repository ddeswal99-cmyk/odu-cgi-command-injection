# Research notes: questions, method, and open issues

This file holds the deeper research framing. For the plain-language overview,
start with the [README](../README.md). For the evidence, read the two analysis
documents:

* [Command injection](COMMAND_INJECTION.md)
* [Update verification](FIRMWARE_UPDATE_VERIFICATION.md)

## Abstract

Two independent security questions are examined in a vendor ODU firmware
family:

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

## Research questions

* What exactly does the vendor signature cover?
* Which integrity checks does the device perform on decrypted bodies?
* Can the signed metadata stay valid while body content changes?
* Where does version/anti-rollback information come from, and is it bound to
  the body?
* Which web handlers pass request data into `system()`/`popen()`?
* What would a robust update-verification design look like?

## Method

The work is primarily **static and offline**:

* parse the package header and descriptor table;
* verify the header CRC and vendor RSA signature;
* decrypt bodies and compare their CRC32 values with signed metadata;
* inspect UBI/UBIFS volume structure and version-reporting paths;
* disassemble CGI handlers and trace request fields to shell sinks;
* reproduce packaging constraints with sanitized scripts in a lab;
* verify conclusions against the final package, not intermediate files.

Live-device testing was limited to authorized lab hardware where noted in the
working notes. This public repository does not include target addresses,
device identifiers, credentials, or destructive test payloads.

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

## Open questions

* Does the verifier enforce a cryptographic body digest on every product
  revision?
* Is the version/rollback counter bound to the signed body or stored
  separately?
* Does secure boot measure the same bytes that the update agent writes?
* Which CGI endpoints are present, stubbed, or reachable in each build?
* Can validators be strict enough without breaking provisioning workflows?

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
