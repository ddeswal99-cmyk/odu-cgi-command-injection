# Security Advisory: Command Injection in Vendor ODU Web Management CGI

Security research advisory and sanitized firmware-analysis toolkit.

> **Authorized research only.** These materials document defensive analysis of
> firmware you own or are explicitly authorized to test. No firmware images,
> live-device credentials, host keys, or weaponized payloads are included.

## Advisory metadata

| Field | Value |
|---|---|
| Advisory ID | `ODU-CGI-2026-01` (placeholder) |
| CVE | Pending / not assigned |
| Severity | High — authenticated LAN user to root command execution |
| Affected scope | Vendor ODU web management CGI in the firmware family described below |
| Affected builds | `<vendor build range>` — fill in before publication |
| Fixed builds | Vendor fix not confirmed |
| Disclosure status | Coordinated disclosure / research snapshot |

The exact vendor, product revision, and build identifiers are intentionally
left as placeholders until the disclosure scope is confirmed.

## 1. Summary

The vendor ODU web management application exposes several CGI endpoints that
place user-controlled JSON fields into shell command strings. The strings are
executed through `system()` / `popen()` wrappers such as `utl_systemCmd`.
Fields are not shell-escaped and, in some handlers, not even length-bounded.

A user who can reach the web management interface can supply command
substitution or command separators in a field and execute commands as the web
CGI process, normally `root`. EoGRE peers are Layer-2 adjacent to the LAN
bridge in the affected configuration, so the same surface can be reachable
from an EoGRE tunnel.

The repository provides:

* this advisory;
* a detailed [command-injection analysis](docs/COMMAND_INJECTION.md);
* a sanitized [firmware update format and offline analysis guide](docs/FIRMWARE_UPDATE_GUIDE.md);
* scripts for offline package verification, extraction, repacking, and
  defensive patch templates;
* no firmware, no extracted filesystems, and no credentials.

## 2. Affected components

Representative vulnerable paths:

| Component | Input | Sink |
|---|---|---|
| LAN static address Add | `deviceName` JSON field | `lan add_reservRecord ... "%s"` → `utl_systemCmd` |
| LAN static address Modify | `oldIP`, `Static_IP`, `editMAC` | `lan edit_reservRecord %s %s %s "%s"` → `utl_systemCmd` |
| LAN static address Delete | `Static_IP` | `lan del_reservRecord %s` → `utl_systemCmd` |
| EoGRE tunnel settings | tunnel name | QCMAP `ip link add name %s ...` → `popen` |
| PIN lock | `pin_setting` / `pin_code` fields | `3gcmif pin_setting -p1 "%s" -p2 "%s"` → shell |

The source-level pattern is the same in each case:

```c
snprintf(buf, sizeof(buf),
         "lan add_reservRecord %s %s \"%s\" 1",
         ip, mac, device_name);
utl_systemCmd(buf);          /* /bin/sh -c ... */
```

Double quotes do **not** prevent command substitution. A `$()` sequence inside
`"..."` is still evaluated by the shell. Modify/Delete fields are inserted
without quotes at all.

No working exploit strings are included in this repository. The analysis
focuses on root cause and remediation.

## 3. Command injection vulnerability

### 3.1 LAN static address handlers

The LAN static CGI handlers accept JSON fields and copy several of them into
fixed-size stack buffers. IP and MAC fields have validators; the device-name
field is passed through with only a quote check. The resulting command is
executed through a shell.

Relevant properties:

* command construction is string-based, not `argv`-based;
* the device-name field is not restricted to a hostname/label allowlist;
* the same pattern exists in Add, Modify, and Delete;
* the endpoints are reachable from the authenticated LAN web session;
* no CSRF token or origin isolation compensates for the injection.

### 3.2 EoGRE tunnel name

The QCMAP path builds:

```text
ip link add name %s type ip6gretap remote %s local %s dev %s
```

and executes it through `popen`. The tunnel name is copied with a short
`g_strlcpy` limit, but the allowed length is still enough to contain a shell
separator. The web EoGRE form may be gated or stubbed in some builds; the
underlying CLI and QCMAP path can remain present.

### 3.3 PIN lock format string

The PIN-lock handler builds:

```text
3gcmif pin_setting -p1 "%s" -p2 "%s" 2>/dev/null
```

The first argument is expected to be a single-character selector. Passing a
longer or metacharacter-bearing value reaches the shell. The same-length
defensive replacement is:

```text
3gcmif pin_setting -p1 "%.1s" -p2 %s 2>/dev/null
```

This constrains the first argument to one character and removes quoting from
the second. It must be applied as an in-place, same-length overwrite; inserting
bytes shifts the ELF and corrupts later references.

### 3.4 Authentication and exposure

The CGI requires a session, but the attack surface is still LAN-reachable.
Exposure increases when:

* the product is left on a default administrative credential;
* EoGRE is enabled and the tunnel is enslaved to the LAN bridge;
* the management interface is reachable from an untrusted VLAN or guest
  network;
* remote management or port forwarding exposes the web UI.

Default credentials are not reproduced here.

## 4. Impact

Successful injection runs commands as the CGI user, normally `root`. That
allows:

* arbitrary command execution;
* persistence through init scripts, services, or writable volumes;
* credential and configuration access;
* network reconfiguration;
* disabling logging or security controls.

The vulnerability is authenticated, but the combination of LAN reachability,
default credentials, and EoGRE bridging makes it a realistic network attack
surface in the affected deployment.

## 5. Remediation

### 5.1 Prefer `execve` over a shell

Do not build a command string from request data. Use an argument vector:

```c
char *argv[] = {
    "/usr/bin/lan", "add_reservRecord",
    ip, mac, device_name, "1", NULL
};
execve(argv[0], argv, environ);
```

If the helper requires shell features, pass fixed arguments only and keep
request data out of the command text.

### 5.2 Validate every field

Apply strict allowlists before any command or configuration call:

* IP addresses: parse with `inet_pton`, then re-serialize;
* MAC addresses: parse six octets;
* device names: `[A-Za-z0-9._-]`, bounded length, no whitespace;
* tunnel names: interface-name rules, bounded length;
* PIN selector: exactly one digit `0` or `1`.

Reject the request rather than attempting to escape a shell string.

### 5.3 Patch the PIN format string

Use the same-length replacement shown above and verify:

* file size is unchanged;
* bytes after the replaced string are unchanged;
* ELF section/program headers still validate;
* only the intended bytes differ.

### 5.4 Reduce exposure

* Change default administrative credentials.
* Disable EoGRE and bridge modes unless required.
* Restrict the management UI to a dedicated management VLAN.
* Do not expose the web UI to the WAN or guest network.
* Remove unused CGI endpoints and diagnostic services from production
  images.
* Apply network ACLs for the management ports.

### 5.5 Verify the fix

* Unit-test the validators with metacharacter and overlong inputs.
* Re-run the static sink audit on the final binary.
* Confirm the final firmware package signature, header CRC, and image CRCs.
* Run a lab-only canary test against the patched build.

## 6. Firmware update analysis

The companion guide documents the offline workflow used to inspect and
repackage the update family:

* parse the fixed header and descriptor table;
* verify header CRC and vendor RSA signature;
* decrypt image bodies;
* verify each body CRC;
* extract UBI/UBIFS volumes;
* rebuild rootfs/usrfs with the stock geometry;
* match the signed system slot size and CRC;
* verify the final package byte-for-byte.

See [docs/FIRMWARE_UPDATE_GUIDE.md](docs/FIRMWARE_UPDATE_GUIDE.md).

The scripts are templates. Offset tables, keys, and geometry must be derived
from the package in front of you; do not copy them across models.

## 7. Repository layout

```text
.
├── README.md
├── SECURITY.md
├── LICENSE
├── SHA256SUMS
├── .gitignore
├── docs/
│   ├── COMMAND_INJECTION.md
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

## 8. Scripts

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r scripts/requirements.txt
```

Verify and extract a package:

```bash
python3 scripts/decrypt_extract.py \
  --package original.bin \
  --out work/decrypted
```

Repackage a rebuilt system image:

```bash
python3 scripts/package_modified.py \
  --package original.bin \
  --system work/rebuilt/system.bin \
  --out work/output/modified.bin
```

The scripts are documented in [scripts/README.md](scripts/README.md) and the
full guide. They do not contain firmware images, credentials, or private keys.

## 9. What is intentionally not included

* firmware update images or extracted filesystems;
* raw flash dumps or fastboot images;
* private signing keys or device credentials;
* SSH/telnet remote-access payloads or dropbear binaries;
* default passwords, serial numbers, hostnames, or live target addresses;
* weaponized command-injection payloads.

## 10. Responsible disclosure

This repository is a research snapshot, not a claim that a vendor has shipped
a fix. Before publishing:

1. confirm the affected vendor and build range;
2. notify the vendor through its security contact;
3. agree on a disclosure date;
4. remove any live-device identifiers from logs and screenshots;
5. publish only after the coordinated window or with explicit permission.

See [SECURITY.md](SECURITY.md) for the lab-use and disclosure policy.

## 11. License

The original scripts and documentation in this repository are released under
the MIT License. The vendor public key in `scripts/public_key.pem` is included
only for signature verification and remains the vendor's material.
