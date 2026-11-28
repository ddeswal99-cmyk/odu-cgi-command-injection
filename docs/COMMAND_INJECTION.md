# Command injection in the ODU web management CGI

Research notes on request-to-shell paths in the web management application.

These notes accompany the repository's research summary. They describe the
root cause, the affected handler patterns, the defensive fix, and a lab-only
verification plan. They intentionally do not include live target details or destructive
payload strings. The separate demo PoC uses benign proof commands and
requires explicit authorization for lab mode.

## In plain English

A web form value should stay **data**. If the application pastes that value
into a command line without strict validation, the shell may treat parts of it
as code. Quoting a field is not enough when the shell still expands `$()`
inside double quotes.

```mermaid
flowchart LR
    A[Web form field] --> B[CGI handler]
    B --> C[Command string]
    C --> D["/bin/sh -c"]
    D --> E[Process runs as root]
```

The safe pattern is to validate the field against a strict allowlist and run
the helper with `execve()` and an argument vector, not a shell.

## Research approach

The analysis combined:

* static review of the CGI dispatch table and handler boundaries;
* tracing JSON field reads into stack buffers and command builders;
* resolving `system`, `popen`, and `utl_systemCmd` call sites;
* checking whether each field had a length bound, character allowlist, or
  protocol parser;
* reviewing the web/CLI/QCMAP boundary for the EoGRE path;
* offline comparison of patched and unpatched binaries.

The public notes focus on the static evidence and defensive changes.

## 1. Root cause

The web CGI reads JSON request fields into stack buffers and builds shell
commands with `sprintf`/`snprintf`, then executes them with a wrapper around
`system()` or `popen()`.

The common pattern is:

```c
char cmd[512];
snprintf(cmd, sizeof(cmd),
         "lan add_reservRecord %s %s \"%s\" 1",
         static_ip, mac, device_name);
utl_systemCmd(cmd);
```

Two separate mistakes combine here:

1. **String-based command construction.** Request data is concatenated into a
   shell command instead of being passed as an `argv` array.
2. **Missing field validation.** Some fields are length-bounded and format
   checked; others are only checked for one quote character or are not checked
   at all.

A shell parses the final string after concatenation. A command substitution
inside double quotes is still evaluated, so quoting a single field is not a
mitigation. Unquoted fields additionally allow command separators and
redirection.

## 2. Vulnerable handler patterns

### 2.1 LAN static address Add

The Add handler reads at least:

```text
Static_IP
MAC
deviceName
```

The IP and MAC fields have format checks. `deviceName` is passed to the
command builder with only a quote check. The command is:

```text
lan add_reservRecord <ip> <mac> "<name>" 1
```

Because the name is inserted into a double-quoted shell word, substitution
syntax remains active. The reservation layer may also deduplicate records by
the resulting name, which can make repeated tests confusing; use a unique
benign marker in a lab.

### 2.2 LAN static address Modify

The Modify handler builds:

```text
lan edit_reservRecord <oldIP> <Static_IP> <editMAC> "<deviceName>"
```

The first three fields are not quoted at all. The handler copies them into
fixed-size buffers but does not apply the same IP/MAC validation as Add. The
unquoted slots are the direct injection points.

### 2.3 LAN static address Delete

The Delete handler builds:

```text
lan del_reservRecord <Static_IP>
```

The IP is unquoted and unvalidated in the handler. This is the smallest
attack surface of the three.

### 2.4 EoGRE tunnel name

The QCMAP path builds:

```text
ip link add name <name> type ip6gretap remote <addr> local <addr> dev <dev>
```

The name is copied with a short `g_strlcpy` limit before being interpolated
into a `popen` command. The limit still permits a shell separator. The web
form may be disabled or stubbed in a given build, but the underlying CLI and
QCMAP path can remain.

### 2.5 PIN lock

The PIN handler builds:

```text
3gcmif pin_setting -p1 "<selector>" -p2 "<pin>" 2>/dev/null
```

The selector is expected to be a single character (`0` or `1`). It is not
constrained before the command string is built. The second argument is also
quoted and shell-evaluated.

## 3. Why authentication is not enough

The CGI requires a login session, but:

* the management interface is on the LAN and may be reachable from an EoGRE
  peer that is bridged to the same LAN;
* deployments may retain a default administrative credential;
* the same session can be driven by a cross-site request if the browser
  session is active;
* management ports are sometimes forwarded or exposed by mistake.

The vulnerability should therefore be treated as a network-reachable
root-command-execution issue in affected deployments, not merely a
post-authentication hardening item.

## 4. Impact

Arbitrary commands run as the CGI process user, normally `root`. Possible
effects include:

* reading and modifying device configuration;
* adding persistence through init scripts or writable volumes;
* changing firewall, routing, or bridge settings;
* accessing credentials and keys stored on the device;
* disabling logging or management controls;
* using the device as a network foothold.

## 5. Defensive fix

### 5.1 Remove shell construction

Use an argument vector and avoid the shell entirely:

```c
char *argv[] = {
    "/usr/bin/lan", "add_reservRecord",
    canonical_ip, canonical_mac, safe_name, "1", NULL
};
execve(argv[0], argv, environ);
```

If the target binary needs a shell, keep the command fixed and pass request
data through a file descriptor or a strictly validated argument, never
through the command text.

### 5.2 Validate before use

A conservative validator:

```c
static int valid_label(const char *s, size_t max)
{
    size_t n = 0;
    if (!s || !*s) return 0;
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-'))
            return 0;
        if (++n > max) return 0;
    }
    return 1;
}
```

Field rules:

| Field | Rule |
|---|---|
| IPv4 address | `inet_pton(AF_INET, ...)`, then canonical re-serialization |
| MAC address | six hex octets, canonical `xx:xx:xx:xx:xx:xx` |
| Device label | `[A-Za-z0-9._-]`, bounded |
| Tunnel name | interface-name syntax, bounded |
| PIN selector | exactly one character, `0` or `1` |
| PIN code | digits only, fixed expected length |

Reject invalid input with a generic error. Do not attempt to escape a shell
string as a substitute for validation.

### 5.3 PIN format-string patch

The safe, same-length replacement is:

```text
old: 3gcmif pin_setting -p1 "%s" -p2 "%s" 2>/dev/null
new: 3gcmif pin_setting -p1 "%.1s" -p2 %s 2>/dev/null
```

Apply it as an in-place overwrite:

```python
old = b'3gcmif pin_setting -p1 "%s" -p2 "%s" 2>/dev/null'
new = b'3gcmif pin_setting -p1 "%.1s" -p2 %s 2>/dev/null'
assert len(old) == len(new)
i = data.index(old)
data[i:i + len(old)] = new
```

Never use a longer replacement. Inserting bytes shifts the rest of the ELF and
can corrupt string references or section headers.

### 5.4 Disable or stub unused endpoints

If a build does not need LAN static reservation or EoGRE editing, remove the
endpoint from the CGI dispatch table or return a fixed error. A stub must not
fall through to the old handler.

### 5.5 Network hardening

* Change default credentials before deployment.
* Disable EoGRE and bridge modes if they are not required.
* Restrict the management UI to a dedicated management VLAN.
* Block management ports from guest, WAN, and untrusted networks.
* Remove diagnostic CGI endpoints and debug services from production images.
* Log and alert on repeated invalid field submissions.

## 5.6 Scope and limitations

* The issue requires access to the authenticated management interface.
* Exposure increases with default credentials and EoGRE/LAN bridging, but the
  notes do not assume a particular deployment.
* The exact handler set varies by build; a stubbed page does not prove the
  underlying CLI/QCMAP path is absent.
* No claim is made that every CGI field or every product revision is affected.
* No destructive payloads are published; the demo PoC uses benign proof commands
  and lab mode requires explicit authorization.

## 6. Verification plan

### Static

* enumerate CGI dispatch entries and locate every `system`, `popen`,
  `utl_systemCmd`, and `exec*` call;
* trace each call back to request fields;
* verify every field has a validator before command construction;
* confirm no shell string is built from request data;
* verify the PIN string is a same-length patch and the binary size is
  unchanged.

### Dynamic (lab only)

Use a device you own or are authorized to test:

1. apply the candidate fix;
2. submit benign invalid fields containing metacharacters and overlong input;
3. confirm the request is rejected and no child process is created;
4. confirm normal Add/Modify/Delete operations still work with valid data;
5. check the system log for rejected requests;
6. repeat for EoGRE and PIN paths.

Do not run destructive commands, persistence tests, or network callbacks
against production devices.

## 7. Reporting checklist

Before publishing an advisory:

* record the affected component and build range;
* describe the root cause without including live target data;
* include the fixed code or patch;
* include a lab-only verification procedure;
* notify the vendor and agree on a disclosure date;
* remove credentials, addresses, serial numbers, and personal paths from logs
  and screenshots;
* publish only after the coordinated window or with explicit permission.

## 8. References in this repository

* [`../README.md`](../README.md) — advisory summary and scope
* [`FIRMWARE_UPDATE_GUIDE.md`](FIRMWARE_UPDATE_GUIDE.md) — offline package
  analysis and rebuild workflow
* [`../scripts/patch_usrfs.py`](../scripts/patch_usrfs.py) — template for the
  same-length PIN fix and web-UI hardening
* [`../scripts/patch_rootfs_router.py`](../scripts/patch_rootfs_router.py) —
  Router-mode defaults and boot-time enforcement template
* [`../scripts/patch_rootfs_acs.py`](../scripts/patch_rootfs_acs.py) — ACS
  loopback template

## 9. Credit

Research, analysis, and tooling by **ddeswal99-cmyk**.
