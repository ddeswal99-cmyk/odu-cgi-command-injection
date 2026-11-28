# Security and disclosure policy

## Lab use only

This repository contains firmware-analysis techniques and defensive patch
templates. Use them only on devices and firmware you own or are explicitly
authorized to test.

Do not use the material to access devices you do not own, to disrupt networks,
or to bypass authorization. The authors do not provide weaponized payloads,
reverse shells, persistence, or exfiltration tooling. A demonstration-only PoC
is included for authorized lab use.

## Reporting a vulnerability

If you find a security issue in a vendor product, report it to the vendor
through its security contact or coordinated disclosure program. Do not open a
public issue containing live target details, credentials, personal data, or
weaponized payloads.

For issues in this repository's own scripts or documentation, use GitHub's
private vulnerability reporting / Security Advisory feature rather than a
public issue.

## Publication checklist

Before publishing an advisory:

* confirm the affected vendor and build range;
* notify the vendor and agree on a disclosure date;
* remove target addresses, serial numbers, hostnames, usernames, credentials,
  and personal paths from logs and screenshots;
* describe root cause and remediation without including weaponized payloads;
* include the fixed code or patch and a lab-only verification procedure.

## No warranty

The scripts and documentation are provided for research and education without
warranty. Firmware modification can brick a device. Keep a known-good recovery
path and verify every package offline before flashing.
