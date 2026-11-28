# Vendor firmware update verification: security research note

This is the primary research note of the firmware update check mechanism. It is
written for defensive review and coordinated disclosure. The offline rebuild
steps live in the separate [lab appendix](FIRMWARE_UPDATE_GUIDE.md); they are
supporting material, not the main point of this document.

## In plain English

A signed update is like a sealed envelope with a packing list inside. The
vendor signs the envelope and the list records each item’s size and CRC32.
The items themselves are not individually signed.

If an attacker can replace an item while keeping its size and CRC32 the same,
the envelope and signature can still verify. That is the core gap.

```mermaid
flowchart LR
    A[Vendor signature] --> B[Signed header]
    B --> C[Sizes and CRC32]
    D[Encrypted image body] --> E[CRC32 check]
    C --> F[Update accepted]
    E --> F
```

A stronger design signs a cryptographic digest of each body, or a Merkle root
over all bodies, inside the signed header.

## 1. Short version

The analyzed vendor update format does not sign the image bodies individually.
It signs a fixed header, and that header contains only a **CRC32** for each
image body. The device accepts a body if:

1. the body has the exact size recorded in the signed header;
2. its CRC32 matches the signed value;
3. the encrypted bytes fit the expected slot.

That design creates a gap between “the package signature is valid” and “the
body is the vendor’s original body.” CRC32 is an error-detection value, not a
cryptographic digest. It is linear and has no meaningful resistance to a
deliberate collision or adjustment.

The result is an integrity weakness in the update-verification path: a
same-size body can be replaced while the original vendor header and signature
remain intact, provided the body CRC is made to match. The vendor signature
still verifies, so tooling that only checks “signature OK” can report success.

This is not a remote exploit by itself. It requires the ability to supply or
intercept an update package, plus a target that accepts that package and does
not enforce a separate body hash, secure-boot measurement, or anti-rollback
check.

## 2. Trust model

The package family in this research uses a layout like:

```text
0x000  fixed header
0x100  signature over the header
0x200  encrypted image bodies, concatenated
```

Each descriptor in the header contains a size and a CRC32. The signature
covers the header, not the bodies. The body encryption uses a fixed
package-family cipher/key/IV arrangement; the details are in the lab appendix
and scripts.

The trust chain therefore looks like this:

```text
vendor signature
      |
      v
   header -----> sizes + CRC32 only
      |
      v
 encrypted body -----> CRC32 check -----> flash
```

There is no second signature, Merkle root, or SHA-256 body digest in this
chain. The signature protects the descriptor table, but the descriptor table
does not contain a cryptographic commitment to the body bytes.

## 3. Findings

### 3.1 Signature scope is too narrow

The RSA signature is valid for the header. It says nothing directly about the
body content. An attacker who can construct a same-size body with the recorded
CRC can preserve the original header and signature.

The check is therefore vulnerable to a **body-substitution** class of attack
when the update path trusts the header signature as proof of the whole
package.

### 3.2 CRC32 is not a security boundary

CRC32 is designed to catch accidental corruption. It is:

* non-cryptographic;
* linear over GF(2);
* only 32 bits;
* easy to adjust in a free/erased region of an image.

For a filesystem/UBI image, the whole-image CRC can often be forced by changing
four bytes in unused space. That leaves the volume data intact while making
the signed descriptor match. The lab appendix describes the offline mechanics
for authorized research.

A cryptographic hash (SHA-256/SHA-512) or an authenticated signature over the
body would remove this gap.

### 3.3 Body size is part of the signed metadata, not the body hash

The descriptor fixes the body size. A replacement must fit the same slot. In
the analyzed system slot, the vendor’s larger build had to be repacked into
the smaller signed slot; that is a packaging constraint, not a security
control. The attacker’s job is reduced to “same size + same CRC,” not “produce
the vendor’s exact bytes.”

### 3.4 Version and anti-rollback data are separate

The displayed firmware version is not derived from the system rootfs. In the
analyzed device family, the version comes from OEM metadata / `fwinfo` /
`apps_ver` paths read by the device-info library. Flashing a different system
body does not necessarily update that metadata.

Consequences:

* a package can carry one userspace version while the device still reports
  another;
* version comparisons used for upgrade/downgrade decisions may not reflect the
  actual system body;
* anti-rollback checks are only meaningful if the version/counter is bound to
  the signed body and enforced by the bootloader/update agent.

### 3.5 “Signature OK” is not “package OK”

A verifier that only checks:

```text
header CRC == stored CRC
RSA signature over header == valid
```

will accept a package whose body was replaced after signing, as long as the
body CRC matches. A complete verifier must also check a cryptographic digest
of the decrypted body and the version/rollback metadata.

## 4. Impact

Where the update path accepts such a package, the weakness affects:

* **Firmware integrity** — the installed userspace/modem content need not be
  the vendor’s signed content.
* **Trust decisions** — signature-validation logs can report success while the
  body differs.
* **Persistence** — modified services, credentials, or network behavior can
  survive a normal-looking update.
* **Downgrade/rollback policy** — if version metadata is not bound to the
  body, a package can present misleading version information.
* **Recovery** — a bad hybrid image may boot but lose LAN/WAN functionality;
  recovery planning is essential.

The issue is local/privileged in the sense that it requires an update package
and an accepted update path. It is not a claim of unauthenticated remote code
execution. The separate [command-injection analysis](COMMAND_INJECTION.md)
covers the web CGI path.

## 5. Preconditions and limits

The exact exploitability depends on the device and update agent:

* the replacement body must match the signed size;
* the body CRC must match the signed value;
* the device must not enforce a separate body hash or secure-boot measurement;
* the encryption/key schedule must be understood;
* anti-rollback must not reject the package;
* the device must accept the update through the available path.

Do not assume every product using a similar header is affected. Verify the
actual verifier, secure-boot policy, and rollback behavior on your target.

## 6. Recommended vendor fixes

1. **Sign the bodies, not only the header.** Add a SHA-256/SHA-512 digest per
   image, or a Merkle root over all image digests, inside the signed header.
2. **Verify the digest after decryption and before flashing.** Do not rely on
   CRC32 for integrity.
3. **Bind version and rollback counters to the signed metadata.** Include the
   device family, slot, and minimum allowed version in the signed structure.
4. **Use authenticated encryption or a signature over ciphertext + plaintext
   identity.** A fixed key schedule with an unauthenticated body is not a
   substitute for a signature.
5. **Reject unknown or mismatched metadata.** Make the update agent fail closed
   if the body digest, model, slot, or version does not match.
6. **Log verification results with the body digest.** “Signature OK” alone is
   not enough for audit.
7. **Keep a recovery path.** A rejected or partial update must not leave the
   device unbootable.

## 7. Defensive review workflow

For a package you are authorized to inspect:

1. Parse the header and descriptor table.
2. Verify the header CRC and vendor signature.
3. Decrypt each body and verify the recorded CRC.
4. Compute a cryptographic digest of each body and record it independently.
5. Compare the version/rollback metadata with the body content and the
   device’s reported version.
6. Check whether the verifier enforces a body digest, model binding, and
   anti-rollback.
7. Confirm the final package only through offline checks; do not flash a
   production device with an unverified hybrid image.

The sanitized scripts in this repository automate the offline parsing and
verification steps. See [`../scripts/README.md`](../scripts/README.md).

## 8. Verification checklist

```text
[ ] Header CRC valid
[ ] Vendor signature valid
[ ] Every descriptor size matches the actual body length
[ ] Every body CRC matches
[ ] Independent SHA-256 recorded for every body
[ ] Version/rollback metadata inspected
[ ] Model/slot binding inspected
[ ] Verifier behavior documented
[ ] No live-device identifiers in notes or screenshots
```

## 9. Credit

Research, analysis, and tooling by **ddeswal99-cmyk**.

## 10. Related documents

* [Command injection in the web CGI](COMMAND_INJECTION.md)
* [Offline package analysis and rebuild appendix](FIRMWARE_UPDATE_GUIDE.md)
* [Research overview](../README.md)
