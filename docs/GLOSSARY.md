# Glossary

Short definitions for terms used in the research notes.

| Term | Meaning |
|---|---|
| **Update package** | The file a vendor’s update tool accepts. It usually contains a header, a signature, and one or more image bodies. |
| **Header** | Fixed-size metadata at the start of the package: image names, sizes, CRCs, and version-related fields. |
| **Signature** | A cryptographic value that proves the header came from the vendor’s signing key. It does not automatically cover the image bodies. |
| **Body / image** | The actual firmware content: bootloader, kernel, system filesystem, modem, etc. |
| **CRC32** | A 32-bit error-detection checksum. It catches accidental corruption but is not a cryptographic hash. |
| **RSA** | A public-key signature algorithm used to verify the vendor header. |
| **SHA-256** | A cryptographic hash. It is much stronger than CRC32 for integrity checks. |
| **UBI** | A flash-storage layer that manages erase blocks and volumes. |
| **UBIFS** | A filesystem stored inside UBI volumes. |
| **PEB / LEB** | Physical erase block / logical erase block. UBI maps logical blocks onto physical flash blocks. |
| **CGI** | A web server program that handles form submissions and returns a response. |
| **Command injection** | A vulnerability where untrusted text becomes part of a shell command. |
| **Shell** | The program that interprets commands (`/bin/sh`). Metacharacters such as `;`, `|`, and `$()` have special meaning there. |
| **`system()` / `popen()`** | C library calls that run a command through a shell. They are risky when the command string contains request data. |
| **`execve()`** | A C call that runs a program with an argument vector, without a shell. It is the safer pattern for fixed commands. |
| **Secure boot** | A boot chain that verifies signatures of the next stage before running it. |
| **Anti-rollback** | A policy that prevents installing an older, vulnerable firmware version. |
| **Merkle root** | A single cryptographic hash representing a set of files or images. Signing it lets one signature cover many bodies. |
| **Lab-only** | Work performed on hardware you own or are authorized to test, with a recovery path. |
