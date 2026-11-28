# Quick start

A short path for getting oriented and checking your setup. You do **not** need
firmware to read the research. You only need a package if you want to inspect
one you are authorized to analyze.

## 1. Read this first

* [One-page overview](../README.md)
* [What the two findings mean](../README.md#detailed-explanation)
* [Glossary](GLOSSARY.md)

## 2. What you need

For reading: nothing beyond a browser.

For inspecting a package:

* Linux, macOS, or WSL;
* Python 3.9 or newer;
* a firmware package you own or are authorized to analyze;
* optional: `ubireader-*` tools for extracting filesystems;
* optional: target-matched `mkfs.ubifs`, `ubinize`, and a user-mode emulator
  for lab rebuild work.

## 3. Set up the scripts

```bash
git clone https://github.com/ddeswal99-cmyk/odu-cgi-command-injection.git
cd odu-cgi-command-injection

python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r scripts/requirements.txt
```

## 4. Check your environment

```bash
python3 scripts/doctor.py
```

You will see a simple `OK` / `MISSING` list. The inspection tools are enough
to verify and extract a package. The rebuild tools are only needed for the
lab appendix.

## 5. Inspect a package

Place your authorized package outside the repository, for example:

```text
work/original.bin
```

Then run:

```bash
python3 scripts/decrypt_extract.py \
  --package work/original.bin \
  --out work/decrypted
```

You will get one line per image:

```text
system           offset=0x... size=... crc=0x...
...
wrote work/decrypted (17 descriptors)
```

The script checks the header CRC, the vendor signature, every image CRC, and
writes the decrypted bodies plus `manifest.json` into `work/decrypted/`.

If the signature check fails, stop. Do not use `--no-verify` unless you are
doing exploratory analysis on a package you already trust.

## 6. Read the output

Start with `manifest.json`:

```bash
python3 - <<'PY'
import json
m = json.load(open("work/decrypted/manifest.json"))
print("signature verified:", m["signature_verified"])
for image in m["images"]:
    print(image["name"], image["size"], image["crc32"])
PY
```

A valid result means the package is internally consistent. It does **not**
prove the device will boot or that the vendor signed the body bytes. See the
[update verification note](FIRMWARE_UPDATE_VERIFICATION.md) for why.

## 7. Choose your next step

| Goal | Next |
|---|---|
| Understand the update-check weakness | [Update verification note](FIRMWARE_UPDATE_VERIFICATION.md) |
| Understand the web command injection | [Command injection note](COMMAND_INJECTION.md) |
| Try the demonstration-only PoC | [PoC guide](POC_GUIDE.md) |
| Reproduce the offline lab workflow | [Lab appendix](FIRMWARE_UPDATE_GUIDE.md) |
| Use the scripts in more detail | [Scripts README](../scripts/README.md) |
| Report or disclose something | [Security policy](../SECURITY.md) |

## Common problems

| Problem | What to check |
|---|---|
| `No module named cryptography` | Activate the venv and run `pip install -r scripts/requirements.txt`. |
| `ubireader_extract_images not found` | Install `ubireader-ng`; extraction is optional for basic verification. |
| `signature verification failed` | Wrong key or modified header. Stop unless you intentionally used `--no-verify`. |
| `header CRC32 mismatch` | Wrong file, truncated download, or not this package family. |
| `system size mismatch` | The rebuilt body does not fit the signed slot. |
| `system CRC mismatch` | The lab image was not finished to the signed CRC. |

## Safety

* Work on copies.
* Keep a recovery path.
* Do not flash a production device with an unverified image.
* Do not include firmware, dumps, credentials, or personal data in issues or
  pull requests.

For the full technical workflow, see the
[lab appendix](FIRMWARE_UPDATE_GUIDE.md).
