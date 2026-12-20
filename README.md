# coretrust-extraction

Static extraction and diffing of `com.apple.kext.CoreTrust` from iOS
kernelcaches, for vulnerability research on iOS 27.x.

## Findings

See [FINDINGS.md](FINDINGS.md) for the iOS 27.0 -> 27.3 CoreTrust diff analysis.
Summary: CoreTrust's only 27.x change in this window landed in **27.2 (24B119)**
(identical in 27.2.1 and 27.3). It adds a `pathLenConstraint` clamp (max 15) in
`text+0x746c` and a 16-iteration cap in the certificate-chain builder
(`text+0x97d8` -> `0x97dc`), plus an Apple OID `1.2.840.113635.100.8.7` data
update. 27.0 and 27.0.1 are identical and affected.

## How it works

CoreTrust is a kernelcache kext (`/System/Library/Extensions/CoreTrust.kext`),
not a dyld shared cache image. The scripts:

1. `scripts/fetch_coretrust.py` queries ipsw.me, reads the IPSW ZIP central
   directory over HTTP range, downloads only the `kernelcache.release.*` member
   (~20 MB), decodes bvx2 with `lzfse`, finds the kext via `__PRELINK_INFO`, and
   saves its sections and metadata.
2. `scripts/diff_coretrust.py` compares two extracted builds: section SHA-256s
   first, then function-level normalized disassembly diffs using capstone.

The GitHub Actions workflow runs this for iOS 27.0, 27.0.1, 27.2, 27.2.1, 27.3
on iPhone14,5 and uploads reports/artifacts. It can also be run manually from
the GitHub mobile app via `workflow_dispatch`.

## Local usage

```bash
brew install lzfse
python3 -m venv .venv && .venv/bin/pip install capstone
.venv/bin/python scripts/fetch_coretrust.py --device iPhone14,5 \
  --versions 27.0 27.2 --out extracted
.venv/bin/python scripts/diff_coretrust.py extracted/27.0_24A437 \
  extracted/27.2_24B119 --show-disasm
```
