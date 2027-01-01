# Terminus Kernelcache Decode Report

**Source:** `kernelcache.release.iphone14` from the uploaded `terminus-kernelcache-decoded.zip` workflow artifact.  
**Scope:** Static identification and recovery of the CoreTrust image and the previously missing `__DATA_CONST` target region. This report does not claim a vulnerability or bypass.

## Artifact identity

| Field | Result |
|---|---|
| IM4P input size | 21,124,157 bytes |
| IM4P SHA-256 | `1a745d306a99eee34a3d4c9eb57b0c4f7fd3912ab9f5f6351c2165357f4a7d1f` |
| LZFSE stream offset | 55 |
| Decoded kernelcache size | 67,108,864 bytes |
| Decoded kernelcache SHA-256 | `742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385` |
| Kernel version string | `Darwin Kernel Version 27.0.0: Thu Aug 13 21:40:46 PDT 2026; root:xnu-13432.2.10~2/RELEASE_ARM64_T8110` |
| CoreTrust bundle | `com.apple.kext.CoreTrust` |
| CoreTrust load address | `0xfffffff0077630b0` |
| CoreTrust `__TEXT_EXEC.__text` | address `0xfffffff0094a0f50`, size 44,740 bytes |
| CoreTrust `__TEXT_EXEC.__text` SHA-256 | `77a8010d071f41283757dd1b62f67aa95113e3a5c8190b40513a992a2deead79` |

The CoreTrust text hash matches the previously recorded iOS 27.0 / 27.0.1 code family. This strongly confirms that the decoded artifact contains the same 27.0-family CoreTrust text analyzed in Candidate 1. The embedded kernel string alone does **not** prove the exact OS build number, product identifier, or that this is specifically the user's iPhone14,5 kernelcache.

## Recovered CoreTrust section map

| Section | VM address | File offset | Size |
|---|---:|---:|---:|
| `__TEXT.__const` | `0xfffffff0077635f0` | `0x0075f5f0` | 36,616 |
| `__DATA_CONST.__const` | `0xfffffff007f53588` | `0x00f4f588` | 17,120 |
| `__TEXT_EXEC.__text` | `0xfffffff0094a0f50` | `0x0249cf50` | 44,740 |
| `__TEXT_EXEC.__auth_stubs` | `0xfffffff0094abe14` | `0x024a7e14` | 544 |

The full decoded kernelcache also allowed recovery of the complete 5,554,176-byte `__DATA_CONST` segment. Its extracted segment SHA-256 is `101f4a1382f072b1313780892e1f91790d8af94066081b77ab581da67b96ec70`.

## Previously missing pointer-table target region

Candidate 2 documented a 40-entry pointer table at `__DATA_CONST.__const + 0x3440`, whose targets fell 0x3f00 bytes before the start of the extracted `__DATA_CONST.__const` section. That region was absent from the earlier section-only archive.

The decoded kernelcache resolves the table as follows:

- Table location: `__DATA_CONST.__const + 0x3440`.
- Table size: `0x140` bytes, containing 40 little-endian 64-bit entries.
- First target: VM address `0xfffffff007f4f688`, exactly `0x3f00` bytes before the `__DATA_CONST.__const` section start.
- First target's file offset in the decoded kernelcache: `0x00f4b688`.
- The targets resolve into the full `__DATA_CONST` segment, beginning at segment-relative file offset `0x39f688`.
- The 40 target addresses are spaced in a pattern consistent with 40 records of `0x140` bytes each.
- Each target region contains 40 64-bit words. Across the 40 × 40 words, 1,462 are nonzero and 572 distinct 64-bit values occur.

This recovers the raw target data that was previously missing. The 64-bit values have high-bit patterns consistent with encoded/authenticated pointer-like data, but their exact encoding and semantic role have not been established. The 40 × 40 layout must not be described as a signer table, OID table, or vulnerability trigger without cross-reference evidence from code.

## Candidate 2 implications

The full artifact closes an important **data-availability gap**: the pointer table's targets are no longer missing. It does not yet establish that these target records feed the `0xa104` or `0xa21c` policy helpers, nor that they encode CMS signer identity, CodeDirectory hashes, or verification results.

Next static-analysis step is to trace xrefs to the table at `__DATA_CONST.__const + 0x3440`, identify the consumers of its 40 target pointers, and decode the pointer representation using the kernelcache's fixup/authentication metadata. Then compare the corresponding data and consumers against the known 27.0 / 27.2 CoreTrust builds.

**Assessment:** Candidate 2 remains an unconfirmed audit hypothesis. No CoreTrust trust bypass, signer confusion, or signature-validation defect has been demonstrated by this artifact.
