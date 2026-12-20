# CoreTrust 27.x static diff findings

Target: `com.apple.kext.CoreTrust` (`/System/Library/Extensions/CoreTrust.kext`)
embedded in the iPhone14,5 (iPhone 13) kernelcache.

## Builds compared

| iOS | Build | CoreTrust `__text` | `__text` SHA-256 (first 16) | Notes |
|---|---|---|---|---|
| 27.0 | 24A437 | `0xaec4` | `77a8010d071f4128` | affected |
| 27.0.1 | 24A446 | `0xaec4` | `77a8010d071f4128` | **identical to 27.0** |
| 27.2 | 24B119 | `0xaed4` | `0397fd24029b8f3c` | **first build with changes** |
| 27.2.1 | 24B156 | `0xaed4` | `0397fd24029b8f3c` | identical to 27.2 |
| 27.3 | 24C69 | `0xaed4` | `d3857572813cf48d` (layout/address relocations only) | normalized code identical to 27.2.1 |

Between 27.2, 27.2.1, and 27.3 there are **zero normalized function changes**
(145 function starts; `__TEXT.__const` is byte-identical; raw instruction
differences in 27.3 are shifted addresses/relocations after a kernel layout
change). The 27.0 -> 27.2 delta is therefore the only silent CoreTrust code
change in this window, and it landed in **27.2 (24B119)**, not 27.2.1.

`27.0` vs `27.0.1`: `__TEXT.__const`, `__DATA_CONST.__const`, and
`__TEXT_EXEC.__text` are all byte-identical.

## What changed in 27.2

Only two functions changed in `__TEXT_EXEC.__text`, plus one data/policy OID
constant.

### 1. `basicConstraints.pathLenConstraint` clamp (`text+0x746c`)

The 27.0 function is 51 instructions; 27.2 is 52 instructions.

27.0:
```asm
ldr   x8, [sp, #8]        ; pathLenConstraint parsed by DERParseInteger
adds  x8, x8, #1
b.hs  <trap>              ; only 64-bit wraparound guard
str   x8, [x19]           ; cert->path_len_plus_1 (cert+0xc8)
```

27.2:
```asm
ldr   x8, [sp, #8]
cmp   x8, #0xf
movz  x9, #0xf
csel  x8, x8, x9, lo      ; clamp pathLen to <= 15
add   x8, x8, #1
str   x8, [x19]           ; stores 1..16
```

Caller (the X.509 extension/tag walker at `text+0x6918`, around `text+0x6f00`):

- compares extension OIDs using helper `memcmp` (`0xb0c4` in 27.2):
  - `55 1d 0f` = 2.5.29.15 `keyUsage` -> helper `0x7398`
  - `55 1d 13` = 2.5.29.19 `basicConstraints` -> calls `0x746c(ctx, cert+0xc8, cert+0x109)`
  - `55 1d 23` = 2.5.29.35 `authorityKeyIdentifier` -> helper `0x753c`
  - `55 1d 0e` = 2.5.29.14 `subjectKeyIdentifier` -> helper `0x765c`
  - `55 1d 25` = 2.5.29.37 `extKeyUsage` -> helper `0x7724`
  - `2a 86 48 86 f7 63 64` = 1.2.840.113635.100 Apple OID root -> `0x7830` / `0x78bc`
- duplicate extensions are rejected via the `w26` seen-bitmask and error codes
  `w19 + 0x0f .. 0x15`.
- `0x746c` calls `0x7294` for the `cA` BOOLEAN (stored at `cert+0x109`) and
  `DERParseInteger` (kernel `libDER`, imported via auth stub `0xaf14`) for
  `pathLenConstraint`. The decoded integer is rejected if negative or >8 bytes,
  so the 27.0 overflow trap is not reachable with a negative value; the change
  is a policy clamp, not a compiler overflow fix.

The stored `pathLen+1` field is consumed only in the chain validator at
`text+0x9b48` (`0x9c18`):

```asm
ldr   x8, [x24, #0xc8]    ; cert->path_len_plus_1
cbz   x8, ...
cmp   x8, x19             ; x19 = certificate index in chain (leaf = 0)
b.lo  <fail>
```

On 27.0 any positive pathLen up to `0x7fffffffffffffff` is accepted and allows
an arbitrary chain index. On 27.2 pathLen is capped at 15 (stored max 16).

### 2. Certificate-chain builder cap (`text+0x97d8` -> `0x97dc`)

27.0: 123 instructions; 27.2: 126 instructions.

The function builds the issuer chain starting from a certificate:

- walks candidate issuers (`text+0x9730` / list scan) and compares subject/issuer
  DER fields (`0x66ac`);
- detects self-issued roots by comparing `cert+0x68` and `cert+0x78`;
- tracks already-appended nodes in the output list at `cert+0x120`/`+0x128`
  and returns error `0x80009` if a certificate would be appended twice
  (cycle detection);
- appends nodes and loops.

27.2 adds a loop counter `x28 = 1` and after each append:

```asm
add   x28, x28, #1
cmp   x28, #0x10
b.ne  <loop>
mov   w8, #0x80008
add   w0, w8, #3          ; returns 0x8000b after 16 iterations
```

The pointer checks that changed from `cmp/b.hi` to `ccmp` pairs
(`text+0x9844`..`0x985c`) are compiler rescheduling around the new loop counter;
they are semantically equivalent to the 27.0 wraparound checks, not a separate
bug fix.

Callers:

- `text+0x3d28` inside the larger CMS/trust-evaluation function at `text+0x3b5c`
- `text+0x9b34` in the thin wrapper at `text+0x9b2c` (`movz w3,#0; b 0x97d8`),
  which is an exported-style entry point.

### 3. OID data update

`__TEXT.__const` grows from `0x8f08` to `0x8f18` bytes by adding the DER OID
bytes `2a 86 48 86 f7 63 64 08 07` = **1.2.840.113635.100.8.7**.
`__DATA_CONST.__const` contains the corresponding DERItem/policy data update
(and normal address/relocation churn). This is a policy-table data change, not a
new parser branch.

## Vulnerability assessment

These changes enforce a **16-certificate maximum chain depth**:
27.2 clamps `pathLenConstraint` to 15 and caps the chain builder at 16 loop
iterations. On 27.0/27.0.1 a certificate carrying a large `pathLenConstraint`
(or a long issuer chain) can drive CoreTrust to build/validate an arbitrarily
long chain.

- **Not a confirmed memory-corruption bug from the diff.** The chain is a linked
  list (`0x130`-byte nodes); the builder has cycle detection (`0x80009`), fixed
  stack frames, and the validator's error accumulator only wraps its high-byte
  certificate index into the returned error code.
- **Reachable input surface:** CoreTrust parses X.509 certificates from a
  CMS/CodeDirectory blob. Any app-supplied signature can include attacker
  certificates; parsing/chain-building happens before the final Apple trust
  anchor decision. That makes a long-chain / large-pathLen **DoS or policy
  hardening** candidate live on 27.0-27.0.1 and fixed in 27.2.
- **Not a trust bypass by itself:** chaining to Apple's root still requires
  Apple-signed intermediates; an attacker cannot mint a valid CA chain.
- No public CVE or advisory row names CoreTrust for 27.x, and the 27.2/27.2.1/27.3
  advisories do not list it. The build-to-build diff is the primary evidence.

### Next confirmation step (on-device, phone-friendly)

`alfiecg24/coretrust_cli` calls the same CoreTrust code userland through
`MobileInBoxUpdate.framework`'s `CTEvaluate*` symbols. A test harness should:

1. build a CMS SignedData blob containing a long (e.g. 64-cert) self-issued/
   self-signed certificate chain, plus a variant with
   `basicConstraints.pathLenConstraint = 0x7fffffffffffffff`;
2. call `CTEvaluateAmfiCodeSignatureCMS` (or another `CTEvaluate*` export) on
   iOS 27.0/27.0.1 and on 27.2+;
3. compare wall time/error code: 27.2 should take the explicit
   `0x8000b` / pathLen-clamped path; 27.0 will exercise the unbounded chain
   builder. This would confirm the DoS/policy reachability but is not expected to
   yield a trust-cache bypass without an Apple-signed intermediate.

## Repo tooling

- `scripts/fetch_coretrust.py` downloads only the kernelcache member of each
  IPSW via HTTP range, decodes bvx2 with `lzfse`, and extracts CoreTrust sections.
- `scripts/diff_coretrust.py` compares two extractions (section hashes +
  function-level normalized instruction diff with capstone).
- `.github/workflows/extract-coretrust.yml` runs extraction and the 27.0 ->
  27.0.1 -> 27.2 -> 27.2.1 -> 27.3 diffs on GitHub Actions and uploads reports.
