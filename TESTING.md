# CoreTrust candidate testing

## Current status

The static comparison identifies two changes between the iPhone14,5 CoreTrust
images for iOS 27.0/27.0.1 and 27.2:

- The `basicConstraints.pathLenConstraint` parser clamps the value to 15.
- The certificate-chain builder adds a 16-iteration limit and returns
  `0x8000b` when that limit is reached.

This is a candidate resource-consumption / policy-hardening issue, not a
demonstrated memory-corruption bug or trust bypass. Static disassembly does not
prove that an attacker-controlled CMS input can drive the builder through the
suspected path.

## First reproducible step

Run **Actions → Build CoreTrust CLI → Run workflow** on this repository's
`coretrust-chain-testing` branch. The workflow builds the upstream
`alfiecg24/coretrust_cli` project for macOS and iOS arm64 and publishes both
binaries as a short-lived Actions artifact.

The CLI supports two input modes:

- `-i <Mach-O>`: extracts the CMS signature and CodeDirectory from a signed
  Mach-O.
- `-c <CMS> -C <CodeDirectory>`: evaluates those two inputs directly.

The second mode is useful for controlled fixtures, but both files must be
structurally valid. An arbitrary CMS file or dummy CodeDirectory is not a valid
test. The next fixture-generation step must create a real CodeDirectory and a
CMS SignedData object with a deliberately constructed certificate set.

## Test matrix

Use identical fixture bytes on each OS build. Start with short chains and
increase gradually; do not begin with large or malformed inputs.

| Case | Chain size | pathLenConstraint | Purpose |
|---|---:|---:|---|
| baseline | 4 | 3 | Confirm ordinary parsing |
| boundary | 16 | 15 | Exercise the suspected cap boundary |
| over-boundary | 20 | 19 | Determine whether the newer cap is reached |
| longer | 32 | 31 | Check scaling without stressing the device |
| large-pathLen | 4 | 2147483647 | Check the parser's clamp independently |

All certificates must be locally generated test certificates. Do not install
them into a system trust store, add trust exceptions, or use production signing
identities. A normal trust failure is not evidence that the chain builder was
reached; record the exact return code and distinguish parser errors from
chain-building errors.

## Interpretation limits

`coretrust_cli` calls exported CoreTrust-related functions through
`MobileInBoxUpdate.framework` on iOS. Its upstream documentation says these
functions are identical to those in the CoreTrust kernel extension, but that
must be verified for the exact OS build before treating userland results as
proof about the kernel extension.

A successful CLI build only proves that the harness compiles. It does not
prove the candidate is reachable or exploitable. Runtime testing must be
performed on a device or matching OS environment, with the device version and
build recorded alongside each result.
