# iOS 27.0 CoreTrust runtime trace protocol

Status: **prepared, not executed**. This document specifies the evidence needed to close the runtime-dispatch question without modifying CoreTrust policy or changing trust decisions.

## Why a live trace is required

The iOS 27.0 kernelcache establishes the static call sites and data slots, but it cannot reveal writes performed after boot, runtime patching, or a pointer assembled through an alias not represented by a static relocation. A userland Frida hook is not sufficient: the target globals and the Config C adapter are in kernel memory / the CoreTrust kernel extension.

A valid runtime result requires a kernel-debugging or equivalent kernel-instrumentation session on the exact target build. The current research session has the decoded kernelcache and GitHub access, but no connected iPhone, kernel debugger session, or runtime trace stream. Therefore no runtime write or branch has been observed yet.

## Target build and static addresses

Target: iPhone14,5, iOS 27.0 (24A437), Darwin 27.0.0, CoreTrust text SHA-256:

`77a8010d071f41283757dd1b62f67aa95113e3a5c8190b40513a992a2deead79`

Addresses below are unslid kernelcache VM addresses. Resolve the live kernel slide from the debugger's actual kernel image mapping before setting breakpoints or watchpoints; do not assume the static VM addresses are directly usable at runtime.

| Target | Static VM address | Purpose |
|---|---:|---|
| CoreTrust interface global | `0xfffffff007c1f3d0` | Seven-entry `coretrust_t *` |
| Adjacent optional callback slot | `0xfffffff007c1f3e0` | Conditional authenticated callback |
| Adjacent registration routine | `0xfffffff00a8c9798` | Stores `+0x3d8`, then loads/calls `+0x3e0` |
| Optional callback call instruction | `0xfffffff00a8c97b0` | `BRAA` call site (verify instruction in live image) |
| CoreTrust Config C adapter | `0xfffffff0094a4df4` | Adapter entry; incoming `w2` controls second SPKI group |
| CoreTrust initializer | `0xfffffff0094a5e28` | CoreTrust initialization routine start (`__text+0x4ed8`) |
| Kernel interface registration | `0xfffffff00a8c9754` | Stores `coretrust_t *` at global `+0x3d0` |

The CoreTrust seven-entry table is at `0xfffffff007f56e20`; its seven callback targets are documented in `CANDIDATE-2.md`.

## Required observations

### A. Watch writes to the optional callback slot

Set a hardware write watchpoint on the eight-byte slot at live address:

`kernel_slide + 0xfffffff007c1f3e0`

If the debugger's address model uses a different slide convention, calculate the runtime address from the actual loaded kernel image mapping rather than adding blindly.

For every write, record:

- timestamp and CPU;
- instruction pointer and containing kernel image/section;
- effective address, access width, old value, and new value;
- full general-purpose registers at the writer;
- backtrace with symbolication where available;
- whether the stored pointer is authenticated and its resolved target after applying the correct PAC-aware debugger representation.

Do not write to the slot or force it non-null. A read-only observation is sufficient.

Also watch `+0x3d0`, `+0x3d8`, `+0x3e8`, `+0x3f0`, and `+0x3f8` to distinguish the adjacent registration mechanisms and catch an alias-based writer. Keep each watchpoint's address and width separate in the log.

### B. Observe the optional authenticated call

Break at the live equivalent of `0xfffffff00a8c97b0`. When reached, record:

- the value loaded from `+0x3e0`;
- `x16` and `x17` immediately before `BRAA`;
- the computed branch destination as reported by the debugger;
- the caller backtrace and the value supplied to the `+0x3d8` registration;
- whether the branch is taken or skipped because the callback slot is null.

If the destination falls inside the CoreTrust executable range, record its CoreTrust-relative offset and compare it with the Config C adapter offset `+0x3ea4`. Do not infer a match from the raw signed pointer alone.

### C. Catch direct or indirect entry to the Config C adapter

Set an execution breakpoint at the live equivalent of `0xfffffff0094a4df4`. At every hit, record:

- PC and CoreTrust-relative offset;
- caller PC and backtrace;
- `x0`-`x7`, especially `w2`;
- the memory provenance of the value in `w2` where the debugger can establish it;
- whether the caller is kernel text, another kext, or a runtime-generated trampoline.

A hit proves reachability only. It does not prove attacker control or a trust bypass. To establish the trust boundary, trace the value backward to the caller's input source and document every transformation.

### D. Trace other authenticated indirect branches into CoreTrust

For each observed kernel `BLRAA`/`BRAA` destination inside CoreTrust's runtime executable mapping, record source PC, target PC, target offset, registers, and backtrace. Restrict conclusions to actual observed destinations; the presence of an authenticated indirect-branch instruction alone does not establish a dispatch path.

## Minimal evidence bundle

Save a plain-text log containing:

1. device model, exact iOS version/build, kernel UUID if available, and jailbreak/debug configuration;
2. kernel slide and how it was derived;
3. debugger/instrumentation tool and version;
4. watchpoint installation output;
5. every write event for the watched slots;
6. every hit at the optional callback call site and Config C adapter;
7. symbolication map or image load addresses used;
8. SHA-256 of the unmodified log.

Do not include signing keys, personal data, or unrelated device logs.

## Interpretation rules

- **No watchpoint hit** means only that no write occurred during the observed boot/session and exercised workload.
- **A write to `+0x3e0`** is not automatically suspicious; identify the writer and target first.
- **A branch into CoreTrust** does not establish that it reaches Config C. Resolve the actual target offset.
- **A hit at Config C** does not establish attacker control. Trace `w2` to its origin.
- **A controllable `w2`** does not by itself establish a bypass. A controlled, reproducible trust-decision discrepancy is still required.
- Do not patch the callback slot, alter the callback table, disable pointer authentication, or force a trust result as part of this observation protocol.

## Current blocker

The runtime portion cannot be executed from the repository or a hosted GitHub Actions runner: it requires the target iPhone running the exact build and a working kernel-debugging/instrumentation connection. The artifact currently available is static and contains no runtime write trace.

When a trace is collected, add the raw log and its checksum to the research record, then update the relevant conclusions in `CANDIDATE-2.md`.