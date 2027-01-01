# Candidate 2: CMS signer / CodeDirectory binding inconsistency

**Status:** Unconfirmed audit hypothesis  
**Target:** `com.apple.kext.CoreTrust`, iPhone14,5 kernelcache builds iOS 27.0 (24A437), 27.0.1 (24A446), 27.2 (24B119), 27.2.1 (24B156), and 27.3 (24C69)  
**Potential impact if confirmed:** Code-signature validation bypass; severity could be high  
**Current evidence level:** Historical precedent plus a defined audit question. No 27.x defect has yet been demonstrated.

## Executive summary

Candidate 2 investigates whether CoreTrust's CMS evaluation path consistently binds all security decisions to the same `SignerInfo`: certificate-chain validation, signer identity, CodeDirectory hash extraction, hash-agility metadata, and policy flags.

The concern is motivated by CVE-2023-41991, a historical Apple certificate-validation issue that allowed a malicious app to bypass signature validation. Public technical descriptions of that bug report inconsistent handling of multiple CMS signers: validation state, returned CodeDirectory hashes, and App Store policy decisions were not all associated with the same signer.

**This is a regression-audit hypothesis, not a claim that CVE-2023-41991 is present in iOS 27.** The current 27.x static-diff findings do not demonstrate a multi-signer flaw. In particular, the previously observed 27.0-to-27.2 changes concern certificate path-length handling and chain-builder iteration limits; they do not establish anything about signer binding.

## Historical reference: CVE-2023-41991

Apple's CVE record describes a certificate-validation issue that could let a malicious app bypass signature validation. Apple lists fixes in iOS/iPadOS 16.7 and macOS Ventura 13.6. Apple also reported awareness of possible active exploitation before iOS 16.7.

Public technical analyses describe the underlying CoreTrust behavior as a multi-signer CMS inconsistency. In simplified terms, different parts of the evaluation process could use information associated with different signers—for example, certificate trust decisions, CodeDirectory hashes returned to AMFI, and policy decisions such as the App Store fast path. Those mismatched associations could make a signature appear acceptable even though the code being validated was not authorized by the trusted signer.

The exact historical implementation details in this document are based on public secondary technical material; Apple's CVE entry itself gives the impact and fixed versions, not a full root-cause analysis.

## Candidate 2 research question

Does any iOS 27.x CoreTrust path still permit security-relevant values from one CMS signer to influence a decision or output attributed to another signer?

The audit should trace the data flow, not merely look for multiple signers or compare function names. Specifically:

1. How the CMS parser enumerates `SignerInfo` entries.
2. How each signer is matched to its certificate (issuer/serial or subject-key identifier).
3. Whether signature verification status is maintained independently for each signer.
4. Which signer certificate is passed to chain construction and trust evaluation.
5. Which signer's signed attributes and CodeDirectory-related values are parsed.
6. Which CodeDirectory hash(es) are returned to the caller.
7. How policy flags and special signing classifications are derived.
8. Whether hash-agility attributes are associated with the same verified signer and CodeDirectory.
9. What happens with duplicate, reordered, unsupported, invalid, or partially valid signer entries.

A candidate bug would require a demonstrable mismatch in the data flow and a caller that treats the mismatched outputs as authoritative. A parser accepting multiple signers, by itself, is not a vulnerability.

## Existing 27.x extraction context

The repository's current static comparison covers the iPhone14,5 CoreTrust image:

| iOS | Build | Existing extraction result |
|---|---|---|
| 27.0 | 24A437 | Baseline |
| 27.0.1 | 24A446 | CoreTrust `__text` identical to 27.0 |
| 27.2 | 24B119 | First observed changes in this comparison window |
| 27.2.1 | 24B156 | CoreTrust `__text` identical to 27.2 |
| 27.3 | 24C69 | Normalized functions reported identical to 27.2.1; layout/relocation differences |

The already documented 27.0-to-27.2 changes are:
- `basicConstraints.pathLenConstraint` is clamped to 15.
- The certificate-chain builder gains a 16-iteration limit and returns `0x8000b` at the limit.
- The constant/policy data gains OID `1.2.840.113635.100.8.7`.

These are separate findings. None is currently evidence of Candidate 2.

## Evidence required before calling this a vulnerability

Candidate 2 should only be promoted from hypothesis if the research produces all of the following:

- **Code evidence:** exact function addresses and disassembly showing how signer state, certificate identity, CodeDirectory hashes, and policy outputs flow through the 27.x implementation.
- **Mismatch evidence:** a concrete path where values from distinct signers can be mixed, or where an unverified signer can supply data used for an accepted result.
- **Caller evidence:** proof that the relevant caller (including AMFI-facing evaluation) consumes the mismatched output in a security-sensitive way.
- **Version evidence:** exact device/build or kernelcache build identifiers and a comparison against the patched historical behavior.
- **Reproducibility:** a controlled test result with exact input fixture hashes, OS build, return status, and observed outputs. A normal trust failure or a successful parser return alone is insufficient.
- **Scope confirmation:** determine whether the behavior exists in the kernel extension, a userland framework implementation, or both. Do not treat a userland result as proof about the kernel without verifying implementation equivalence for that build.

## Safe research and test plan

1. Locate the top-level CMS evaluation function and all routines it calls for signer enumeration, signer/certificate matching, signature verification, chain validation, CodeDirectory extraction, and policy-flag generation.
2. Produce annotated call graphs and data-flow notes for 27.0 and 27.2; include 27.3 if its extracted image is available.
3. Compare raw instructions as well as normalized disassembly. The existing normalization may hide immediate-constant changes.
4. Review the historical CVE behavior as a checklist, but do not assume the same bug exists.
5. Use locally generated, non-production test material and an isolated test environment for any later validation. Do not install test certificates into the system trust store, alter trust settings, or use production signing identities.
6. Keep parser acceptance, cryptographic signature validity, certificate-chain trust, policy classification, and caller behavior as separate observations.
7. Record negative results too. If each signer is independently verified and all returned hashes and policy flags are demonstrably bound to that verified signer, close this candidate for the tested builds.

## Current assessment

| Question | Status |
|---|---|
| Is multi-signer CMS relevant to the historical CVE? | Yes, according to public technical analyses |
| Is the historical issue described by Apple as a signature-validation bypass? | Yes |
| Is the historical issue fixed in iOS 16.7 / 17.0.1? | Apple lists iOS 16.7; the associated iOS 17 security update is 17.0.1 |
| Has a similar defect been identified in iOS 27.0–27.3? | **No** |
| Has a 27.x trust bypass been demonstrated? | **No** |
| Is Candidate 2 worth a focused static audit? | Yes |

**Conclusion:** Candidate 2 is a plausible high-impact audit direction because the historical failure mode is well established. At present it is only a hypothesis. Do not describe it as an iOS 27 CoreTrust bypass, regression, or exploitable vulnerability until the signer-to-output mismatch is actually found and reproduced.

## References

- [CVE-2023-41991 — CVE Program record](https://www.cve.org/CVERecord?id=CVE-2023-41991) — Apple's description and affected/fixed version information.
- [Apple security content for iOS 16.7](https://support.apple.com/en-us/HT213927) — Apple's security update entry.
- [Apple security content for iOS 17.0.1](https://support.apple.com/en-us/HT213926) — Apple's security update entry.
- [The Apple Wiki: CVE-2023-41991](https://theapplewiki.com/wiki/CVE-2023-41991) — secondary technical summary of the multiple-signer behavior.
- [AlfieCG24, The State of iOS Jailbreaking in 2025](https://github.com/alfiecg24/Presentations) — public presentation material discussing the historical CoreTrust multi-signer bug.


## Initial binary audit checkpoint (iOS 27.0 / 24A437)

The archived extraction artifact was retrieved and unpacked. It contains the raw `__TEXT_EXEC.__text` bytes and `LC_FUNCTION_STARTS` offsets for the iPhone14,5 27.0 image, so the next pass can be performed against the actual extracted binary rather than relying only on the earlier written summary.

### First CMS-path function

- Candidate top-level evaluation function begins at `__text + 0x3b5c` (function range `0x3b5c..0x3ea4`, 840 bytes).
- It accepts eight register arguments and allocates a 0x550-byte local frame.
- It calls the helper at `__text + 0x5a08` while preparing/parsing a DER structure, then later calls the helper at `__text + 0x5fdc`.
- It also calls `__text + 0x47a8` on a path that consumes parsed certificate / signature-related state.
- These call relationships make `0x3b5c` a useful starting point for the CMS evaluation data-flow audit, but they do not yet identify which argument or helper corresponds to a particular CMS signer.

### Helpers requiring semantic identification

- `__text + 0x5a08` is inside the function beginning at `0x59a4` (`0x59a4..0x5d3c`). The function initializes a certificate-like node with 0x130-byte records and linked-list fields, then iterates over records and links them into a list. This is consistent with certificate collection / chain preparation, but the exact structure and signer association still need confirmation.
- `__text + 0x5fdc` is inside the function beginning at `0x5ec4` (`0x5ec4..0x60b0`). The caller passes a value derived from a bitmask and buffers holding parsed attributes. This helper processes a type value of 0x1d in one branch and writes a result into a structure at offset 0xb0. Its attribute semantics and relationship to CodeDirectory hash agility remain unconfirmed.
- `__text + 0x47a8` is inside the function beginning at `0x4668` (`0x4668..0x47b0`). It accepts five non-null inputs, initializes a large temporary structure, parses a DER object, and invokes several subordinate helpers. Its precise role has not yet been established.

### What this establishes — and what it does not

This narrows the first audit targets to a concrete function and three helper regions in the 27.0 binary. No multi-signer loop, signer-to-certificate mismatch, unverified-signer acceptance, or CodeDirectory-hash mix-up has been demonstrated. The next static pass must identify the CMS ASN.1 fields and follow the same signer identity through verification, chain selection, and all output fields. Only then should controlled multi-signer fixtures be built.

The extraction artifact used for this checkpoint was created by workflow run 50597459937 on branch `main` (commit `aff37c369f9b4ea9d5d040b262b97b4b70dcbd1e`). It is an older archived artifact, so this checkpoint is specifically tied to its iOS 27.0 / 24A437 binary; the current branch should regenerate a fresh artifact before relying on comparisons for later builds.


## Second static pass (raw ARM64 disassembly, archived iOS 27.0 and 27.2)

The archived ZIP was unpacked and both `textexec___text.bin` sections were wrapped as temporary ARM64 Mach-O objects for disassembly with LLVM. This pass corrects an address-labeling ambiguity in the initial checkpoint: **`text+0x5fdc` is a call site, not the start of an attribute helper.** The instruction at that address branches to `text+0x59a4`.

### Confirmed call relationships

- `text+0x3b5c` is a top-level evaluation routine. It receives eight register arguments, allocates a 0x550-byte local frame, initializes a 0x4c0-byte work area, and calls the DER parser at `text+0x9564` with mode/type argument `4`.
- After parsing, `0x3b5c` performs certificate/list preparation through `0x9798`, invokes the chain builder at `0x97d8`, and later calls `0x9b38` with policy/type argument `0x0c`. A successful path then calls `0x8304` with three objects derived from the prepared chain and caller arguments.
- `text+0x59a4` is a shared record/list-construction routine called from multiple higher-level parsing paths. Its six incoming arguments are saved as x0..x5; it reads a count from the object at x4+0x20 and iterates entries in a 0x10-byte-stride array beginning at x4+0x28. It allocates/initializes 0x130-byte records, copies bounded spans into those records via `0x80f0`, and links records into a doubly linked list. This is consistent with building a structured collection, but this pass does **not** prove that each record is a CMS signer or establish its signer identity.
- The caller at `text+0x58cc` passes five stack-backed structures and an additional context pointer to `0x59a4`; it consumes the returned status and copies selected parsed fields into a caller-owned structure.
- The function beginning at `text+0x5d60` is a separate parser path. It prepares similarly sized work buffers and calls `0x59a4` at `0x5e74`; on success it copies selected parsed values into fields of its x19 object.
- The function beginning at `text+0x5ec4` also prepares temporary parse buffers and calls `0x59a4` at `0x5fdc`. After that call succeeds, it constructs a small policy-input structure and calls `0x9b38` with type `0x1d` at `0x6068`. If that evaluation fails, it clears the qword at `x19+0xb0`, retries the same type with null optional arguments, and returns through the error path. Thus type `0x1d` belongs to the subsequent policy/evaluation call, not to the record-list helper itself.

### What the second pass establishes

1. There are at least two distinct higher-level parsing paths that reuse the same record/list constructor (`0x59a4`), plus the top-level evaluation path at `0x3b5c`.
2. The `0x5ec4` path has an explicit parse-then-policy sequence: `0x59a4` first, then `0x9b38(type=0x1d)`. The output field at `x19+0xb0` is cleared when the first policy evaluation fails.
3. The top-level `0x3b5c` path independently performs DER parsing, chain construction, and a policy/evaluation call. This gives a concrete place to continue tracing the objects that reach chain validation and caller-visible outputs.
4. The same relevant function entry offsets and call-site relationships are present in the archived 27.2 binary. The known 27.0-to-27.2 changes documented in `FINDINGS.md` are in the path-length parser and chain-builder functions, not in these CMS parsing routines.

### Remaining gaps

- The exact ASN.1/CMS type represented by each x4+0x20 / x4+0x28 entry array has not been proven from this disassembly alone.
- No field has yet been tied conclusively to `SignerInfo`, signer-certificate matching, signature-verification status, or returned CodeDirectory hashes.
- The two paths' input objects and outputs have not yet been shown to share or diverge in signer identity.
- No unverified signer acceptance or cross-signer value flow has been found.

**Assessment after this pass:** the audit is narrower and the call-site semantics are clearer, but Candidate 2 remains unconfirmed. The most useful next static step is to identify the producer of the entry array consumed by `0x59a4` and trace the x19 output fields from `0x5d60` / `0x5ec4` into their callers, then connect those fields to the signer verification and CodeDirectory return path. Do not treat parser success or a policy helper invocation as proof of a trust bypass.

**Artifact provenance:** archived artifact ID `17354526290`, iPhone14,5 builds 27.0 (24A437) and 27.2 (24B119), extracted section files `textexec___text.bin`. This is a static audit only; no device execution or signature acceptance test was performed.


## Third static pass: caller-side record-array trace (iOS 27.0)

This pass used the archived raw `__TEXT_EXEC.__text` section and ARM64 disassembly. Function boundaries were checked against `LC_FUNCTION_STARTS`. The relevant call path is now more concrete, although its CMS semantic labels remain unproven.

### Producer-side structure and bounds

The function at `text+0x56b4` receives an output object in x0 and an input object in x1. It initializes a 0xc8-byte output record, copies scalar fields from the input, then reads:

- input pointer at `x1+0x20`;
- entry count at `x1+0x28`;
- entry records at 16-byte strides.

It rejects counts greater than four. For each entry it copies one 16-byte record into the output object's inline array beginning at `x0+0x28`, incrementing the output count at `x0+0x20`. Entries with either of the two loaded fields zero are skipped. The loop therefore creates a bounded, compacted list of at most four entries before the later conversion step.

The function then prepares temporary parse/result structures and calls `text+0x59a4` at `text+0x58cc`, passing the newly built object as x4. This confirms the x4 object consumed by `0x59a4` is not an arbitrary unbounded external list: in this caller it is a locally initialized structure whose entry count has already been capped at four.

### Record conversion and outputs

Inside `text+0x59a4`:

- it reads the entry count from `x4+0x20`;
- reads the compacted entry array from `x4+0x28`;
- for each entry, calculates a source span from the two 64-bit fields;
- allocates/initializes a 0x130-byte destination record;
- copies the bounded source span through helper `text+0x80f0`;
- links the destination record into a list;
- calls helper `text+0x12bc` after the entries have been converted.

This establishes a bounded entry-list-to-record-list transformation for this caller. It does not establish that the entries are CMS SignerInfo records, certificate references, or CodeDirectory hashes. The 16-byte entry shape and the 0x130-byte destination record are not sufficient to assign those semantics.

### Additional callers and their output fields

- Caller `text+0x5d60` prepares a similar work area and invokes `0x59a4` at `0x5e74`. On success it copies fields from its temporary result into offsets `x19+0x88`, `x19+0x90`, and `x19+0xa4`.
- Caller `text+0x5ec4` invokes `0x59a4` at `0x5fdc`. On success it derives a 3-bit value from `[x19+0x18]` and calls `0x9b38` with type `0x1d`. The helper's output is written to `x19+0xb0`; if the first call fails, that field is cleared and the helper is retried with null optional arguments.
- Caller `text+0x63fc` invokes `0x59a4` at `0x6598`, then checks a parsed type field equals 3 and validates a pair of length/offset values before returning two output pointers. This is consistent with another typed-object extraction path, but not enough to identify the object as signer data.

### Relation to the top-level evaluator

The top-level routine at `text+0x3b5c` has a separate direct path: it calls DER parser `0x9564` with mode 4, performs certificate/chain preparation through `0x9798`, calls the chain builder at `0x97d8`, then calls `0x9b38` with type `0x0c`. On success it calls `0x8304` with the selected record and caller-supplied objects. This is the clearest current path connecting parsed input to chain evaluation, but the current disassembly does not prove that the record list built by `0x59a4` is the signer list consumed by this top-level path.

### Cross-version check

The archived 27.0 and 27.2 text sections have the same relevant function starts and call-site layout for `0x56b4`, `0x59a4`, `0x5d60`, `0x5ec4`, and `0x63fc`. The repository's prior diff identifies only the path-length parser and chain-builder as changed functions in this comparison. No signer-binding-specific change has been identified in these paths.

### Assessment

The producer trace rules out one simplistic concern: the entry list passed by the `0x56b4` caller is explicitly capped at four and copied into a bounded local structure before conversion. That is not proof of safe signer binding; it only describes this one list-construction path. No evidence currently shows that one signer's certificate is used with another signer's signature result, CodeDirectory hash, or policy flags. Candidate 2 remains an audit hypothesis, not a demonstrated vulnerability.

**Next static target:** inspect the caller of `0x56b4` and the parser at `0x2768` to identify the 16-byte entry fields and their source ASN.1 tags. In parallel, trace `0x8304` and its caller-visible outputs to determine whether they carry signer-verification results or CodeDirectory material. Do not infer signer identity from structure size or function naming.

**Method note:** this pass is static disassembly of the archived 27.0 binary. No runtime invocation, signature acceptance, or trust-store modification was performed.


## Fourth static pass: parser wrapper and downstream extraction helper

### Parser wrapper at `text+0x2768`

The wrapper at `0x2768` forwards its primary input and mode argument into `0x2520`, supplying two stack-backed output slots. The caller at `0x55a4` prepares a small descriptor with a one-byte mode/flag field and fixed constant-backed parameters, then calls `0x2768`. The wrapper itself does not enumerate CMS signers or compare signer identities; it is a lower-level parsing/decoding layer.

This identifies the immediate producer path for the object later copied by `0x56b4`, but the exact ASN.1 schema and meaning of its 16-byte entries still require tracing `0x2520` and its tag-dispatch helpers. No CMS `SignerInfo` OID or signer identifier has been conclusively tied to this path.

### Downstream helper at `text+0x8304`

The helper at `0x8304` accepts a record pointer and two output pointers. It checks a field at record offset `+0x60`, constructs a bounded descriptor over the record's `+0x58..+0x68` region, and delegates to `0x8100`. On success it copies the two values returned by `0x8100` to the caller's output locations.

This is consistent with extracting a bounded byte span / parsed item from a record. The helper does not itself perform certificate-chain validation or cryptographic signature verification. The top-level evaluator's call to `0x8304` therefore appears to retrieve a parsed field from the selected record before returning it to its caller; the field's security meaning remains unresolved.

### Updated data-flow boundary

The static trace now establishes:
- a parser wrapper (`0x2768` → `0x2520`) feeding a caller that constructs a bounded entry list (`0x56b4`);
- a conversion routine (`0x59a4`) that turns those entries into linked 0x130-byte records;
- separate callers that copy selected record fields or pass parsed state into policy evaluation;
- a top-level evaluator (`0x3b5c`) that independently performs chain construction and policy evaluation, then extracts a parsed field through `0x8304`.

It still does **not** establish that these objects represent CMS signers, that multiple signers are evaluated independently, or that a CodeDirectory hash can be sourced from a different signer than the certificate used for trust. Candidate 2 remains unconfirmed.


## Fifth static pass: DER parser and typed-record dispatch (iOS 27.0, cross-check 27.2)

### Parser orchestration at text+0x2520

The function beginning at text+0x2520 is a substantial parsing routine, not a CMS signer loop. It saves its eight incoming arguments, initializes a large temporary parse/work area, and calls text+0x0b54 with the original input pointer/length and a descriptor describing the work area. The parser return code gates all subsequent processing.

After that parse succeeds, the routine checks optional caller-provided state, stores additional context and a mode value in its work structure, and calls text+0x12bc. It then returns either the parser/typed-decoder status or a value extracted from the resulting work area. The wrapper at 0x2768 supplies stack output slots and forwards into this routine.

### Helpers at text+0x0b54 and text+0x12bc

The helper at 0x0b54 performs bounded input parsing. Its code validates pointer-plus-length arithmetic, advances through encoded input using tag/length parsing helpers, checks resulting spans against the input boundary, and returns structured parse status. This supports identifying the 0x2520 path as an ASN.1/DER-style decoding path; it does not by itself identify a CMS schema or signer object.

The helper at 0x12bc consumes a parsed range held in the object at x0+0x28. It walks the range, repeatedly decodes tagged elements, validates nested spans and lengths, and populates fixed-size records in a caller-provided collection. Its records are 0xb0 bytes in this path. The implementation includes explicit tag/type branches and bounds checks, but the constants and downstream structure fields have not yet been mapped to CMS field names. It is therefore more accurate to call this a typed DER-record decoder than a CMS SignerInfo parser.

The producer at 0x56b4 still supplies a compacted array of at most four 16-byte entries to 0x59a4. The two qwords in each entry are used as source-span inputs during conversion, but this pass does not prove whether they encode offsets and lengths, pointers and lengths, or another pair of parser values. Do not label these entries as signer identifiers or SignerInfo records without mapping their producer tags.

### Output semantics at text+0x8304 / text+0x8100

The helper at 0x8304 checks a record field at +0x60, passes a bounded descriptor covering the record's +0x58..+0x68 storage to 0x8100, and copies the two returned qwords to its output pointers. The 0x8100 helper validates a sequence of encoded spans and returns a pair of values representing a bounded extracted region/result. In the top-level caller, 0x8304 is reached after chain construction and policy evaluation.

This is evidence of a parsed-field extraction step after evaluation, not evidence that the returned pair is a CodeDirectory hash or a signature-verification result. The semantic identity of the record field remains unknown.

### 27.0 versus 27.2 cross-check

The relevant function starts and broad control-flow shape are present at the same offsets in both archived text sections. The raw bytes are not identical: for example, the 0x2520 region contains a small number of changed instruction words and calls a helper at 0xb0e4 in 27.2 where 27.0 calls 0xb0d4; the 27.2 0x8308 entry also has different raw instruction encodings from the 27.0 0x8304 region. Some differences are consistent with relocated helper/indirect-call machinery, so raw byte inequality alone is not evidence of a semantic change. A dedicated instruction-level diff of the complete decoder and its callees is still required before asserting equivalence.

### Updated conclusion

This pass confirms that the path is a layered tagged-data parser followed by typed record construction and bounded field extraction. It does not yet map the four-entry compacted list to CMS SignerInfo, identify the ASN.1 tags as signer fields, or connect the extracted pair to CodeDirectory material. No cross-signer mismatch, acceptance of an unverified signer, or trust bypass has been demonstrated.

**Next target:** trace the producer at text+0x55a4 backwards through its tag/field extraction, map the constants passed into 0x12bc, and identify the exact fields copied into the records. Then follow those records into the top-level evaluator and caller outputs. Keep the CMS signer hypothesis separate from facts established by generic DER parsing.

**Method:** static ARM64 disassembly of the archived iPhone14,5 27.0 (24A437) and 27.2 (24B119) CoreTrust text sections only. No runtime testing, signature acceptance testing, or trust-store changes were performed.


## Sixth static pass: producer correction and ASN.1 tag constants

### Address correction: 0x55a4 is not the four-entry-list producer

The call-site review shows that the earlier “trace producer at 0x55a4” wording was imprecise. text+0x55a4 is a separate wrapper that initializes a parser descriptor on its stack and calls 0x2768 → 0x2520. It forwards its original x0/x1 input and passes x2/x3 onward as parser parameters; x4 is retained as descriptor context. Its descriptor includes constant-backed 16-byte and pointer fields plus mode/flag bytes. This is a parser-wrapper path, not the routine that copies the four-entry list.

The four-entry-list producer is text+0x5640 (called from at least the call sites around 0x5688 and 0x61e4). It stores the incoming x1/x2 pair, x3 scalar, and x4 byte into a compact stack descriptor, initializes two zero output fields, then calls text+0x56b4. That callee copies the descriptor’s entry array into the bounded inline list described in the third pass. This corrects the earlier address attribution without changing the established count cap.

### What the 0x5640 descriptor tells us

At 0x5640, the stack descriptor has:
- the original x1 and x2 values at offsets +0x08 and +0x10;
- x3 at +0x18;
- x4 as a byte at +0x1c;
- a constant-backed qword at +0x20;
- two zeroed qwords at +0x28 and +0x30.

The called routine 0x56b4 interprets the descriptor’s +0x20 as an entry-array pointer and +0x28 as its count. The producer itself does not populate a CMS signer identifier or a signer-verification result in those slots; it forwards a descriptor supplied by its caller and lets 0x56b4 compact the entries. The exact source of that descriptor’s entry pointer/count therefore lies one level further upstream, at the callers of 0x5640.

### ASN.1 tag-dispatch evidence in 0x12bc

The typed decoder at 0x12bc walks a bounded input range and calls lower-level tag/length helpers. The disassembly contains explicit expected-tag constants, including:
- 0x2000000000000010 for a constructed tag with low tag number 0x10 in the parser’s internal tag representation;
- 0x8000000000000000 and 0xa000000000000000 as additional tag-class/encoding masks used while searching or validating nested fields;
- a later dispatch on a parsed small integer value, with explicit cases for values 1 and 3.

These constants demonstrate typed tag dispatch and nested-field parsing, but they are not enough to name the schema. In particular, the internal tag representation is produced by helper routines and cannot safely be equated to raw DER tag octets without fully recovering that representation. The values 1 and 3 are parsed field/type values in this decoder, not proven CMS signer counts or SignerInfo identifiers.

### Implication for Candidate 2

We now have a more accurate producer chain:
1. 0x5640 receives a caller-supplied descriptor and calls 0x56b4.
2. 0x56b4 validates and compacts up to four 16-byte entries.
3. 0x59a4 converts the compacted entries into linked records.
4. 0x12bc performs typed parsing over a bounded encoded range and materializes fixed-size records.

The missing semantic link is still the upstream caller that supplies the descriptor to 0x5640, plus the schema definition represented by the tag constants. The next useful step is to inspect both callers of 0x5640 and the constant data they pass, then correlate the resulting fields with the top-level evaluator’s chain and output structures. Until that is done, the entries must not be called CMS signers.

**Assessment:** no signer-to-certificate mismatch, unverified signer acceptance, CodeDirectory cross-binding, or trust bypass has been found. The four-entry bound is a property of this particular collection path only.

**Method:** static ARM64 disassembly of the archived iPhone14,5 iOS 27.0 (24A437) CoreTrust text section. This pass did not execute CoreTrust or alter device trust state.


## Seventh static pass: correcting the bounded-list call-site interpretation

A closer register/stack-offset review found an important correction to the sixth-pass description. The call sites around 0x5688 and 0x61e4 call 0x56b4 directly; they are not calls to 0x5640. Also, both visible callers initialize the descriptor's entry-array pointer and count to zero before the call:

- In the 0x5640 wrapper, x1 is set to sp+0x08 before calling 0x56b4. The qword at x1+0x20 (sp+0x28) and the qword at x1+0x28 (sp+0x30) were both zeroed.
- In the second caller around 0x6154, x1 is set to sp before calling 0x56b4. The qwords at x1+0x20 and x1+0x28 were both zeroed.

Therefore, in these two observed call paths, 0x56b4 receives an empty entry array and does not exercise its four-entry copy loop. The four-entry cap remains a real bounds check in the callee, but the current call-site evidence does not show non-empty entries reaching it. The actual producer of a non-empty entry array, if any, remains unidentified. This also means the previous statement that these callers supply a populated entry pointer/count was incorrect and is superseded by this correction.

The disassembly search found direct BL call sites to 0x56b4 at 0x5688 and 0x61e4, and no direct BL call to 0x5640 in this text section. That does not rule out indirect or external entry into 0x5640, but such a path has not been established.

**Updated assessment:** the four-entry cap is a defensive property of 0x56b4, not evidence that this audit path processes multiple signers. The two observed call sites pass an empty list. No CMS signer interpretation, signer mismatch, or trust bypass is supported by this list path so far.


## Eighth static pass: top-level evaluator and chain/policy data flow

### Entry contract and parse boundary at text+0x3b5c

The evaluator at 0x3b5c receives eight arguments (x0-x7). It saves x0/x1 as the encoded input base and length, x2-x7 as policy/context/output parameters, and allocates a 0x550-byte frame. Before parsing, it checks the input range for unsigned addition overflow and wraparound. It then calls the DER parser at 0x9564 with mode 4, passing the input span and a zero-initialized parsed-state area at sp+0x88.

A parser error returns immediately. On success, the evaluator checks parser-produced state and enters certificate/record preparation. This confirms the evaluator is driven by a bounded encoded input span; it does not itself identify that span as a CMS SignerInfo.

### Record preparation at text+0x9798

The helper at 0x9798 initializes a list head and walks an existing linked record chain through each record's +0x110 link. For each record it clears the two link/state qwords at +0x120. The top-level caller then chooses either a parsed-record path or a chain-building path based on parser flags and optional context.

This is structural list preparation. It does not perform signature verification.

### Chain construction at text+0x97d8

The chain builder receives a starting record, a list-head/context pointer, and a mode flag. It initializes per-record link fields, then uses helper 0x66ac to compare record fields while searching existing records and candidate records. Candidate records are obtained through helper 0x972c or selected from the supplied list. When a match is found, the builder links the record into the chain using fields at +0x120 and updates the list tail. If no suitable record is found, it follows a fallback path through 0x99c4 / 0x9a80, which searches built-in candidate tables and may construct/select a fallback record.

The builder has explicit pointer-range checks around the fixed 0x130-byte record size. The chain is therefore a linked collection of typed 0x130-byte records, with matching driven by selected subfields (not raw whole-record equality). This supports describing it as certificate/record chain construction, but the exact identity of every compared field still requires decoding the record schema.

### Policy evaluation at text+0x9b38

After chain construction, the top-level evaluator builds a compact policy descriptor on its stack and calls 0x9b38 with policy identifier 0x0c. The second argument is selected as 4 or 7 depending on a flag bit. The third argument points to the chain/list context, the fourth to the policy descriptor, and the fifth is null in this call site.

The evaluator at 0x9b38 walks the linked records through the +0x120 next-link. It checks record bounds and state bytes at +0x108..+0x10a, validates selected record fields through 0x66ac, and uses per-record flag material at +0xf0. It accumulates/combines these flags and invokes 0x85f4 for a per-record policy operation. Additional helpers 0xa104 and 0xa21c handle policy/record state transitions. The routine contains distinct error exits for malformed relationships, policy failures, and invalid record state.

This is the strongest evidence so far that the top-level path separates (1) parsing, (2) record-chain construction, and (3) policy evaluation. It does not show, from this call path alone, which record supplied a CMS signer identity or which exact record field is the verified signature result. The policy routine's internal flag semantics and helper 0x85f4 remain the next semantic targets.

### Returned fields and post-policy extraction

On successful policy evaluation, the top-level caller invokes 0x8304 on the selected record only when both caller output pointers and a selected record are non-null. That helper extracts the bounded span described in the fifth pass and writes its two qwords to the caller's output pointers. Independently, the evaluator copies the selected record's qwords at +0xf8 and +0xf0 to optional caller outputs.

Consequently, the public-facing result from this path includes at least:
- an optional extracted bounded span from the selected record's +0x58..+0x68 field area; and
- two record-state/output qwords at +0xf0 and +0xf8.

The disassembly does not establish that these outputs are CodeDirectory hashes. The +0xf0 value is also read as policy/flag material by 0x9b38, so it should currently be treated as a record-state/flags qword, not a cryptographic digest.

### 27.2 cross-check and limits

In the 27.2 section, the top-level evaluator remains at 0x3b5c. The chain-builder entry has a small entry-layout shift: 0x97d8 is now a trap/padding location and the implementation begins at 0x97e0; the policy wrapper at 0x9b38 branches into the implementation beginning at 0x9b48. The 0x8304 location similarly contains a trap/padding word before the helper body begins at 0x830c. These shifts mean address-only comparisons must account for entry veneers/padding; comparing fixed byte windows without function-boundary normalization is unsafe.

This pass has not yet completed a full normalized instruction-level diff of 27.0 and 27.2 for the chain builder and policy evaluator. No claim of semantic equivalence is made.

### Updated assessment

The top-level route is now mapped as:

1. Validate the input pointer/length range.
2. Parse the encoded input with DER parser mode 4.
3. Prepare typed records and a linked-list head.
4. Build a chain by matching selected fields across 0x130-byte records.
5. Evaluate policy 0x0c over the resulting chain.
6. Return selected record-state qwords and, optionally, a bounded extracted field.

This is a concrete parser → record-chain → policy-evaluation pipeline. It is not yet a demonstrated CMS multi-signer binding flaw. The next high-value targets are 0x85f4, 0xa104, 0xa21c, and the record-field producer at 0x972c. Their semantics are needed to determine what the chain nodes represent, what the +0xf0 flags mean, and whether any signer/certificate identity can become detached from the policy result.

**Result:** no unverified-signer acceptance, cross-signer mismatch, CodeDirectory binding error, or trust bypass has been demonstrated. All findings remain static disassembly observations from the archived iPhone14,5 iOS 27.0 (24A437) and 27.2 (24B119) sections; no runtime verification or trust-store modification was performed.


## Ninth static pass: per-record policy helpers and chain lookup

### Helper at text+0x972c: record lookup, not signature verification

The helper at 0x972c walks a caller-supplied linked list through the record +0x110 link. For each candidate it first checks a nonzero field at +0xc0, validates the fixed record extent, then compares the candidate's +0xb8..+0xc8 field region with the caller-supplied comparison span using 0x66ac. It returns the matching record pointer or null.

This is a record lookup keyed by a bounded field comparison. It does not verify a signature and does not itself build a certificate chain. The chain builder at 0x97e0 calls it when a candidate record contains the relevant +0xb0 state/pointer field, then compares the returned candidate's +0x68..+0x78 region with the current record's corresponding region before linking it.

### Helper at text+0x85f4: delegated per-record policy operation

The 0x85f4 entry is a small wrapper/veneer; the implementation begins at 0x85fc. It receives the current record-derived values and a policy/context descriptor, initializes a bounded 0x40-byte scratch area, and calls 0x86bc to parse/recognize one of several tagged values in the supplied encoded span. Depending on the recognized form, it selects a constant-backed descriptor and a maximum output length (observed limits include 0x14, 0x20, 0x30, and 0x40 bytes), then calls a lower helper to produce/compare the resulting value. It then calls 0x83b8 with the caller's record/policy inputs.

The wrapper returns success/failure status to the policy walker. This is a structured per-record policy sub-operation over tagged data, not a direct cryptographic signature-verification primitive. The exact semantic names of the recognized tags and constants are not recovered in this pass.

### Helper at text+0xa104: set record-state bits from field matches

The routine at 0xa104 operates on a single record. It parses the bounded record field at +0x68..+0x78 through 0x8a60, then compares the parsed result against several constant-backed values using 0x66ac / 0x66fc. Each successful comparison ORs a distinct bit or bit-group into the record qword at +0xf0. The observed values include 0xf00, 0x800000000008, 0x400000000, 0x800000000, and 0x1000000000.

This establishes that +0xf0 is a bitfield of accumulated record classifications/policy state. It is not a single hash or signer-verification boolean. The exact meaning of each bit remains unresolved because the referenced constant data has not yet been mapped to its ASN.1/OID strings or policy labels.

### Helper at text+0xa21c: additional record classification from context

The routine at 0xa21c receives a context object and a record. It conditionally checks the context's +0x10/+0x11 state bytes, compares the record's +0x58..+0x68 bounded field against a table of constant-backed values, and ORs corresponding constant-backed masks into the record's +0xf0 bitfield. It also checks context flags at +0x08 and compares the record field against additional constant-backed values, setting further bits such as 0x1c00000000, 0x01000000, and 0x06400000 on matching paths.

The function also calls 0xa438 in one conditional path. That helper parses the record's +0x58..+0x68 field with 0x8100, then compares both returned values against context fields at +0x20 and +0x18. If both comparisons succeed, it ORs a context-supplied mask from context +0x08 into the record +0xf0 bitfield.

Taken together, 0xa104 and 0xa21c classify record fields and accumulate policy/context flags in +0xf0. They do not directly return a verified signer identity or signature result.

### Consequence for the top-level policy walker

The policy walker reads +0xf0, uses it in mask tests against the policy descriptor, and conditionally calls 0xa104 and 0xa21c before aggregating the resulting bits. It then passes the current record, neighboring/chain record, and bounded record subfields to 0x85f4 for a per-record policy operation.

This strengthens the current interpretation: the linked records are typed policy records with multiple parsed fields and a mutable classification bitfield. It does not establish that they are CMS SignerInfo records. The chain builder matches record subfields and the policy walker evaluates accumulated classifications and context constraints.

### Updated assessment and next target

The strongest supported model is now:
- +0x110: traversal link for the original record list;
- +0x120/+0x128: links used by the constructed evaluation chain;
- +0x58..+0x68 and +0x68..+0x78: bounded parsed fields used for classification/comparison;
- +0xb8..+0xc8 and +0xc0: fields used by the record lookup helper;
- +0xf0: accumulated classification/policy bitfield;
- +0x108..+0x10a: record state bytes consulted by policy evaluation.

The exact record schema and mapping from these fields to CMS objects remain unresolved. The next step is to map the constant-backed values used by 0xa104/0xa21c and the tagged alternatives recognized by 0x86bc to their underlying OIDs/DER tags, then trace the original record constructors that populate these offsets.

**Result:** this pass finds record classification and policy-state aggregation, not a cross-signer binding failure. No unverified signer acceptance, CodeDirectory mismatch, or trust bypass has been demonstrated. Static disassembly only; no runtime trust evaluation or trust-store modification.


## Tenth static pass: OID-table recovery and mapping limits

### OID byte table recovered from the 27.0 __TEXT.__const section

The 27.0 archive's __TEXT.__const bytes contain a contiguous DER OBJECT IDENTIFIER table beginning at section offset 0x7e80 (the table is preceded by alignment/fill bytes). Decoding the visible DER OID encodings yields, among others:

- 1.2.840.113635.100.6.1.15
- 1.2.840.113635.100.8.2
- 1.2.840.113635.100.8.4
- 1.2.840.113635.100.8.5
- 1.3.14.3.2.26 (SHA-1)
- 2.16.840.1.101.3.4.2.1 through .4 (SHA-256, SHA-384, SHA-512 and SHA-224 digest OID family)
- 1.2.840.113549.1.1.5, .11, and .12 (RSA-with-SHA1, RSA-with-SHA256, and RSA-with-SHA384)

The table also contains other algorithm identifiers. These are genuine DER OID byte encodings recovered from the section, not guessed names based on internal tag numbers.

### What can and cannot be tied to 0xa104 / 0xa21c

The 0xa104 routine compares the parsed record field against five constant-backed descriptors at offsets corresponding to 0x220, 0x230, 0x240, 0x250, and 0x260 from its data-constant page, then sets distinct masks in record +0xf0. The 0xa21c routine uses additional constant-backed descriptors and a table at a separate data-constant page. The recovered OID table is a plausible source for some certificate/algorithm identifiers used elsewhere in the parser, but the current section extraction does not provide a verified pointer-by-pointer relocation map connecting those comparison descriptors to particular OID byte strings.

Therefore this pass does **not** claim that any of the five 0xa104 comparisons correspond to the listed OIDs. The internal tag values and policy masks remain unnamed until the descriptor pointer targets and their backing bytes are mapped conclusively.

### Public format context

Apple documents that code-signing certificates use X.509, that certificate extensions carry optional facts, and that chain building follows issuer relationships until a trust anchor is reached. Apple also documents a dedicated Apple Code Signing certificate policy. This is useful context for interpreting why CoreTrust may compare certificate extension OIDs and policy-specific fields, but it does not identify the private meanings of these CoreTrust constants or establish a vulnerability. See Apple's TN3161 and the Security framework's standard certificate policy documentation.

### Updated assessment

This pass recovers a real OID/algorithm identifier table from the archived binary, but does not yet bind it to the record-classification masks. The record +0xf0 value remains a multi-bit classification/policy state. No individual bit has been assigned a semantic name, and no record has been proven to represent a CMS signer.

**Next target:** recover the missing __DATA_CONST bytes immediately preceding the extracted __DATA_CONST.__const range (or a relocation/symbol map for that region), resolve the five descriptor pointers used by 0xa104 and the table pointers used by 0xa21c, then compare the decoded values against the OID byte table. In parallel, trace the constructors that write the record fields at +0x58, +0x68, +0xb8, +0xc0, and +0xf0.

**Result:** no signer/certificate binding error, unverified-signer acceptance, CodeDirectory mismatch, or trust bypass has been demonstrated. Static binary inspection only; no runtime testing or trust-store modification.


## Eleventh static pass: resolving classification descriptors and correcting OID attribution

### Pointer arithmetic and descriptor layout

The archived 27.0 metadata places __DATA_CONST.__const at 0xfffffff007f53588 and __TEXT.__const at 0xfffffff0077635f0. The five descriptor addresses used by the routine at section offset 0xa104 resolve to __DATA_CONST.__const offsets 0x3698, 0x36a8, 0x36b8, 0x36c8, and 0x36d8. Each descriptor is a pair:
- a tagged/encoded pointer-like qword into __TEXT.__const; and
- a byte length qword.

The pointer encoding carries a 0x0020... high tag. Removing that tag and resolving the low address against the __TEXT.__const mapping yields the following byte spans:

| Descriptor offset | __TEXT.__const offset | Length | Bytes |
|---|---:|---:|---|
| 0x3698 | 0x3f0b | 7 | 02 de 87 1f b8 1e 5d |
| 0x36a8 | 0x3f12 | 7 | 6b c4 48 d9 74 68 61 |
| 0x36b8 | 0x3e9c | 9 | 3e cf 30 9f 73 fb 1e 23 47 |
| 0x36c8 | 0x3f19 | 11 | 8b 5f ad 6f 18 c3 0c af 31 f5 69 |
| 0x36d8 | 0x3e9c | 9 | 3e cf 30 9f 73 fb 1e 23 47 |

These are opaque binary byte strings, not DER OBJECT IDENTIFIER encodings: they do not begin with the DER OBJECT IDENTIFIER tag 0x06, and their lengths/contents are used as byte-span comparison inputs. The two descriptors at 0x36b8 and 0x36d8 intentionally point to the same nine-byte value.

The routine compares the record's parsed +0x68..+0x78 span against these descriptors using 0x75fc or 0x764c. The resulting match selects one of the fixed bit masks ORed into record +0xf0. Thus the mapping from each comparison to its bit is now concrete:
- descriptor 0x3698 match → mask 0x0000000000000f00;
- descriptor 0x36a8 match → mask 0x0000800000000008;
- descriptor 0x36b8 match → mask 0x0000000400000000;
- descriptor 0x36c8 match → mask 0x0000000800000000;
- descriptor 0x36d8 match → mask 0x0000001000000000.

This identifies the compared constants and associated masks, but not their semantic names. Do not label these masks as particular certificate extensions or OIDs without an external format/schema match.

### Context-dependent descriptors in the routine at section offset 0xa21c

The two direct constant comparisons in this routine resolve to __DATA_CONST.__const offsets 0x3708 and 0x3728:
- 0x3708 points to a nine-byte opaque value at __TEXT.__const offset 0x3eae: 8b c2 28 b4 30 de fb 8c 10.
- 0x3728 points to a nine-byte opaque value at __TEXT.__const offset 0x3eb7: 62 17 a9 c3 34 b1 84 5b a9.

The routine also iterates a 0x140-byte table beginning at __DATA_CONST.__const offset 0x3440. Its entries are encoded qwords in a different address/constant representation; this pass has not resolved those entries to human-readable strings or OIDs. When a comparison succeeds, the routine ORs a value loaded from a separate global mask location into record +0xf0. A second path uses the two direct descriptors above and sets the literal mask 0x1c00000000 or 0x01000000 according to the context state.

### Correction to the previous OID-table interpretation

The earlier pass correctly noted that the binary contains DER OID and algorithm-identifier material elsewhere, but it did not prove that the values compared by 0xa104 or 0xa21c were those OIDs. This pass now shows that the five 0xa104 descriptors and the two direct 0xa21c descriptors are opaque binary spans, not DER OID TLVs. Their association with certificate policy or extension semantics remains unproven. The previous text should therefore be read as a general OID-table observation only, not a mapping of those OIDs to the classification masks.

### Updated assessment and next target

We have resolved seven descriptor-to-byte-span mappings and five descriptor-to-mask outcomes, plus two additional context-dependent byte spans. This materially narrows the reverse-engineering problem: the next step is to identify the origin/meaning of these opaque byte strings and decode the 0x140-byte table at __DATA_CONST.__const+0x3440, including its encoded pointer representation and associated global mask data.

The current evidence still supports a typed record-classification pipeline, not a CMS signer mismatch. No unverified-signer acceptance, cross-signer binding error, CodeDirectory mismatch, or trust bypass has been demonstrated. Static binary analysis only; no runtime testing or trust-store modification.


## Twelfth static pass: 0x140-byte pointer table decoded; payload region absent

### Table structure at __DATA_CONST.__const+0x3440

The 0x140-byte region is exactly 40 little-endian 64-bit entries, not 40 inline strings or DER objects. In 27.0 all 40 entries have the encoded form 0x0010xxxxxxxxxxxx. Their low 32-bit address payloads resolve using the kernel collection address base to the range 0xfffffff007f4f688..0xfffffff007f52748. The first 18 entries mostly address 0x140-byte-spaced objects; later entries continue the same pattern with several jumps/reordered references. All 40 entries are unique.

The table's target addresses lie immediately before the extracted __DATA_CONST.__const section:
- 27.0 section begins at 0xfffffff007f53588; target range is 0x3f00 bytes below that section start.
- 27.2 section begins at 0xfffffff007f60b08; target range is likewise 0x3f00 bytes below that section start.

The archive contains only the named section files listed in meta.json. It does not contain the preceding __DATA_CONST region where these 40 pointer targets reside, nor a complete kernelcache image or relocation/symbol map for that region. Therefore the pointer targets can be resolved as addresses, but the pointed-to object contents cannot be read from this artifact. The 40-entry table is best described as a pointer/reference table into omitted neighboring kernel data, not as an OID/string table.

### 27.0 versus 27.2 comparison

The 40-entry table has the same relative target-offset pattern in 27.0 and 27.2. The whole target range is shifted by 0xd580 in the later build, matching the corresponding shift in the __DATA_CONST.__const section address. The 40 entries remain unique and the same sequence of relative offsets/deltas is preserved.

One 27.2 entry (index 22, table offset +0xb0) is stored as 0x0000000000f5e788 rather than carrying the 0x0010 high tag present on the other 39 entries. Its low address payload fits the same shifted target pattern. This is a representation difference worth retaining in the audit notes; without the consumer's exact pointer-decoding path and fixup metadata, do not infer that it is an invalid pointer or a security-relevant discrepancy.

### What this resolves

- The table is a 40-slot pointer table.
- Its entries point into a neighboring data region omitted from the section-only archive.
- The 27.0 and 27.2 tables preserve the same relative target ordering and spacing pattern, despite relocation.
- The table bytes themselves do not identify OIDs, extension names, policy labels, or the global masks loaded by 0xa21c.

### What remains unavailable

The exact object payloads at the 40 target addresses, the full 0x140-byte table consumer semantics, and the associated global mask data cannot be recovered from the current artifact because the required preceding kernel data region and relocation metadata are not included. The section archive is insufficient to reconstruct those bytes; no static conclusion should pretend otherwise.

**Next required artifact:** the full matching kernelcache (or a kernelcache extraction that includes the entire __DATA_CONST segment and chained-fixup/relocation metadata) for iPhone14,5 build 24A437, plus the corresponding 24B119 image for comparison. With those bytes, resolve the 40 target objects, inspect the table's consumers, and trace the global mask loads in 0xa21c. Do not substitute guessed values or treat the table as OIDs.

**Updated result:** this pass maps the pointer table's shape and targets but cannot name the referenced objects. No CMS signer association, signer/certificate binding flaw, unverified-signer acceptance, CodeDirectory mismatch, or trust bypass has been demonstrated. Static section analysis only; no runtime testing or trust-store modification.


## Thirteenth static pass: direct table xref and policy-consumer confirmation (27.0 artifact)

### Direct code reference

The full decoded 27.0 kernelcache permits the 40-entry table at `__DATA_CONST.__const + 0x3440` to be tied directly to the policy-classification helper at `__TEXT_EXEC.__text + 0xa21c` (VM address `0xfffffff0094ab16c`).

The helper computes the table address explicitly:

- `ADRP x23, 0xfffffff007f56000`
- `ADD x23, x23, #0x9c8`
- Result: `0xfffffff007f569c8`, exactly `__DATA_CONST.__const + 0x3440`.

It then loads each qword from the table and compares the current record's bounded field at `+0x58..+0x68` against the pointed-to entry using the helper at `__text + 0x75fc`. A match ORs a global mask into the record's `+0xf0` field.

This is a direct xref and consumer proof: the table participates in the same record-classification path as `0xa21c`; it is not merely adjacent data.

### Table pointer encoding and target pool

The top-level kernelcache `__DATA_CONST` segment has chained-fixup pointer format `DYLD_CHAINED_PTR_64_KERNEL_CACHE` (format value 8). The 40 qwords at the table location all decode as kernel-cache rebases with:

- cache level 0;
- `next = 2` (8-byte stepping for this pointer format);
- `isAuth = 0`;
- 40 unique target offsets.

The target offsets resolve to a contiguous pool of 40 objects, each spaced exactly `0x140` bytes apart. The table's ordering is not a simple ascending traversal of that pool. The pointer-format interpretation follows Apple's public chained-fixup structure and kernel fixup implementation; the exact base-pointer value is part of the kernel-collection runtime mapping, not a signer semantic. See the public `dyld_chained_ptr_64_kernel_cache_rebase` definition and `fixup_value()` implementation.

The target objects contain additional pointer-like/fixup-backed fields. Their complete schema and semantic labels are still unknown. Do not call them signer records, OID descriptors, or CodeDirectory records based on their layout alone.

### Two bounded passes over the 40-entry table

The helper does not process the table as one undifferentiated loop. It uses two adjacent count bytes in CoreTrust constant data:

- `0xfffffff00776b329` = `0x14` (20);
- `0xfffffff00776b32a` = `0x28` (40).

The first loop scans indices 0 through 19 when the context state at `+0x10` has bit 0 set. The second loop scans indices 20 through 39 when the context state bytes at `+0x10` and `+0x11` both have bit 0 set. Both loops use the same bounded-field comparison helper and the same global mask.

The mask is loaded from `0xfffffff007763648` and has the literal value:

```
0x0003d8e30653fff8
```

On a match, this value is ORed into the current record's `+0xf0` classification field. This establishes the table's operational effect: it adds a specific multi-bit classification mask to a policy record. The semantic names of those bits remain unknown.

### Caller and policy effect

The sole direct call site to `0xa21c` in this CoreTrust text is at `__text + 0x9cbc`, inside the function beginning at `__text + 0x9b38`. The caller passes its context object in `x0` and the current record in `x1`. The call is conditional on the current record being the selected record and its existing `+0xf0` field being zero. After the helper returns, the caller reloads `+0xf0` and intersects it with a policy mask held in `x26`; that result is then used by subsequent policy-walker logic.

Therefore the table is demonstrably part of policy classification and can affect the policy walker's mask evaluation. This still does not show that it identifies a CMS signer, verifies a signature, chooses a CodeDirectory hash, or authorizes a trust result.

### Comparison helper boundary

**Address correction from the fourteenth pass:** the helper called by `0xa21c` is `__text + 0x66ac`, not `__text + 0x75fc`. At `0x66ac`, CoreTrust compares the second qword of the two field descriptors (their lengths); if equal, it loads their first qwords and delegates to the authenticated stub at `__TEXT_EXEC.__auth_stubs + 0x1f0` (VM `0xfffffff0094ac004`). That stub resolves through the CoreTrust auth-GOT slot at `0xfffffff007f57960` to a kernel routine at `0xfffffff00a32f72c`. The earlier `0x75fc` label was an incorrect attribution and should not be used as the table comparison helper.

The target routine's exact semantic identity is not established by this pass. Consequently, this report describes the operation only as a delegated comparison; it does not label it `memcmp`, string equality, OID comparison, or certificate matching.

### Updated assessment

**Newly established:** the 40-entry table is directly consumed by `0xa21c`; it is traversed in two 20-entry passes; each match adds mask `0x0003d8e30653fff8` to record `+0xf0`; and the caller uses that classification in its policy-walker mask logic.

**Still not established:** the meaning of the 40 target objects, the semantics of the delegated comparison routine, any CMS SignerInfo association, signer-to-certificate binding, signature-verification state, CodeDirectory hash selection, or an accepted trust result derived from mismatched signer data.

**Conclusion:** this is a meaningful narrowing of Candidate 2's static data flow, not a demonstrated signer-confusion bug or CoreTrust bypass. The next task is to identify the 40 target objects' schema and the delegated comparison routine, then trace which parser constructors populate record `+0x58..+0x68` and which caller-visible security outputs depend on `+0xf0`.


## Fourteenth static pass: parser provenance of the policy comparison field (iOS 27.0)

### Confirmed record-construction path

The current decoded iOS 27.0 kernelcache was disassembled from the recovered `__TEXT_EXEC.__text` section. The record passed to the table classifier is constructed through this path:

```
0x59a4  record/list constructor
  -> 0x80f0  bounded-span conversion wrapper
    -> 0x7fd0  conversion and bounds-check wrapper
      -> 0x6918  structured-field parser
```

In `0x59a4`, each source entry is a 16-byte pair. The constructor validates the source pointer/length arithmetic, allocates a `0x130`-byte destination record, and calls `0x80f0` with the selected source span. `0x80f0` forwards that span to `0x7fd0`; `0x7fd0` calls `0x6918` with the destination record and source span.

### Producer of record +0x58..+0x68

In `0x6918`, the destination record base is held in `x21`. The routine parses several bounded subspans from the source and stores the resulting pointer/length-style descriptors at multiple record offsets, including `+0x10`, `+0x20`, `+0x48`, `+0x58`, `+0x68`, `+0x78`, `+0x88`, and `+0x98`.

For the field consumed by `0xa21c`:

- The parser obtains a candidate subspan from the source through the external parsing routine reached by the authenticated stub at `__TEXT_EXEC.__auth_stubs + 0x40` (call target `0xaf04`).
- It performs overflow and enclosing-span checks before committing the descriptor.
- It writes the resulting two-qword descriptor at `[x21 + 0x58]`.
- A subsequent parser call uses selector value `0x8000000000000001` against the assembled span before the parser returns successfully.

The code therefore establishes that `+0x58..+0x68` is parser-produced, bounded span metadata derived from the source object. The exact ASN.1 tag, CMS attribute, OID, or higher-level semantic represented by this span is **not yet identified**. The selector value passed to the external parser is recorded as a raw value; it is not assigned an ASN.1 meaning without the callee implementation.

### Reconciliation of the table comparison helper

The direct call at `0xa298` in `0xa21c` targets `0x66ac`. That helper compares the second qword of the two descriptors and, when equal, passes their first qwords to the authenticated stub at `0xb0b4` (`__auth_stubs + 0x1f0`). This confirms a length-first, delegated content comparison of the parser-produced descriptor against a table target. The target routine remains semantically unidentified, so this is not labeled as a specific library comparison primitive.

This corrects the earlier `0x75fc` helper attribution in this document. The `0x75fc` address is not the helper directly called by `0xa21c`.

### What this pass establishes

1. The `+0x58..+0x68` field is created by CoreTrust's structured-field parser at `0x6918`, reached through the record constructor path above.
2. The field is a bounded two-qword span descriptor extracted from a larger source span; it is not directly supplied as a prebuilt table classification value.
3. The 40-entry table classifier compares that parser-produced descriptor against its table targets, checking the descriptor length before delegating content comparison.
4. The parser's external callee and selector semantics remain unresolved. No CMS SignerInfo, certificate attribute, OID, CodeDirectory, signer identity, or trust-decision meaning has yet been proven for this particular field.

**Updated assessment:** Candidate 2 now has a concrete parser-to-classifier data-flow path. The next task is to identify the external parser routine behind `0xaf04` and the semantic schema of the 40 table targets, then trace which `+0xf0` bits are consumed by the final policy result. This remains static analysis; no trust bypass or signer-confusion defect has been demonstrated.


## Fifteenth static pass: resolve the DER parser stub and decode the 40-entry table (iOS 27.0)

### External parser stub resolution

The call target `0xaf04` is the CoreTrust authenticated stub at `__TEXT_EXEC.__auth_stubs + 0x40` (VM `0xfffffff0094abe54`). It loads the authenticated function pointer from `__DATA_CONST.__auth_got + 0x20` (VM `0xfffffff007f57888`). The raw slot value in the 27.0 kernelcache is `0x8011000003117c14`, which resolves to kernel VM address `0xfffffff00a117c14`.

That target is a small entry thunk:
- `hint #0x22`;
- `mov w3, #0`;
- an unconditional branch to the shared parser body at VM `0xfffffff00a117b5c`.

The shared body receives the source span in `x0`, selector/tag descriptor in `x1`, output descriptor in `x2`, and mode in `x3`. It parses a DER element, checks the parsed selector against the requested selector, and returns the extracted span through the output argument. CoreTrust's `0x6918` caller supplies selectors including `0x200000000010`, `0x200000000006`, and `0x8000000000000001`; the `0xaf04` thunk sets the fourth argument to zero. This identifies the indirect target as a generic DER element parser/selector path, not as a signer-verification routine. Its internal kernel implementation remains unnamed because the kernel image does not provide a usable symbol name in this extraction.

### The 40 targets are DER SubjectPublicKeyInfo values

The pointer table is at file offset `0x00f529c8` (`__DATA_CONST.__const + 0x3440`). Each chained pointer resolves to a small descriptor in the preceding `__DATA_CONST` region. Each descriptor has the shape:

```
struct DERItem {
    const uint8_t *data;
    uint64_t length;
};
```

The data pointer uses the kernelcache's text-relative pointer encoding; the pointed-to bytes are in CoreTrust's `__TEXT.__const` data. Parsing the 40 pointed-to blobs with OpenSSL's DER parser shows the standard SubjectPublicKeyInfo structure: an AlgorithmIdentifier sequence followed by a BIT STRING containing the public key. The entries are 40 distinct DER SPKI blobs; their SHA-256 hashes are listed below for reproducibility.

Algorithm distribution:
- 2 RSA-2048 SPKIs;
- 13 RSA-4096 SPKIs;
- 15 EC secp384r1 SPKIs;
- 2 EC secp521r1 SPKIs;
- 1 EC prime256v1 SPKI;
- 7 composite ML-DSA-87 / RSA-3072-PSS-SHA512 SPKIs.

Six composite entries use OID `1.3.6.1.5.5.7.6.52`, identified publicly as `id-MLDSA87-RSA3072-PSS-SHA512`. One uses `2.16.840.1.114027.80.9.1.15`, which Bouncy Castle also labels as the ML-DSA-87/RSA3072-PSS-SHA512 composite algorithm. The table therefore contains post-quantum composite public-key encodings as well as conventional RSA and EC keys. This is an algorithm-level identification; it does not identify the certificates, organizations, or policy names associated with each key.

### Connection back to the record field

The `0xa21c` classifier loads each pointer from the 40-entry table and passes it, together with the current record's `+0x58..+0x68` span descriptor, to `0x66ac`. That helper checks the two lengths first and, when equal, delegates the content comparison through the authenticated stub at `0xb0b4`. The table entries are now confirmed as DER SPKIs, not generic pointer arrays or function tables.

Because the compared record field is parser-produced from the certificate-like input record, the strongest current interpretation is that `+0x58..+0x68` is the certificate's DER SubjectPublicKeyInfo span. The exact field assignment in the higher-level certificate grammar should still be verified before treating that label as absolute. Operationally, the classifier is matching a parsed DER span against a static set of 40 known public keys and ORing the classification mask `0x0003d8e30653fff8` into record `+0xf0` on a match.

### Reproducible SPKI inventory

The table below gives each index, complete DER length, decoded algorithm/key type, and SHA-256 of the full DER SPKI bytes. All 40 fingerprints are distinct.

| Table index | DER length | Algorithm / key type | SHA-256 of complete DER SPKI |
|---:|---:|---|---|
| 0 | 294 | RSA 2048 | `eb4993efa9b089e593418aa893f8e93a7374d810e52fcbe01e7f1d7e92a6d024` |
| 1 | 550 | RSA 4096 | `674039e472561963c8cb00d21a97a90a18bb8a1c4c317ac67e382a652bb573c0` |
| 2 | 120 | EC secp384r1 | `9b219d0fbff36a5fb32090571906bceea68617c833a3f61b81e962a8e64db8af` |
| 3 | 158 | EC secp521r1 | `67bbaab94cb384b1589c5a04b6d793006181a86cad7e7054bc7e783fedce399a` |
| 4 | 3011 | Composite ML-DSA-87 / RSA-3072-PSS-SHA512 (OID 1.3.6.1.5.5.7.6.52) | `4f8fc5ec410e113d019b9e70610426e517d9cb4d8485aadeb856c0e501d130bd` |
| 5 | 120 | EC secp384r1 | `3e92fcc8623c1d81642d8b3ff61009ce0cca714ecb8847d49fca2b554ae6d59b` |
| 6 | 550 | RSA 4096 | `f00068c10f4e7a80a42929e35113674c680898ebb5c8dc5f4dd04a3a20d42897` |
| 7 | 3011 | Composite ML-DSA-87 / RSA-3072-PSS-SHA512 (OID 1.3.6.1.5.5.7.6.52) | `9b2371f0ebec2d150d7c0d8f7123597f24968c00422dee3a83afde7695613b30` |
| 8 | 120 | EC secp384r1 | `c9259d8f017a65879cd96a46d3583f2ebb1bd50ec6a2618544fb7c253f9bddc4` |
| 9 | 550 | RSA 4096 | `ca237772fc67ae36e5e897cf449ed53cc108a090f8fab5aba0b95ada4fc84dc1` |
| 10 | 3011 | Composite ML-DSA-87 / RSA-3072-PSS-SHA512 (OID 1.3.6.1.5.5.7.6.52) | `8a932c4686046e8d0fd9bc1122e4f438f309ab975828fc69fde266368062347f` |
| 11 | 120 | EC secp384r1 | `d9a2ffeb5ae82d0cba78d741e66ddb71186f5e916a7c830d7a17d52971c12569` |
| 12 | 120 | EC secp384r1 | `f4582b55081820b3764a8ff8871437266cb771871b86d1e3b8a77cd36a2858b6` |
| 13 | 550 | RSA 4096 | `00cbdf8952f78c73aeb7b563abcdce293545e6d9054f99a1ac0812cee762fe7b` |
| 14 | 3011 | Composite ML-DSA-87 / RSA-3072-PSS-SHA512 (OID 1.3.6.1.5.5.7.6.52) | `647b637065d92399a74ca92875e5fe03852b91a7dc74223d46fda7a2ec6416d9` |
| 15 | 550 | RSA 4096 | `b3f330a38ac776cfdaba0de8c3ed0c60c03efc41c2ece0d8ac651959b1d239b9` |
| 16 | 120 | EC secp384r1 | `87757315845d7c78531b84b13e1d5824ed054d58d663a8d20ae2f5703d8ae917` |
| 17 | 550 | RSA 4096 | `fc319a24e44b558f4cdfc75f7f7dac5fd9069cef3b436660f513492c0d67834e` |
| 18 | 550 | RSA 4096 | `68444b1a4b3dca31fe7419c59f29c250445461d304d459a8f32bbd3aa1351441` |
| 19 | 120 | EC secp384r1 | `028b9001a7f94c26fe7227203bf8770cfb0172ea97ee943c8b3ec6044a7c639a` |
| 20 | 294 | RSA 2048 | `a66b9884acfdf151b881a1a952f8b7cbb084979fb224d190f3f0115a0e05567c` |
| 21 | 120 | EC secp384r1 | `e36f245f5a1953f8693baf1225ffef8e0f4740c3d67d933ef5695453fd554565` |
| 22 | 120 | EC secp384r1 | `e06f6c56376516006c1b53bd827a3b8ea5cee0394d661d014e53755323ee12ef` |
| 23 | 91 | EC prime256v1 | `dc81eeba91124644d541b914a8dedc653f666d175c672af6f0648ec2c50e008e` |
| 24 | 158 | EC secp521r1 | `c3da7892eaa8a6f2b7c6fcac21d68c2c6c1dbc95076997488931af0986427f6e` |
| 25 | 120 | EC secp384r1 | `45495aff9d9261237b1974b62965000433dbd85520b014212d99bbef48a0b915` |
| 26 | 550 | RSA 4096 | `6180b8b3f9d304c6f6f79e9c251357c6b5e8fcdfb794980aa496cb0300488a5a` |
| 27 | 120 | EC secp384r1 | `57370069f89e1ecf43f99031c1882233d597921f731895fe5213e3bbcdcdd590` |
| 28 | 550 | RSA 4096 | `4de9593f692ee8a9d5365979a47120d2d669454f8e1a9400404ab8466043da33` |
| 29 | 120 | EC secp384r1 | `e5aacc1e1a76d6aad820aada233b11da30f83d49901434524bd72c4fa53ca976` |
| 30 | 120 | EC secp384r1 | `bf5dba5f9cd9e87b6f70d0270115991a5b3f99c7d848e538f4645725683b596f` |
| 31 | 550 | RSA 4096 | `248ad65a9b8177ebc937b6516d89bec568be66cca8acdcd8711e6599e2bfcccb` |
| 32 | 550 | RSA 4096 | `5492732d74c21b822011bd636d6031694d1f98bc14c80006a7dd9f2b5955cb72` |
| 33 | 120 | EC secp384r1 | `7d00042bd0b42887182548e3d49f0badf906724ca24a29624b2c130f3a27cbc0` |
| 34 | 550 | RSA 4096 | `a9f10c446ddc9be71d4e234e1844f3b88b6c2628bf9937881aff2a472045131e` |
| 35 | 550 | RSA 4096 | `dd000d4b2800fbca16e5aa9a17ab5cd999c44771489d024c0955c96d6db8b928` |
| 36 | 120 | EC secp384r1 | `090e5a6aec8fd819885318a3eb787079140c8ae295ca1149bd71743cec46761d` |
| 37 | 3014 | Composite ML-DSA-87 / RSA-3072-PSS-SHA512 (alternate OID 2.16.840.1.114027.80.9.1.15) | `e4f949084c5c54866cae0a9aeb69fa9880f249e9db118f445a00d6f6d581827a` |
| 38 | 3011 | Composite ML-DSA-87 / RSA-3072-PSS-SHA512 (OID 1.3.6.1.5.5.7.6.52) | `5a4fd90e0284d16f58ab7a72cef05dc9ce5ce79501821a1a98b7e0ce61a3c0d9` |
| 39 | 3011 | Composite ML-DSA-87 / RSA-3072-PSS-SHA512 (OID 1.3.6.1.5.5.7.6.52) | `26444a11d1d464149e8600c3a6b0a02cfa8f8d8e9ba729cd61c5ea878114ecc2` |

### Updated assessment

**Newly established:** the 40 table entries are 40 distinct DER SubjectPublicKeyInfo values; the set contains RSA, EC, and ML-DSA-87/RSA3072 composite keys; the indirect `0xaf04` call resolves through the authenticated GOT to a generic DER element parser thunk/body; and the record classifier compares its parser-produced span against this SPKI set before setting policy-classification bits.

**Still unestablished:** which named Apple/root/intermediate certificates own these keys; the exact semantic names of the `+0xf0` bits; whether the SPKI match controls trust acceptance or only a policy fast path/classification; and any signer-to-certificate mismatch or trust bypass.

**Conclusion:** Candidate 2 has moved from an opaque pointer-table hypothesis to a concrete static public-key classification path. The next pass should trace the source certificate grammar around `0x6918`, identify the semantic consumers of each `+0xf0` mask bit, and determine why the two 20-entry table halves are gated by different context-state bytes. This remains static analysis only; no runtime bypass has been demonstrated.

References for the composite algorithm OIDs:
- [IETF composite ML-DSA signatures draft, OID 1.3.6.1.5.5.7.6.52](https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-19)
- [Bouncy Castle OID mapping for 2.16.840.1.114027.80.9.1.15](https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/asn1/bc/BCObjectIdentifiers.java)


## Sixteenth static pass: trace the +0xf0 mask into policy evaluation (iOS 27.0)

This pass re-disassembles the CoreTrust `__TEXT_EXEC.__text` bytes from the current Terminus-decoded 27.0 kernelcache (section file offset `0x0249cf50`, VM base `0xfffffff0094a0f50`). It follows every in-function writer of the record field at `+0xf0` through the policy walker and separates what the instructions prove from what remains unknown.

### 1. The policy walker treats +0xf0 as a set of required classification bits

The walker begins at `__text + 0x9b38`.

- It initializes `x26 = -1` (`0xffffffffffffffff`) before walking the linked records.
- For each record, it loads the record's `+0xf0` qword and performs `x26 &= record->flags` at `0x9cc0..0x9cc4`.
- On the selected/root record, if `+0xf0` is still zero, it calls the 40-entry SPKI classifier at `0xa21c` (`0x9cbc`) and then includes the resulting field in the same intersection.
- After the walk, it loads the caller/context mask from `context + 8`. If `(context_mask & x26) == 0`, it returns error `0x90005` through `0xa020`.
- If the intersection is nonzero, the walker continues into the per-record policy operation at `0x85f4`; later records and structural checks can still fail.

This means `+0xf0` is not a simple boolean “trusted” flag. It is a 64-bit classification mask. The walker intersects the masks across the record chain and requires at least one bit in common with the caller's requested policy mask. A match in the 40-key table can therefore affect which policy classes remain eligible, but it does not alone return success or establish cryptographic signature validity.

### 2. Proven writers of +0xf0 and their exact masks

The relevant writers in this path are:

| Writer | Trigger | Bits ORed into record +0xf0 | What is established |
|---|---|---:|---|
| `0xa104` | One of five bounded descriptor comparisons succeeds | `0x0000000000000f00`, `0x0000800000000008`, `0x0000001000000000`, `0x0000000400000000`, or `0x0000000800000000` | Five distinct static descriptor classes; their semantic labels are not yet mapped |
| `0xa21c` | Parsed `+0x58..+0x68` span equals one of the 40 static DER SPKIs | `0x0003d8e30653fff8` | Public-key membership classification |
| `0xa2f4` | Context mask lacks bit 24 and the record span matches a static descriptor at `__TEXT.__const + 0x290` | `0x0000001c00000000` | A three-bit policy class, exact name unknown |
| `0xa338` | Context mask has bit 24 and the record span matches a static descriptor at `__TEXT.__const + 0x270` | `0x0000000001000000` | A separate policy class, exact name unknown |
| `0xa3c8` | Second SPKI table pass finds a match | `0x0003d8e30653fff8` | Same SPKI class mask as the first pass |
| `0xa410` | Both context state bytes are enabled and the record span matches a descriptor at `__TEXT.__const + 0x348` | `0x0000000006400000` | Additional two-bit policy class, exact name unknown |
| `0xa438` | Two record descriptors match context-provided descriptors | `context + 8` | ORs caller-supplied policy bits into the record |

The five masks from `0xa104` and the static descriptor masks above are literal instruction-level values. This pass does not assign names such as Apple-root, intermediate, production, or development to them: those labels require mapping the descriptor bytes and context construction to documented certificate/policy roles.

The SPKI mask `0x0003d8e30653fff8` has set bits at positions 3–17, 20, 22, 25, 26, 32, 33, 37–39, 43, 44, and 46–49. These are the positions contributed together by the SPKI match; the binary does not set a separate bit for each of the 40 keys.

### 3. Why the 40-entry SPKI table is split 20 + 20

The code at `0xa21c` contains two separate loops over the same 40-qword table at `__DATA_CONST.__const + 0x3440`:

- **First half, indices 0–19:** runs only when `context[0x10] & 1` is set. Its loop count is the byte constant `0x14` (20).
- **Second half, indices 20–39:** runs only when both `context[0x10] & 1` and `context[0x11] & 1` are set. It starts at table index `0x14` and uses the end-count constant `0x28` (40).

Both loops compare the same parser-produced record span at `+0x58..+0x68), use the same length-first helper `0x66ac`, and OR the exact same mask `0x0003d8e30653fff8` on a match. There is no separate output mask for the second half.

**What the split proves:** the first 20 keys are enabled by one context-state bit; the additional 20 keys require that bit plus a second context-state bit. The second half is therefore an additional gated set, not a separate classification result.

**What it does not prove:** the meaning of either state byte, why the second set is gated more strictly, or whether the sets correspond to separate certificate generations, signing programs, trust domains, or rollout stages. No such semantic labels are assigned in this pass. The next missing link is the producer/initializer of the context object passed as `x0` to `0xa21c` (and as `x3` to the `0x9b38` walker), followed by the source of its `+0x10` and `+0x11` bytes.

### 4. Updated interpretation and security assessment

The complete static flow now established for this path is:

```
certificate-like input
  -> DER field parser (0x6918)
  -> bounded SPKI-like span at record +0x58..+0x68
  -> compare against 40 static DER SPKIs (0xa21c)
  -> OR common classification mask into record +0xf0
  -> intersect +0xf0 masks across the record chain (0x9b38)
  -> intersect with caller policy mask (context + 8)
  -> continue per-record policy evaluation (0x85f4)
```

This is stronger than a table-only observation: the SPKI membership mask participates in a chain-wide policy-class intersection, and a zero intersection causes an explicit policy error. It is still **not** evidence of a trust bypass. No mismatch between signer identity and verified signature, no acceptance of an unverified signer, and no caller-visible CodeDirectory substitution has been demonstrated.

**Next static target:** trace construction and population of the policy context passed to `0x9b38`, specifically the origins and meanings of bytes `+0x10` and `+0x11` and the qword at `+8`. That is the shortest path to explaining the 20/20 gate and naming the policy bits without guessing.


## Seventeenth static pass: policy-context construction and source fields (iOS 27.0)

This pass follows the direct callers of `0x9b38` and the stack objects they pass as its context argument (`x3`). The result is a more precise description of the context layout and its producers. The byte fields are now traced to caller-owned input fields or explicit constants, but their Apple policy names are still not recoverable from this binary alone.

### 1. Context layout consumed by the policy walker

The `0x9b38` walker receives its context in `x20 = x3`. It reads:

- `context + 8`: 64-bit requested-policy mask. The walker intersects this with the chain-wide `+0xf0` classification intersection; a zero result returns `0x90005`.
- `context + 0x10`: state byte whose bit 0 enables the first 20 SPKI entries.
- `context + 0x11`: state byte whose bit 0 additionally enables the second 20 SPKI entries.
- Other context bytes are read by adjacent policy branches, including `+0x12`, `+0x13`, and `+0x14`; they are not needed to explain the SPKI split itself.

The two SPKI gates are therefore driven by fields in a caller-constructed policy context, not by properties embedded in the 40-entry table.

### 2. Primary evaluator caller: context is synthesized from an input object

The top-level evaluator at `0x3b5c` retains its third input argument in `x22` and fourth input argument in `x24). After parsing and chain construction, it builds a stack context at `sp` before calling `0x9b38` at `0x3df0` (policy type `0x0c`).

The relevant stores are:

- `context[0..7]` and `context[8..15]`: copied as a 16-byte vector from `[x24]`. Thus the policy mask at `context+8` is the qword at `x24+8`.
- `context[0x10]`: `([x24+0x10] & 1)`.
- `context[0x11]`: derived from the original third argument (`w2`, saved in `w22`) and the nullness of the sixth and seventh arguments (`x6`, `x7)). The condition is `w22` when either `x6` or `x7` is null; otherwise it is `1`. This is not a direct copy of `x24+0x11`.
- `context[0x12]`, `[0x13]`, and `[0x14]`: low bits copied from `x24+0x12`, `x24+0x13`, and `x24+0x14`, respectively.

This is important: in the primary evaluator, the second SPKI-set gate is a derived caller-mode/state value, not simply the next byte of the input object. The exact semantic role of the original `w2` and the optional `x6/x7` arguments still needs to be established from their public API/callers.

### 3. Other policy-context producers show multiple policy modes

The other direct `0x9b38` call sites construct related but not identical contexts:

- At `0x5100..0x5138`, a type-`0x1d` policy call initializes `context[0..15]` from a constant vector, sets `context[0x10]=1`, sets `context[0x11]` from the low byte of a caller-held `w21), and sets `context[0x14]=1`. This context's `+8` mask is therefore constant for that path.
- At `0x6020..0x606c`, another type-`0x1d` call initializes `context[0..15]` from a constant vector, sets `context[0x10]=1`, sets `context[0x11]=([x19+0x14] & 1)`, and sets `context[0x14]=1`. On policy failure it clears the output at `x19+0xb0` and retries with null context/optional arguments.
- The wrapper at `0x3eec` forwards a fixed context vector and caller-supplied `w4) as `context[0x11]`, while setting `context[0x10]=1) and `context[0x14]=1). This is a separate wrapper path, not the primary top-level context construction.

These call sites establish that `+0x10` and `+0x11` are explicit mode/state controls assembled by several higher-level paths. The same policy walker supports multiple context configurations; the two SPKI loops are conditional features of that shared evaluator.

### 4. What the 20 + 20 split now means—and what remains unknown

**Established from instructions:**

1. The first 20 SPKIs are considered whenever the context's `+0x10` low bit is set.
2. The second 20 SPKIs are considered only when both `+0x10` and `+0x11` low bits are set.
3. In the main type-`0x0c` evaluator, `+0x10) is sourced from the low bit of the caller's object at `x24+0x10`; `+0x11) is synthesized from the original `w2` and whether optional `x6/x7` arguments are null.
4. In two type-`0x1d` paths, `+0x10` is forced to 1 and `+0x11` is sourced from a caller value.
5. The same SPKI match sets the same `0x0003d8e30653fff8` mask in either half.

**Not established:** whether the two groups represent separate Apple signing generations, platform families, production/development roots, certificate rollouts, or another internal policy distinction. The current evidence does not justify assigning those names. Likewise, the caller's raw mode values and optional arguments have not yet been tied to a public API contract.

### 5. Security assessment and next trace

The 40-key classification is gated by caller policy context and contributes to a chain-wide mask intersection. That is a policy-selection mechanism, not a standalone trust decision. No signature-verification bypass, signer/certificate mismatch, or CodeDirectory substitution has been demonstrated.

The next useful step is to trace the wrappers and callers that supply the original third argument and optional sixth/seventh arguments to `0x3b5c`, and identify the source object passed in `x24`. This should reveal whether the additional SPKI group is enabled by a concrete policy mode or merely by a generic optional-argument condition.


## Eighteenth static pass: resolve evaluator argument provenance (iOS 27.0)

This pass revisits the `0x3b5c` evaluator's calling convention and traces its wrappers. It corrects an important register-lifetime ambiguity in the previous pass: the policy-config pointer used to populate the `0x9b38` context is **not** the evaluator's original `x3` argument. It is loaded from a stack-passed argument later in the function.

### 1. Correct source of the policy-config object

At evaluator entry (`0x3b5c`), the function saves the register arguments:
- `x2 -> x22`
- `x6 -> x23`
- `x7 -> x21`

It initially copies `x3` into `x24`, but that value is not the one used to construct the policy context. At `0x3d30`, the function executes `ldr x24, [x29, #0x20]`. Given the prologue's frame layout, this is the **11th argument** (the third 8-byte stack argument, at entry-SP + 0x10). The subsequent context loads at `0x3d4c`, `0x3d54`, and `0x3d68..0x3d84` therefore read from that stack argument.

The policy-config object's relevant layout is:
- bytes `+0x00..+0x0f`: copied as a 16-byte policy vector; its second qword becomes the `context+8` requested-policy mask;
- byte `+0x10`: low bit copied to `context+0x10`;
- bytes `+0x12`, `+0x13`, and `+0x14`: low bits copied to corresponding context bytes;
- qword `+0x20` and adjacent fields: used by later per-record policy handling, not by the SPKI table gate itself.

This corrects the previous shorthand that described the config object as the original `x3` input. The object is supplied as a stack argument by the wrapper.

### 2. How the wrappers supply the config object and optional arguments

The direct wrapper at `0x374`:
- forwards its first two register arguments;
- moves its incoming `x2` and `x3` to evaluator arguments `x4` and `x5`;
- sets evaluator `w2=0`, `w3=1`, `x6=0`, and `x7=0`;
- passes a static config object at `__TEXT.__const + 0x588` as stack argument 11 (the pointer is stored at the caller's `[sp+0x10]`).

The related wrapper at `0x3c0` also supplies the static config object at `__TEXT.__const + 0x588`, but creates stack-local output descriptors for the evaluator's earlier parsing/result path. It sets `w2=0`, `w3=1`, `x6=0`, and `x7=0`.

Other wrappers select different static config objects:
- the call path around `0x5b0..0x614` supplies `__TEXT.__const + 0x5c0` and uses `w2=0`, `w3=1`, `x6=x7=0`;
- the path around `0x658..0x6b4` also supplies `__TEXT.__const + 0x5c0`, but uses `w2=1`, `w3=1`, and forwards its incoming optional pointers in `x6/x7`;
- the path around `0x510` and `0x56c` uses a different configuration and passes `w2=1`, `w3=1`, with incoming optional values forwarded in `x6/x7`.

The wrapper at `0x3ea4` is another adapter: it moves its incoming `x3` and `x4` to `x4/x5`, installs a static callback descriptor at stack argument 11, sets `w3=1`, and clears `x6/x7`. Its incoming `w2` is retained.

### 3. Exact derivation of the second SPKI-set gate

At `0x3d38..0x3d64`, the evaluator:
1. tests whether saved `x23` (original `x6`) is zero;
2. if it is nonzero, tests whether saved `x21` (original `x7`) is zero;
3. uses `CSINC` to store `context[0x11] = w22` (original `w2`) if either optional pointer is null, otherwise stores `1`.

In compact form:

```c
context[0x11] = (!x6 || !x7) ? (uint8_t)w2 : 1;
```

This gives concrete wrapper behavior:
- wrappers passing `w2=0` and `x6=x7=0` disable the second 20-key set (`context[0x11]=0`);
- wrappers passing `w2=1` enable it even when both optional pointers are null;
- wrappers forwarding two non-null optional pointers enable it regardless of `w2`.

The first set remains controlled by `config[0x10] & 1`, which the evaluator copies into `context[0x10]`. The second set therefore reflects a combination of the static config object's feature bit and the wrapper's mode/optional-argument state.

### 4. What this says about the 20 + 20 split

The split is not simply a static distinction between two certificate generations: the evaluator can enable or disable the second half based on wrapper-selected mode and optional-argument state. The same 40-key table and same classification mask are used in both halves. The strongest defensible interpretation is that the second half is an additional policy-key set enabled only in certain evaluator modes.

The static config objects at `__TEXT.__const + 0x588` and `+0x5c0` are now identified as the source of the copied policy vector and its feature byte, but their human-readable policy names remain unknown. The next step is to decode those constant objects and map each wrapper to its exported/parent call path. That may reveal whether the modes correspond to a specific certificate-validation API or internal policy variant.

### 5. Security assessment

This is still policy-selection logic. It does not show that an unverified public key is accepted, that a CMS signer can be detached from its verified certificate, or that a CodeDirectory can be substituted. No bypass is demonstrated.


## Nineteenth static pass: decode the three evaluator configuration objects (iOS 27.0)

The previous pass located the configuration pointers in `__DATA_CONST.__const`. This pass resolves their actual addresses and compares their fields and referenced data. This is the most important result so far for determining when the 40-entry SPKI classifier is active.

### 1. Exact configuration object locations and leading fields

The three objects used by the wrappers are:

| Object | VM address | `__DATA_CONST.__const` offset |
|---|---:|---:|
| Config A | `0xfffffff007f53588` | `+0x0000` |
| Config B | `0xfffffff007f535c0` | `+0x0038` |
| Config C | `0xfffffff007f56b48` | `+0x35c0` |

The leading fields, interpreted as little-endian values, are:

| Field | Config A | Config B | Config C |
|---|---:|---:|---:|
| `+0x00` | `3` | `3` | `3` |
| `+0x08` | `0` | `0` | `0x400000` |
| `+0x10` low byte | `0` | `0` | `1` |
| `+0x14` low byte | `1` | `1` | `1` |

These bytes directly feed the policy context in the evaluator. In particular, the value at config `+0x08` becomes the requested-policy mask at context `+8`, and config `+0x10` controls whether the first 20 SPKI entries are examined.

### 2. Referenced data behind Config A and Config B

Config A and B have the same general pointer layout, but their `+0x18` pointer resolves to different three-entry descriptor arrays:

- Config A: `__DATA_CONST.__const + 0x3d28`
- Config B: `__DATA_CONST.__const + 0x3e88`

Each array contains three bounded byte spans. The first two are a 97-byte uncompressed P-384 EC point and a 120-byte DER SubjectPublicKeyInfo containing that same point; the third is a 20-byte digest. Config A and B contain different point/SPKI/digest values.

Their `+0x20` and `+0x28` pointers resolve to two eight-entry arrays of ASN.1 OID byte descriptors at `__DATA_CONST.__const + 0x2678` and `+0x2698`. The entries include EC algorithm/curve identifiers, SHA-512, the ML-DSA-87/RSA-3072-PSS composite OID family, and SHA-1-related identifiers. The `+0x30` pointer resolves to a shared OID byte table at `__TEXT.__const + 0x1f80`, containing common X.509 extension OIDs and Apple private OID bytes.

This identifies the referenced data structurally. It does **not** establish the human-readable name or intended trust role of either P-384 key record.

### 3. Config C is the SPKI-enabled, mask-constrained configuration

Config C differs materially:
- its requested-policy mask is exactly `0x400000`;
- its `+0x10` low bit is set, enabling the first 20 SPKI entries;
- its `+0x14` low bit is also set;
- its four data pointers at `+0x18`, `+0x20`, `+0x28`, and `+0x30` all resolve to the shared OID byte table at `__TEXT.__const + 0x1f80`.

The SPKI classifier's match path ORs `0x0003d8e30653fff8` into the record classification field. That mask **does contain bit `0x400000`**. The policy walker later intersects the chain-wide classification with the caller's requested mask. Therefore, for Config C, the SPKI match can supply the exact requested bit used by the policy-context intersection.

The evaluator wrapper at `0x3ea4` passes Config C as its stack configuration argument, sets `w3=1`, clears optional `x6/x7`, and forwards its incoming `w2`. Consequently:
- incoming `w2=0`: first 20 SPKI entries are enabled, second 20 disabled;
- incoming `w2=1`: both 20-entry groups are enabled.

No direct `bl 0x3ea4` callsite appears in the extracted CoreTrust text, so the caller/API path that supplies this wrapper's `w2` remains unresolved. It may be reached indirectly or from outside this extracted function body; that is not proven here.

### 4. Reinterpretation of the other wrappers

The common wrappers using Config A or Config B pass configurations whose `+0x08` mask is zero and whose `+0x10` byte is zero. For those paths:
- the SPKI loops are disabled at their first gate;
- the requested-mask intersection is skipped when the context mask is zero (the walker explicitly tests for a zero mask before enforcing the intersection).

This means the 40-entry table is not universally active in every CoreTrust evaluation. It is a conditional classifier used by at least one distinct configuration path, with Config C being the concrete SPKI-enabled configuration identified in this pass.

### 5. Security interpretation

This is stronger evidence that the SPKI table is part of an intentional, narrowly scoped policy mode: Config C requests bit `0x400000`, and a matching SPKI can contribute that bit to the chain classification. The other common configurations do not activate this classifier.

That is not itself a bug. The key unresolved questions are now more focused:
1. What exported or indirect caller reaches wrapper `0x3ea4`, and what controls its incoming `w2`?
2. Which certificate-chain records can be classified by this Config C path?
3. Can attacker-controlled certificate material cause the required bit to be set without satisfying the intended SPKI/policy constraints?

Until those are answered and a negative trust test can be made to pass unexpectedly, Candidate 2 remains an unconfirmed policy-path lead—not a demonstrated CoreTrust bypass.


## Twentieth static pass: trace references to the Config C adapter (iOS 27.0)

### 1. Adapter behavior verified from its complete instruction sequence

The adapter begins at CoreTrust text offset `0x3ea4`. Its body is:

- `0x3eb8`: copies incoming `x4` to evaluator argument `x5`;
- `0x3ebc`: copies incoming `x3` to evaluator argument `x4`;
- `0x3ec0`:  zeroes the first two stack argument slots;
- `0x3ec4..0x3ecc`: stores the Config C pointer (`__DATA_CONST.__const + 0x35c0`) as the third stack argument;
- `0x3ed0`: sets evaluator `w3=1`;
- `0x3ed4..0x3ed8`: sets evaluator `x6=x7=0`;
- `0x3edc`: calls the common evaluator at `0x3b5c`.

It leaves incoming `w2` unchanged. Since both optional pointers are zero, the evaluator's context construction reduces to `context[0x11] = (uint8_t)w2`. Thus the adapter's caller directly selects whether the second SPKI group is enabled.

### 2. Direct-reference search within the extracted CoreTrust text

A complete scan of the extracted `__TEXT_EXEC.__text` disassembly finds no direct `BL` or `BLR` call targeting `0x3ea4`. The adapter is therefore not reached by an ordinary direct branch from another function in this extracted text section.

The adapter starts with `BTI c`, which is consistent with an indirect-call entry, but BTI alone does not prove that it is registered as a callback or identify the caller. A raw scan of the extracted `__DATA_CONST` segment for a plain, unmodified 64-bit pointer to its VM address also finds no exact match. This is not a complete pointer-xref analysis: authenticated/chained pointers, other kernel segments, and references encoded through relocations or intermediate tables still need to be resolved.

### 3. What is now established

- Config C is a distinct policy configuration with requested mask `0x400000`.
- Its `+0x10` bit enables the first 20 SPKI entries.
- The Config C adapter forwards caller-controlled `w2` into the evaluator's second-group gate.
- The adapter clears both optional pointer arguments, so this path's second-group selection is exactly the low byte of `w2`.
- The direct caller and semantic contract for `w2` remain unknown.

### 4. Next xref work and security boundary

The next required step is a proper authenticated/chained-pointer and indirect-call reference search across the complete kernelcache, not just CoreTrust's executable text and a raw scan of the isolated `__DATA_CONST` segment. In parallel, the caller contract for `w2` must be recovered from any dispatch table or registration structure that points to this adapter.

Even if an untrusted caller can choose `w2`, that alone would not prove a bypass: the Config C path still requires a record's parsed SPKI span to match one of the fixed table entries, and the policy walker intersects the resulting chain classification with the requested `0x400000` bit. The unresolved security question is whether the adapter can be invoked in a context where that classification is treated as sufficient despite other required validation failing. No trust bypass is demonstrated.


## Twenty-first static pass: whole-kernelcache reference sweep for Config C adapter (iOS 27.0)

This pass extends the earlier local xref check from CoreTrust's extracted text and isolated `__DATA_CONST` section to the complete 64 MiB decompressed kernelcache artifact.

### Search target and coverage

- Config C adapter VM address: `0xfffffff0094a4df4` (`__TEXT_EXEC.__text + 0x3ea4`).
- Input: `kernelcache.decompressed`, 67,108,864 bytes, SHA-256 `742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385`.
- Segments considered: `__TEXT_EXEC` and `__TEXT_BOOT_EXEC` for executable instruction scans; the entire decompressed image for aligned and unaligned pointer-byte scans.

### Results

1. **Direct-call scan:** decoded every 4-byte-aligned instruction in both executable segments and evaluated each ARM64 `BL` immediate target. No direct `BL` targeting `0xfffffff0094a4df4` was found anywhere in those executable segments.
2. **ADRP page-reference scan:** decoded every `ADRP` in both executable segments and checked whether its computed page target was the adapter's page (`0xfffffff0094a4000`). No such instruction was found.
3. **Raw pointer scan:** searched the complete decompressed image for the adapter address as a 64-bit value, including low-56-, low-48-, low-40-, and low-36-bit masked comparisons at 8-byte alignment. No match was found.
4. **Byte scan:** searched the complete image for the exact little-endian 64-bit adapter address and its low 32-bit word. Neither occurred.

### Interpretation and limits

The negative result is now broader than the earlier CoreTrust-only scan: there is no ordinary direct `BL` call, no executable `ADRP` page reference, and no unmodified raw pointer occurrence to this exact adapter address in the decompressed kernelcache.

This still does **not** rule out an indirect caller. The scan does not decode every possible chained-fixup/authenticated-pointer representation, does not model pointers synthesized through arithmetic or loaded from external runtime state, and does not prove the absence of a dispatch path whose target is selected through a generic function pointer. A chained-pointer format may encode a target as an image-relative offset rather than as the final VM address, so a correct fixup walk remains a separate task; the absence of raw address bytes is not evidence that such a fixup does not exist.

No caller has been identified, and the semantic contract or trust boundary of incoming `w2` remains unresolved. In particular, the current evidence does not establish that an attacker can reach this adapter or choose `w2`. The fixed-SPKI comparison and `0x400000` policy intersection remain in force on the observed Config C path. **No CoreTrust bypass is demonstrated.**

### Next discriminating step

Decode the kernelcache's actual chained-fixup metadata and pointer formats, if present in this artifact, then resolve candidate function-pointer slots against the adapter's image-relative target. If no applicable fixup metadata exists, continue with the prelink/kext registration structures and indirect-call sites, keeping the conclusion bounded to the formats and segments actually examined.


## Twenty-second static pass: decode kernelcache chained fixups (iOS 27.0)

This pass resolves the specific gap left open by the whole-image raw-pointer scan: the decompressed kernelcache does contain an `LC_DYLD_CHAINED_FIXUPS` load command, and its pointer chains can be decoded.

### Fixup metadata

- Mach-O file type: `MH_FILESET` (`filetype = 0x0c`), arm64e.
- `LC_DYLD_CHAINED_FIXUPS` command at header offset `0x170`.
- Fixup blob: file offset `0x03ffc000`, size `0x4b8`.
- Chained-fixups header: version 0, starts-in-image offset `0x1c`, imports count 0.
- The populated starts records use pointer format 8 (`DYLD_CHAINED_PTR_64_KERNEL_CACHE`) and 16 KiB pages.
- The active pointer-bearing segments in this blob are segment index 2 (`__DATA_CONST`) and segment index 7 (`__DATA`). The segment-index-3 starts record has no active page starts.

### Decoding and search result

The starts-in-image page-start arrays were walked, including multi-start/overflow entries. Each format-8 chain was followed using its encoded `next` stride; the 30-bit target field was interpreted as an offset from the kernelcache base `0xfffffff007000000`. The scan decoded **513,304 chained pointer slots** (430,507 authenticated) across the active segments.

No chained pointer resolves to the Config C adapter at `0xfffffff0094a4df4`. No decoded target falls within 0x1000 bytes of that address. The closest distinct decoded target is `0xfffffff0094a5e7c`, 0x1088 bytes above the adapter; it appears in repeated slots and is not the adapter address.

### Updated conclusion

The prior raw-pointer scan was not sufficient to rule out authenticated/chained references. This pass now covers the kernelcache's actual format-8 chained-fixup metadata as well, and finds no pointer slot targeting the adapter. Combined with the earlier whole-executable `BL` and `ADRP` scans, there is currently no static reference from an ordinary direct call, a scanned ADRP page materialization, or a decoded chained pointer to `0x3ea4`.

This still cannot prove that the adapter is unreachable: a function pointer could be synthesized at runtime, obtained through a mechanism outside these fixup chains, or selected through a generic dispatch mechanism. The adapter's `BTI c` entry instruction remains consistent with indirect-call use but does not identify a caller. The input `w2` contract and trust boundary therefore remain unknown.

**Security status is unchanged:** no evidence shows attacker reachability, attacker control of `w2`, or a trust-decision bypass. Config C still performs a fixed-table SPKI comparison and the policy walker still intersects the resulting classification with requested bit `0x400000`. This is an unresolved call-path question, not a demonstrated vulnerability.


## Twenty-third static pass: CoreTrust indirect-call and registration metadata audit (iOS 27.0)

This pass examines the extracted CoreTrust executable's indirect branch instructions, its authenticated import stubs, and the kernelcache's extension/symbol metadata for a registration clue.

### 1. CoreTrust executable indirect branches

A full instruction scan of the 44,740-byte CoreTrust `__TEXT_EXEC.__text` disassembly found **no `BLR` or `BR` instructions**. The adapter at `0x3ea4` begins with `BTI c`, but no indirect branch site inside this CoreTrust text section identifies it as a target.

This is a bounded negative result: it covers the extracted CoreTrust executable text only. It does not cover indirect branches in other kernel components that may call into CoreTrust.

### 2. Authenticated import stubs are a separate mechanism

CoreTrust has a 544-byte `__TEXT_EXEC.__auth_stubs` section containing 34 compact stubs. The stubs load authenticated import pointers from `__DATA_CONST.__auth_got` and branch through them using an authenticated branch instruction. These are imported-function call veneers; they do not provide a reference to the Config C adapter, which is an internal CoreTrust function at `__text+0x3ea4`.

The presence of authenticated import stubs explains why some external calls do not appear as ordinary `BLR` instructions in the CoreTrust body: call sites can use direct `BL` to a local veneer, with the veneer performing the authenticated indirect branch. It does not explain how the adapter itself is entered.

### 3. Kernel extension and symbol metadata

The decompressed kernelcache's `__PRELINK_INFO` XML contains the CoreTrust kext record:
- bundle identifier: `com.apple.kext.CoreTrust`;
- executable path: `/System/Library/Extensions/CoreTrust.kext`;
- executable name: `CoreTrust`;
- declared dependencies include `com.apple.kec.corecrypto`, `com.apple.kpi.libkern`, and `com.apple.kpi.private`.

The kernelcache's `__LINKEDIT` symbol-name data contains the external symbol string `_coretrust_interface_register`. This is a useful lead toward the kernel's CoreTrust interface-registration API, but the string occurrence alone does not reveal its address, call sites, argument contract, or any relationship to adapter `0x3ea4`. It must not be treated as proof that the adapter is registered through this symbol.

The CoreTrust `__DATA.__data` region also contains kmod metadata and pointers associated with the extension image. No field in that small region has yet been identified as a callback slot for `0x3ea4`.

### 4. Current interpretation

The new evidence narrows the likely route:
- CoreTrust's own executable text has no indirect branch instruction that calls the adapter.
- Its authenticated stubs service imported functions, not the adapter.
- The kernelcache exposes a CoreTrust interface-registration symbol, but its implementation and consumers have not yet been tied to the Config C wrapper.

The most productive next step is to resolve `_coretrust_interface_register` from the kernel's symbol metadata and trace its implementation and callers, then inspect the interface structure it registers for function pointers into CoreTrust. Until that is done, the caller and trust boundary for `w2` remain unknown.

**Security conclusion:** no attacker-controlled path to the adapter and no trust bypass have been demonstrated. Config C's fixed-SPKI match and requested-policy intersection remain part of the observed path.


## Twenty-fourth static pass: resolve the CoreTrust registration API contract (iOS 27.0 artifact)

This pass follows the _coretrust_interface_register symbol-name lead into the public XNU interface definition and implementation, then compares that contract with the extracted CoreTrust adapter.

### 1. Public XNU interface contract

The public XNU libkern/libkern/coretrust/coretrust.h defines coretrust_t as a seven-entry function-pointer table:

| Offset on arm64 | Callback |
|---:|---|
| +0x00 | CTEvaluateAMFICodeSignatureCMS |
| +0x08 | CTEvaluateAMFICodeSignatureCMSPubKey |
| +0x10 | CTEvaluateProvisioningProfile |
| +0x18 | CTParseKey |
| +0x20 | CTParseAmfiCMS |
| +0x28 | CTVerifyAmfiCMS |
| +0x30 | CTVerifyAmfiCertificateChain |

The table is therefore 0x38 bytes when built for arm64. The header declares a registration function taking a const coretrust_t pointer. Its documented purpose is to register the CoreTrust kext interface for use by the kernel proper. The header says registration may occur only once and must happen before late-const is applied to kernel memory.

### 2. Registration implementation in the public XNU source

The matching public XNU implementation in libkern/coretrust/coretrust.c is short:

- the global coretrust interface pointer is initialized to NULL;
- coretrust_interface_register(ct) checks whether coretrust is already non-null;
- if already set, it panics with “coretrust interface already set”;
- otherwise it stores the supplied ct pointer in the global.

The published implementation does not individually validate the seven callback fields. This is consistent with a trusted, boot-time kernel-extension registration boundary, not a general-purpose user-controlled registration interface. This source is used as an interface-contract reference; it is not claimed to be an exact source match for the iOS 27.0 kernel binary.

### 3. What the iOS 27.0 kernelcache itself confirms

- The decompressed kernelcache __LINKEDIT symbol-name region contains the exact string _coretrust_interface_register at file offset 0x3f7056d.
- The top-level kernelcache has no ordinary LC_SYMTAB or LC_DYSYMTAB command, and the string occurrence is in a compact symbol-name region. Its file offset is not a function address.
- The CoreTrust prelink record identifies com.apple.kext.CoreTrust and lists com.apple.kpi.libkern as a dependency, consistent with use of the kernel libkern interface.
- These facts establish that the registration symbol is part of the kernelcache's symbol metadata and that CoreTrust depends on libkern. They do not yet resolve the symbol to a 27.0 VM address or identify the call instruction in CoreTrust.

### 4. Does Config C adapter match one of the seven callbacks?

The adapter at __text+0x3ea4 accepts five arguments and forwards them into the common evaluator, with a fixed evaluator mode and Config C. The public interface has two five-argument callback types:

- CTEvaluateProvisioningProfile;
- CTVerifyAmfiCertificateChain.

Argument count alone cannot distinguish these. The adapter's policy configuration and evaluator behavior make certificate-chain verification a plausible semantic match, but that remains an inference until the registered table is located or the adapter is tied to a named callback through a verified caller/table reference. It would be incorrect to label __text+0x3ea4 as either callback based only on its arity.

### 5. Caller and trust-boundary status

The source-level registration API clarifies the intended architecture: the kernel stores a pointer to a CoreTrust-supplied callback table, and kernel consumers call through that interface. However, this pass has not yet found the table address in the 27.0 binary, tied any of its seven entries to __text+0x3ea4, or resolved the 27.0 registration callsite. The compact __LINKEDIT symbol-name encoding remains unresolved, so the symbol string cannot be used as an address.

The incoming w2 value to the Config C adapter therefore remains unexplained. We still do not know whether it corresponds to a public callback argument, a kernel-internal mode, or a wrapper-specific selector.

### 6. Security assessment and next binary step

This registration API is designed for a one-time kernel-extension interface handoff. The public implementation's single-registration guard does not, by itself, demonstrate an exploitable weakness: no untrusted caller, attacker-controlled callback table, or way to replace the registered interface has been found.

The next discriminating binary task is to identify the CoreTrust callback table and its initializer/registration call path in the 27.0 kernelcache, then compare all seven table entries against the extracted CoreTrust function starts. Until the table or callsite is recovered, the relationship between the Config C adapter and the registered interface remains unproven.

**Conclusion:** the registration architecture is now understood from the public XNU contract, but the 27.0 binary caller/table mapping is still open. No attacker reachability, w2 control by untrusted input, or CoreTrust trust bypass has been demonstrated.

### References

- XNU coretrust.h — public interface and seven callback types: https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libkern/libkern/coretrust/coretrust.h
- XNU coretrust.c — one-time registration implementation: https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libkern/coretrust/coretrust.c
- XNU kmod.h — kernel-extension start/stop interface definitions: https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/mach/kmod.h


## Twenty-fifth static pass: recover the seven-entry CoreTrust callback table and registration path (iOS 27.0)

This pass resolves the registration/table question in the actual iOS 27.0 kernelcache. It also corrects a 0x4000 base-address error in the earlier chained-pointer decoding.

### 1. Chained-pointer base correction

The kernelcache root Mach-O maps its __TEXT segment at VM address 0xfffffff007004000. For DYLD_CHAINED_PTR_64_KERNEL_CACHE entries in this artifact, use that image base when adding the 30-bit target field. The earlier pass used the page-aligned value 0xfffffff007000000, shifting every decoded target 0x4000 too low.

The corrected base is independently consistent with two strong binary matches:

- The seven chained pointers at the CoreTrust interface object resolve exactly to seven CoreTrust LC_FUNCTION_STARTS entries, each beginning with BTI c and PACIBSP.
- The authenticated import used by the CoreTrust initializer resolves exactly to the kernel routine that checks/stores the registered CoreTrust interface pointer and contains the “coretrust interface already set” panic path.

The earlier pass's decoded target addresses and its claim that no chained target fell within 0x1000 of the Config C adapter are withdrawn. The scan count remains 513,304 decoded chained-pointer slots, including 430,507 authenticated slots; the target addresses must be interpreted using the corrected base.

### 2. CoreTrust interface object located

The CoreTrust image contains a 0x38-byte table at:

- VM address: 0xfffffff007f56e20
- Section: CoreTrust __DATA_CONST.__const
- Offset within that section: 0x3878
- Layout: seven consecutive 64-bit function pointers, at offsets 0x00 through 0x30

All seven slots are authenticated chained pointers. With the corrected kernelcache base, they resolve as follows:

| coretrust_t offset | Public callback field | CoreTrust __text offset | Resolved VM address | Signature arity |
|---:|---|---:|---|---:|
| +0x00 | CTEvaluateAMFICodeSignatureCMS | +0x5290 | 0xfffffff0094a61e0 | 12 |
| +0x08 | CTEvaluateAMFICodeSignatureCMSPubKey | +0x52d8 | 0xfffffff0094a6228 | 10 |
| +0x10 | CTEvaluateProvisioningProfile | +0x55a4 | 0xfffffff0094a64f4 | 5 |
| +0x18 | CTParseKey | +0x3884 | 0xfffffff0094a47d4 | 4 |
| +0x20 | CTParseAmfiCMS | +0x614c | 0xfffffff0094a709c | 10 |
| +0x28 | CTVerifyAmfiCMS | +0x628c | 0xfffffff0094a71dc | 8 |
| +0x30 | CTVerifyAmfiCertificateChain | +0x6358 | 0xfffffff0094a72a8 | 5 |

The table order matches the seven fields in the public XNU coretrust_t definition. The decoded destinations are all recorded function starts in the extracted CoreTrust __TEXT_EXEC.__text section. Their entry instructions and register/stack argument use agree with the callback signatures in coretrust.h. This is a direct binary mapping, not an inference based only on function arity.

### 3. CoreTrust registration callsite recovered

The CoreTrust initialization routine begins at __text+0x4ed8. At __text+0x4f00 and +0x4f04 it constructs x0 as the address 0xfffffff007f56e20, the seven-entry table above. At __text+0x4f08 it calls the authenticated import stub at __text+0xb0a4.

That stub is entry 30 in __TEXT_EXEC.__auth_stubs (section offset +0x1e0). It loads its authenticated target from the CoreTrust __DATA_CONST.__auth_got slot at VM address 0xfffffff007f57958. The raw chained pointer is 0x80110000038c5754. Applying the corrected base 0xfffffff007004000 resolves it to:

0xfffffff00a8c9754

This is the kernel's CoreTrust registration routine in the kernel __TEXT_EXEC region.

### 4. Registration implementation independently confirmed

The routine at 0xfffffff00a8c9754 begins with BTI c and performs the expected one-time registration operation:

1. Load the global CoreTrust interface pointer from 0xfffffff007c1f3d0.
2. If it is already non-null, take the panic path.
3. Otherwise store the incoming x0 table pointer at 0xfffffff007c1f3d0.
4. Return.

The panic path references the kernelcache string “coretrust interface already set @%s:%d” and the source filename coretrust.c. This matches the public XNU implementation in libkern/coretrust/coretrust.c, which checks whether the global coretrust pointer is already set, panics if so, and otherwise stores the supplied table pointer.

Together, the callsite, the authenticated import target, the global-pointer store, and the seven-entry object establish the actual iOS 27.0 registration path.

### 5. Config C adapter is not one of the registered callbacks

The adapter at CoreTrust __text+0x3ea4 is a function start, but it is not any of the seven entries in the registered coretrust_t table. The registered five-argument callbacks are instead:

- CTEvaluateProvisioningProfile at __text+0x55a4;
- CTVerifyAmfiCertificateChain at __text+0x6358.

Therefore, the earlier suggestion that the __text+0x3ea4 adapter might itself be one of those two public callbacks is superseded. Its exact role and incoming w2 contract remain unresolved.

With the corrected pointer base:

- no decoded chained pointer targets __text+0x3ea4;
- no direct BL in the kernel __TEXT_EXEC or __TEXT_BOOT_EXEC executable segments targets the adapter;
- no ADRP instruction in those executable segments materializes the adapter's page;
- the nearest decoded chained-pointer target is 0xfffffff0094a47d4, which is the registered CTParseKey callback, 0x620 bytes before the adapter. This is not a reference to the adapter.

A page-looking ADRP instruction pattern was also found in the non-sectioned __PRELINK_TEXT region, but the surrounding bytes do not form a coherent executable instruction sequence; it is treated as a data false positive, not as a caller.

These bounded negative results do not prove the adapter is unreachable. A runtime-generated pointer or a dispatch mechanism outside the examined static references remains possible. The important correction is that the adapter is not part of the seven-entry public CoreTrust interface table.

### 6. Updated security assessment

The binary registration architecture is now confirmed:

- CoreTrust supplies a fixed seven-entry authenticated callback table.
- The kernel accepts that table through a one-time registration function.
- The kernel stores the pointer in a global and panics on a second registration.
- The registered callback functions are now mapped to their public interface names and signatures.

No attacker-controlled registration path, callback-table replacement, control of the Config C adapter's w2 argument, or trust-decision bypass has been demonstrated. The adapter remains a separate unresolved internal entrypoint, not a confirmed public callback.

**Conclusion:** the CoreTrust callback table and its registration call are recovered from the iOS 27.0 binary. The earlier chained-pointer base error is corrected here. Candidate 2 remains an audit hypothesis; this pass does not demonstrate a vulnerability.

### References

- XNU coretrust.h — callback typedefs, coretrust_t field order, and registration declaration: https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libkern/libkern/coretrust/coretrust.h
- XNU coretrust.c — global pointer, one-time registration check, panic, and store: https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libkern/coretrust/coretrust.c
- dyld fixup-chains.h — DYLD_CHAINED_PTR_64_KERNEL_CACHE pointer layout: https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/fixup-chains.h


## Twenty-sixth static pass: exhaustive kernel xrefs for the CoreTrust interface and Config C adapter (iOS 27.0)

This pass re-opened the current `terminus-kernelcache-decoded` artifact (decoded SHA-256 `742714192f267bf7fbfe3de8c5437b534d7f305bf87c8b77c4d1ad9dd7446385`) and re-parsed the root Mach-O segment commands directly before scanning references. This matters because the segment metadata previously transcribed in the working notes had a 0x4000 file-offset error: the root Mach-O records `__TEXT_EXEC` at VM `0xfffffff008148000`, file offset `0x01144000`, size `0x02904000`. Use those header values for any future raw-kernelcache address-to-file-offset conversion.

### 1. Direct users of the registered CoreTrust global

The registered interface pointer is at `0xfffffff007c1f3d0`, in the root `__DATA_CONST` segment (segment-relative offset `0x6f3d0`). The corrected full-segment scan found only two code locations that directly load or store this exact global:

| VM address | Instruction | Meaning |
|---|---|---|
| `0xfffffff00a8c975c` | `LDR x9, [x8, #0x3d0]` | Registration routine checks whether the global is already populated. |
| `0xfffffff00a8c9764` | `STR x0, [x8, #0x3d0]` | Registration routine stores the incoming seven-entry interface pointer. |
| `0xfffffff00a740494` | `LDR x8, [x8, #0x3d0]` | Separate kernel routine checks whether the interface pointer is non-null. |

The registration routine begins at `0xfffffff00a8c9754`. Its relevant sequence is `BTI c`, `ADRP` to the global's page, load of the global, conditional branch if already set, store of incoming `x0`, and return. This independently matches the recovered CoreTrust initializer's authenticated import target.

The only other direct consumer is the routine beginning at `0xfffffff00a740480`. It loads the global at `0xfffffff00a740494` and branches away if it is null. On the non-null path, the loaded register is overwritten before any field is read from the pointed-to table. The routine does not load any of the seven callback slots and contains no indirect branch through the loaded pointer. Its observed use is therefore an availability/presence check, not a CoreTrust callback dispatch.

The scan tracked direct `ADRP` references to the global page and subsequent immediate `ADD`, `LDR`, and `STR` operations. No additional exact access to offset `+0x3d0` was found in the kernel `__TEXT_EXEC` segment. No `ADRP` reference to that page was found in `__PRELINK_TEXT` or `__TEXT_BOOT_EXEC`.

### 2. A separate adjacent indirect hook is present, but is not linked to the adapter

The same `__DATA_CONST` page contains separate slots at `0xfffffff007c1f3d8` and `0xfffffff007c1f3e0`. A neighboring routine beginning at `0xfffffff00a8c9798`:

1. checks and stores an incoming pointer at `+0x3d8`;
2. loads a function pointer from `+0x3e0`;
3. if non-null, invokes it with an authenticated `BRAA` instruction.

The on-disk values at `+0x3d8` and `+0x3e0` are both zero. The static code-reference scan found the load/store pair for `+0x3d8` and the load of `+0x3e0`, but no static store that populates `+0x3e0`. This is a separate adjacent hook, not a field of the seven-entry `coretrust_t` table at `0xfffffff007f56e20`. No static evidence ties its optional callback to CoreTrust's Config C adapter. Its runtime population, if any, remains an independent unresolved question; it must not be presented as the adapter's dispatch path without further evidence.

### 3. Recheck of references to the Config C adapter

The adapter remains at CoreTrust `__text+0x3ea4`, VM `0xfffffff0094a4df4`.

Across the executable kernel regions examined:

- no direct `BL` targets the adapter;
- no `ADRP` in `__TEXT_EXEC` or `__TEXT_BOOT_EXEC` materializes the adapter's page;
- one page-looking `ADRP` pattern in `__PRELINK_TEXT` at `0xfffffff00758b460` remains a data false positive: its surrounding bytes do not form a coherent executable instruction sequence;
- the recovered seven-entry authenticated `coretrust_t` table contains no adapter pointer;
- the prior corrected chained-fixup scan found no decoded pointer targeting the adapter.

The adapter's `BTI c` entry instruction only makes it a valid indirect-branch landing point; it does not identify a caller. The seven registered callback functions remain the functions listed in the twenty-fifth pass, and neither of the registered five-argument callbacks is the adapter.

### 4. Milestone disposition

**Static dispatch-path audit: completed with a negative result.** No static kernel-to-adapter dispatch path was identified in the iOS 27.0 artifact. The registered CoreTrust global has one registration writer and one observed non-null check; that check does not invoke the table. The adjacent `+0x3e0` authenticated hook is a separate, currently unconnected runtime-dispatch lead.

This does **not** prove the adapter is unreachable. A callback pointer synthesized or populated at runtime, a dispatch path through a different alias, or a caller outside the examined static references remains possible. The adapter's incoming `w2` trust boundary is still unresolved. No attacker-controlled reachability, unexpected trust acceptance, or CoreTrust bypass has been demonstrated.

The next distinct task is to trace the writer/population path for the adjacent `+0x3e0` hook and determine whether it can ever reference CoreTrust text, while independently tracing the source of `w2` at any proven adapter caller. Until one of those paths is demonstrated, Candidate 2 remains an audit hypothesis.


## Twenty-seventh static pass: trace the neighboring hook slots and the optional authenticated callback (iOS 27.0)

This pass re-scanned the decoded 27.0 kernelcache using the root Mach-O segment mapping from `analysis.json` and disassembled the registration cluster around `0xfffffff00a8c9754`. It was prompted by additional page references that were not covered by the previous narrow `+0x3d0` / `+0x3e0` summary.

### 1. Exact access map for the adjacent data slots

The six qwords at `0xfffffff007c1f3d0` through `0xfffffff007c1f3f8` are all zero in the on-disk `__DATA_CONST` image. The code patterns show several distinct registration/storage slots, not one seven-entry CoreTrust table:

| Slot | Static writer / reader | Observed behavior |
|---|---|---|
| `+0x3d0` | writer at `0xfffffff00a8c9754`; read at `0xfffffff00a740480` | One-time CoreTrust interface registration and a separate non-null check. |
| `+0x3d8` | writer at `0xfffffff00a8c9798` | Stores an incoming pointer if the slot is empty. |
| `+0x3e0` | read at `0xfffffff00a8c9798` | Optional authenticated callback; if non-null, called using `BRAA x16, x17` immediately after the `+0x3d8` registration attempt. |
| `+0x3e8` | writer at `0xfffffff00a8c97f0`; readers at `0xfffffff00a73ef64` and `0xfffffff00a73f304` | Separate stored pointer consumed by two other kernel routines. |
| `+0x3f0` | writer at `0xfffffff00a8c9834`; reader at `0xfffffff00a7412d4` | Separate stored pointer; reader loads a callback field at offset `+0xf8` and conditionally invokes it with `BLRAA`. |
| `+0x3f8` | writer at `0xfffffff00a8c9894` | Another independent one-time pointer slot. |

The additional `+0x3e8` and `+0x3f0` accesses are real and are now recorded. They do not read or write the CoreTrust interface at `+0x3d0`, and their existence does not establish that the `+0x3e0` callback is related to CoreTrust. Treat the neighboring slots as distinct globals until a data-flow or source-level relationship is established.

### 2. The `+0x3e0` callback has no static population path in this artifact

The routine at `0xfffffff00a8c9798` performs this sequence:

1. Load `+0x3d8`; if already non-null, take the duplicate-registration error path.
2. Store incoming `x0` into `+0x3d8`.
3. Load the independent function pointer at `+0x3e0`.
4. If it is non-null, call it with authenticated `BRAA`; otherwise return.

The full executable-segment reference scan found the `+0x3e0` load at `0xfffffff00a8c97b0`, but no `STR`/pair-store population of that exact slot through a direct `ADRP` base or an `ADRP`-derived `ADD` alias. The on-disk qword at `+0x3e0` is zero. No exact raw 64-bit literal for the slot address, its page address, or the Config C adapter address was found in the decoded kernelcache.

By contrast, the neighboring `+0x3e8`, `+0x3f0`, and `+0x3f8` slots each have explicit one-time setter routines. The absence of a corresponding setter for `+0x3e0` is therefore meaningful: this artifact contains a conditional call site, but no static initialization/population path for its target.

This is a bounded static conclusion. It does not rule out an out-of-band runtime write, a patch applied before the callback site executes, or an alias not represented by the scanned direct/ADRP-derived references. It also does not identify the intended semantic owner of the `+0x3e0` slot.

### 3. No connection from the optional hook to Config C

The `+0x3e0` callback's only observed call site is the authenticated `BRAA` in the `+0x3d8` registration routine. There is no statically initialized callback target to resolve, and no static reference ties the slot to CoreTrust text or to Config C adapter VM `0xfffffff0094a4df4`.

The adapter remains absent from:
- the seven authenticated CoreTrust callback-table entries;
- direct kernel `BL` targets;
- scanned kernel `ADRP`-derived references;
- the `+0x3e0` slot's on-disk contents (zero);
- exact raw 64-bit literal references found in the decoded artifact.

Consequently, this neighboring callback does not supply the missing adapter dispatch path.

### 4. The `w2` trust-boundary subtask

No caller of Config C adapter `0xfffffff0094a4df4` has been established. The adapter's `BTI c` instruction is only a valid indirect-branch landing instruction; it does not identify a call site. With no proven caller, there is no defensible source value or trust provenance to assign to incoming `w2`. The earlier evaluator analysis remains valid: the adapter forwards `w2` into the context byte controlling the second SPKI group, but whether an untrusted input can select that value remains unknown.

### 5. Milestone disposition

**Adjacent-hook population audit: completed with a negative static result.** The optional `+0x3e0` callback has one authenticated call site, zero on-disk contents, and no static writer/population path identified in the examined iOS 27.0 kernelcache. The neighboring `+0x3e8`, `+0x3f0`, and `+0x3f8` slots have their own setter/consumer patterns and are not evidence of a CoreTrust adapter dispatch.

**Adapter caller / `w2` provenance: unresolved because no caller has been identified.** The combined dispatch milestone is therefore closed as a negative static audit, not as proof of runtime unreachability.

No attacker-controlled reachability, unexpected trust acceptance, or CoreTrust bypass has been demonstrated. Candidate 2 remains an audit hypothesis, and the next useful evidence must come from a runtime write/registration trace or a separately established indirect caller—not from the mere presence of the `BRAA` instruction.
