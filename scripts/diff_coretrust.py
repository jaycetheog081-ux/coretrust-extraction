#!/usr/bin/env python3
"""Diff two CoreTrust extractions produced by fetch_coretrust.py.

Compares section hashes first (fast, exact). If text differs, disassembles it
with capstone and reports changed functions using the LC_FUNCTION_STARTS table
from meta.json.
"""
import argparse
import difflib
import json
import os
import re
import sys

NUM = re.compile(r"0x[0-9a-fA-F]+|-?\b\d+\b")


def load_extract(path):
    meta = json.load(open(os.path.join(path, "meta.json")))
    meta["_dir"] = path
    return meta


def read_section(meta, name):
    ent = meta["sections"].get(name)
    if not ent:
        return None
    return open(os.path.join(meta["_dir"], ent["file"]), "rb").read()


def norm(text):
    return NUM.sub("#", text)


def disas_functions(meta, text):
    try:
        import capstone
    except ImportError:
        return None, "capstone not installed"
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = False
    starts = sorted(set(meta["functions"]))
    text_size = len(text)
    out = {}
    for i, s in enumerate(starts):
        e = starts[i + 1] if i + 1 < len(starts) else text_size
        ins = []
        for x in md.disasm(text[s:e], s):
            ins.append((x.address, x.mnemonic, x.op_str))
        out[s] = ins
    return out, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--out")
    ap.add_argument("--show-disasm", action="store_true")
    args = ap.parse_args()
    A = load_extract(args.a)
    B = load_extract(args.b)
    lines = []
    lines.append(f"CoreTrust diff: {A['device']} {A['version']} ({A['build']}) vs "
                 f"{B['version']} ({B['build']})")
    lines.append("")
    lines.append("Sections:")
    changed_sections = []
    for name in sorted(set(A["sections"]) | set(B["sections"])):
        sa = A["sections"].get(name, {}).get("sha256")
        sb = B["sections"].get(name, {}).get("sha256")
        za = A["sections"].get(name, {}).get("size")
        zb = B["sections"].get(name, {}).get("size")
        status = "same" if sa == sb else "CHANGED"
        if sa != sb:
            changed_sections.append(name)
        lines.append(f"  {name:28} {status:8} size {za} -> {zb} sha {str(sa)[:16]} -> {str(sb)[:16]}")
    lines.append("")
    ta = read_section(A, "__TEXT_EXEC.__text")
    tb = read_section(B, "__TEXT_EXEC.__text")
    if ta == tb:
        lines.append("__TEXT_EXEC.__text is byte-identical.")
        report = "\n".join(lines) + "\n"
        print(report, end="")
        if args.out:
            open(args.out, "w").write(report)
        return
    da, erra = disas_functions(A, ta)
    db, errb = disas_functions(B, tb)
    if erra or errb:
        lines.append(f"text differs; disassembly skipped ({erra or errb}).")
        lines.append(f"raw differing bytes: {sum(x != y for x, y in zip(ta, tb))}")
        report = "\n".join(lines) + "\n"
        print(report, end="")
        if args.out:
            open(args.out, "w").write(report)
        return
    # Pair functions by index (the function table order is stable for these builds).
    starts_a = sorted(da)
    starts_b = sorted(db)
    lines.append(f"Function table: {len(starts_a)} -> {len(starts_b)}")
    changed = []
    for idx in range(max(len(starts_a), len(starts_b))):
        if idx >= len(starts_a) or idx >= len(starts_b):
            changed.append(idx)
            continue
        ia = da[starts_a[idx]]
        ib = db[starts_b[idx]]
        na = [(m, norm(op)) for _, m, op in ia]
        nb = [(m, norm(op)) for _, m, op in ib]
        if na != nb:
            changed.append(idx)
    lines.append(f"Changed functions: {len(changed)}")
    for idx in changed:
        if idx >= len(starts_a) or idx >= len(starts_b):
            lines.append(f"  [function #{idx} missing on one side]")
            continue
        sa, sb = starts_a[idx], starts_b[idx]
        ia, ib = da[sa], db[sb]
        na = [m + (" " + norm(op) if op else "") for _, m, op in ia]
        nb = [m + (" " + norm(op) if op else "") for _, m, op in ib]
        lines.append(f"  #{idx} text+{sa:#x} ({len(ia)} insns) -> text+{sb:#x} ({len(ib)} insns)")
        if args.show_disasm:
            for ln in difflib.unified_diff(na, nb, fromfile=f"{A['version']}+{sa:#x}",
                                           tofile=f"{B['version']}+{sb:#x}", lineterm="", n=2):
                lines.append("    " + ln)
    report = "\n".join(lines) + "\n"
    print(report, end="")
    if args.out:
        open(args.out, "w").write(report)


if __name__ == "__main__":
    main()
