#!/usr/bin/env python3
"""Decode the Terminus kernelcache IM4P payload with Apple's LZFSE reference CLI."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ct_util import segs, kext_info


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input", help="IM4P file extracted from kernelcache.zip")
    ap.add_argument("--out", default="terminus-kernelcache-analysis")
    ap.add_argument("--lzfse", default="lzfse")
    args = ap.parse_args()

    if not os.path.isfile(args.input):
        raise SystemExit("input file does not exist: " + args.input)
    os.makedirs(args.out, exist_ok=True)

    raw = open(args.input, "rb").read()
    pos = raw.find(b"bvx2")
    if pos < 0:
        raise SystemExit("No LZFSE bvx2 stream found in IM4P input")
    stream = os.path.join(args.out, "kernelcache.bvx2")
    decoded = os.path.join(args.out, "kernelcache.decompressed")
    with open(stream, "wb") as f:
        f.write(raw[pos:])

    subprocess.run([args.lzfse, "-decode", "-i", stream, "-o", decoded], check=True)
    data = open(decoded, "rb").read()
    if len(data) < 32 or data[:4] not in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
        raise SystemExit("LZFSE output does not begin with a recognized Mach-O header")

    strings = re.findall(rb"[ -~]{6,}", data)
    interesting = []
    for item in strings:
        s = item.decode("ascii", "ignore")
        if any(k in s.lower() for k in ("darwin kernel version", "xnu-", "24a437", "24a446", "24b119", "24b156", "24c69", "iphone14,5", "iphone14")):
            interesting.append(s[:500])

    result = {
        "input": os.path.basename(args.input),
        "input_size": len(raw),
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "lzfse_stream_offset": pos,
        "decoded_size": len(data),
        "decoded_sha256": sha256(decoded),
        "interesting_build_strings": sorted(set(interesting)),
        "segments": [],
        "coretrust": None,
    }

    for name, vmaddr, vmsize, fileoff, filesize in segs(data):
        result["segments"].append({
            "name": name, "vmaddr": hex(vmaddr), "vmsize": vmsize,
            "fileoff": fileoff, "filesize": filesize,
        })
        if name == "__DATA_CONST":
            path = os.path.join(args.out, "kernelcache.__DATA_CONST.bin")
            with open(path, "wb") as f:
                f.write(data[fileoff:fileoff + filesize])
            result["data_const_file"] = path
            result["data_const_sha256"] = sha256(path)

    try:
        info = kext_info(data)
        result["coretrust"] = {
            "load_address": hex(info["load"]),
            "text_address": hex(info["text_addr"]),
            "text_size": info["text_size"],
            "sections": {
                f"{seg}.{sec}": {
                    "address": hex(addr), "size": size, "file_offset": fileoff
                }
                for (seg, sec), (addr, size, fileoff) in info["sections"].items()
            },
        }
    except Exception as e:
        result["coretrust_error"] = str(e)

    report = os.path.join(args.out, "analysis.json")
    with open(report, "w") as f:
        json.dump(result, f, indent=2, sort_keys=True)
    print(json.dumps(result, indent=2, sort_keys=True))
    print("Decoded kernelcache:", decoded)
    print("Analysis report:", report)


if __name__ == "__main__":
    main()
