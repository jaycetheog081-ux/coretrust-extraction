#!/usr/bin/env python3
"""Fetch a kernelcache directly from an IPSW over HTTP range and extract CoreTrust.

Only the ZIP central directory and the kernelcache member are downloaded
(~20 MB per firmware), so this works from any host without fetching a 7 GB IPSW.
Requires the `lzfse` command (brew install lzfse) to decode bvx2 kernelcaches.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import urllib.request
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ct_util import kext_info  # noqa: E402

UA = {"User-Agent": "curl/8"}


def rng(url, a, b):
    req = urllib.request.Request(url, headers={**UA, "Range": f"bytes={a}-{b}"})
    return urllib.request.urlopen(req, timeout=120).read()


def firmware(dev, ver):
    url = f"https://api.ipsw.me/v4/device/{dev}?type=ipsw"
    d = json.load(urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30))
    for f in d["firmwares"]:
        if f["version"] == ver:
            return f
    raise SystemExit(f"firmware {dev} {ver} not found in ipsw.me")


def zip_entries(url, size):
    tail = rng(url, max(0, size - 4 * 1024 * 1024), size - 1)
    j = tail.rfind(b"PK\x06\x07")
    if j < 0:
        raise ValueError("ZIP64 locator not found")
    zoff = struct.unpack_from("<Q", tail, j + 8)[0]
    z = rng(url, zoff, zoff + 120)
    z = z[z.find(b"PK\x06\x06"):]
    (_, zsz, _, _, _, _, nd, nt, cdsz, cdoff) = struct.unpack_from("<IQHHIIQQQQ", z, 0)
    cd = rng(url, cdoff, cdoff + cdsz - 1)
    out = {}
    p = 0
    while p < len(cd) and cd[p:p + 4] == b"PK\x01\x02":
        (sig, vm, vd, flag, method, mt, md, crc, csz, usz, nlen, elen, clen,
         ds, ia, ea, lho) = struct.unpack_from("<IHHHHHHIIIHHHHHII", cd, p)
        name = cd[p + 46:p + 46 + nlen].decode("utf-8", "replace")
        extra = cd[p + 46 + nlen:p + 46 + nlen + elen]
        q = 0
        while q + 4 <= len(extra):
            eid, esz = struct.unpack_from("<HH", extra, q)
            if eid == 1:
                vals = extra[q + 4:q + 4 + esz]
                off = 0
                if usz == 0xffffffff:
                    usz = struct.unpack_from("<Q", vals, off)[0]
                    off += 8
                if csz == 0xffffffff:
                    csz = struct.unpack_from("<Q", vals, off)[0]
                    off += 8
                if lho == 0xffffffff:
                    lho = struct.unpack_from("<Q", vals, off)[0]
                    off += 8
            q += 4 + esz
        out[name] = dict(method=method, csz=csz, usz=usz, lho=lho)
        p += 46 + nlen + elen + clen
    return out


def fetch_kernelcache(url, size, out_bvx2):
    es = zip_entries(url, size)
    cand = [n for n in es if n.startswith("kernelcache")]
    rel = [n for n in cand if ".release." in n]
    if rel:
        cand = rel
    name = max(cand, key=lambda n: es[n]["usz"])
    e = es[name]
    lh = rng(url, e["lho"], e["lho"] + 4096)
    sig, ver, flag, method, mt, md, crc, csz, usz, nlen, elen = struct.unpack_from(
        "<IHHHHHIIIHH", lh, 0
    )
    dataoff = e["lho"] + 30 + nlen + elen
    comp = rng(url, dataoff, dataoff + e["csz"] - 1)
    raw = comp if e["method"] == 0 else zlib.decompressobj(-15).decompress(comp)
    i = raw.find(b"bvx2")
    if i < 0:
        raise ValueError("bvx2 magic not found in kernelcache member")
    with open(out_bvx2, "wb") as fh:
        fh.write(raw[i:])
    return name


def extract_version(device, version, outdir, lzfse="lzfse", keep_kernelcache=False):
    f = firmware(device, version)
    build = f["buildid"]
    vdir = os.path.join(outdir, f"{version}_{build}")
    os.makedirs(os.path.join(vdir, "sections"), exist_ok=True)
    bvx2 = os.path.join(vdir, "kernelcache.bvx2")
    kc = os.path.join(vdir, "kernelcache.bin")
    member = fetch_kernelcache(f["url"], f["filesize"], bvx2)
    subprocess.check_call([lzfse, "-decode", "-i", bvx2, "-o", kc])
    info = kext_info(kc)
    meta = {
        "device": device,
        "version": version,
        "build": build,
        "kernelcache_member": member,
        "kext_load_addr": hex(info["load"]),
        "text_addr": hex(info["text_addr"]),
        "text_size": info["text_size"],
        "func_count": len(info["funcs"]),
        "functions": info["funcs"],
        "sections": {},
    }
    glyph = {"__TEXT": "text", "__TEXT_EXEC": "textexec", "__DATA": "data",
             "__DATA_CONST": "dataconst"}
    for (seg, sec), (addr, size, fo) in sorted(info["sections"].items()):
        if not size:
            continue
        blob = info["d"][fo:fo + size]
        safe = f"{glyph.get(seg, seg)}_{sec}.bin"
        with open(os.path.join(vdir, "sections", safe), "wb") as fh:
            fh.write(blob)
        meta["sections"][f"{seg}.{sec}"] = {
            "addr": hex(addr),
            "size": size,
            "file": "sections/" + safe,
            "sha256": hashlib.sha256(blob).hexdigest(),
        }
    with open(os.path.join(vdir, "meta.json"), "w") as fh:
        json.dump(meta, fh, indent=2, sort_keys=True)
    if not keep_kernelcache:
        os.remove(kc)
        os.remove(bvx2)
    print(f"[+] {device} {version} ({build}) -> {vdir} "
          f"text={info['text_size']:#x} funcs={len(info['funcs'])}")
    return vdir


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default="iPhone14,5")
    ap.add_argument("--versions", nargs="+", default=["27.0", "27.0.1", "27.2", "27.2.1", "27.3"])
    ap.add_argument("--out", default="extracted")
    ap.add_argument("--lzfse", default="lzfse")
    ap.add_argument("--keep-kernelcache", action="store_true")
    args = ap.parse_args()
    if not shutil.which(args.lzfse):
        raise SystemExit(f"lzfse binary not found: {args.lzfse} (brew install lzfse)")
    os.makedirs(args.out, exist_ok=True)
    for v in args.versions:
        extract_version(args.device, v, args.out, args.lzfse, args.keep_kernelcache)


if __name__ == "__main__":
    main()
