"""Minimal parser for iOS kernelcaches and the embedded CoreTrust kext."""
import re
import struct


def segs(d):
    """Return [(name, vmaddr, vmsize, fileoff, filesize)] from a 64-bit Mach-O."""
    n = struct.unpack_from("<I", d, 16)[0]
    p = 32
    out = []
    for _ in range(n):
        cmd, sz = struct.unpack_from("<II", d, p)
        if cmd == 0x19:  # LC_SEGMENT_64
            nm = d[p + 8:p + 24].rstrip(b"\0").decode("latin1")
            vm, vs, fo, fs = struct.unpack_from("<QQQQ", d, p + 24)
            out.append((nm, vm, vs, fo, fs))
        p += sz
    return out


def prelink_load(d, bundle="com.apple.kext.CoreTrust"):
    """Find the prelinked load address of a kext in __PRELINK_INFO XML."""
    pl = [s for s in segs(d) if s[0] == "__PRELINK_INFO"][0]
    t = d[pl[3]:pl[3] + pl[4]].decode("utf-8", "ignore")
    i = t.find("<key>_PrelinkInfoDictionary</key>")
    if i < 0:
        raise ValueError("no _PrelinkInfoDictionary in __PRELINK_INFO")
    for b in re.findall(r"\n\t\t<dict>\n(.*?)\n\t\t</dict>", t[i:], re.S):
        kid = re.search(r"CFBundleIdentifier</key>\s*<string>([^<]+)</string>", b)
        if kid and kid.group(1) == bundle:
            la = re.search(
                r"_PrelinkExecutableLoadAddr</key>\s*<integer>(-?\d+)</integer>", b
            )
            if not la:
                raise ValueError("CoreTrust entry has no _PrelinkExecutableLoadAddr")
            return int(la.group(1)) & ((1 << 64) - 1)
    raise ValueError("kext not found: " + bundle)


def kext_info(kc, bundle="com.apple.kext.CoreTrust"):
    """Parse an embedded Mach-O kext out of a decoded kernelcache."""
    d = open(kc, "rb").read() if isinstance(kc, str) else kc
    load = prelink_load(d, bundle)
    plt = [s for s in segs(d) if s[0] == "__PRELINK_TEXT"][0]
    off = plt[3] + (load - plt[1])
    if d[off:off + 4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("bad kext Mach-O magic at %#x" % off)
    n = struct.unpack_from("<I", d, off + 16)[0]
    p = off + 32
    sections = {}
    fstarts = None
    for _ in range(n):
        cmd, cs = struct.unpack_from("<II", d, p)
        if cmd == 0x19:  # SEGMENT_64
            nm = d[p + 8:p + 24].rstrip(b"\0").decode("latin1")
            ns = struct.unpack_from("<I", d, p + 64)[0]
            so = p + 72
            for _ in range(ns):
                sn = d[so:so + 16].rstrip(b"\0").decode("latin1")
                addr, size = struct.unpack_from("<QQ", d, so + 32)
                fo = struct.unpack_from("<I", d, so + 48)[0]
                sections[(nm, sn)] = (addr, size, fo)
                so += 80
        elif cmd == 0x26:  # LC_FUNCTION_STARTS (ULEB128 deltas from __TEXT base)
            fo, fs = struct.unpack_from("<II", d, p + 8)
            raw = d[fo:fo + fs]
            vals = []
            i = 0
            cur = 0
            while i < len(raw):
                v = 0
                sh = 0
                while True:
                    b = raw[i]
                    i += 1
                    v |= (b & 0x7f) << sh
                    if not (b & 0x80):
                        break
                    sh += 7
                cur += v
                if cur:
                    vals.append(cur)
            fstarts = vals
        p += cs
    text_addr, text_size, text_off = sections[("__TEXT_EXEC", "__text")]
    delta = text_addr - load
    funcs = [x - delta for x in fstarts] if fstarts else []
    return {
        "d": d,
        "load": load,
        "sections": sections,
        "funcs": funcs,
        "text_addr": text_addr,
        "text_size": text_size,
        "text_off": text_off,
        "text": d[text_off:text_off + text_size],
    }
