#!/usr/bin/env python3
"""Check a hardened image against the vendor image, independently of the builder.

    python3 -I verify_image.py VENDOR.bin PATCHED.bin MANIFEST.json

It does not import the builder or the linker.  It checks that

  * the two files are the ones the manifest names (SHA-256);
  * every differing byte belongs to a change the manifest lists: the header
    CRC, a listed instruction, or the block of added code;
  * the block of added code went into bytes that were erased (0xFF) in the
    vendor image and lies inside the range the header CRC covers;
  * each changed instruction decodes to what its description says, and each
    redirected call or jump lands on a function start exported by the added
    code;
  * the added code is self-contained: every branch and direct jump stays
    inside it, every indirect call goes to a vendor function whose constant
    address is built right in front of the call and is listed in the
    manifest, and it contains no division, trap or privileged instruction
    except reads of the cycle counter;
  * the header fields other than the CRC are unchanged and the CRC is right.

Exit status 0 when everything holds.
"""
import hashlib
import json
import struct
import sys
import zlib

FLASH_BASE = 0xBFC08000
HEADER_SIZE = 0x10
CRC_LEN = 0xF6FF0
RAM_BLOCK = (0xBF0189E0, 0x2D90, 0x5560)      # address, image offset, size of the code copied to RAM

problems = []


def check(cond, text):
    print("  %s %s" % ("ok  " if cond else "FAIL", text))
    if not cond:
        problems.append(text)
    return cond


def u32(b, off):
    return struct.unpack_from(">I", b, off)[0]


def addr_of(off):
    ram, roff, rsize = RAM_BLOCK
    if roff <= off < roff + rsize:
        return ram + off - roff
    return FLASH_BASE + off


def jump_target(pc, w):
    return ((pc + 4) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)


def describe(w):
    op = w >> 26
    rs, rt, imm = (w >> 21) & 31, (w >> 16) & 31, w & 0xFFFF
    if op == 2:
        return "j"
    if op == 3:
        return "jal"
    if op == 9:
        return "addiu r%d, r%d, %#x" % (rt, rs, imm)
    if op == 15:
        return "lui r%d, %#x" % (rt, imm)
    if w == 0x03E00008:
        return "jr ra"
    if w == 0:
        return "nop"
    return "%08x" % w


def main():
    vendor = open(sys.argv[1], "rb").read()
    patched = open(sys.argv[2], "rb").read()
    man = json.load(open(sys.argv[3]))

    print("files")
    check(hashlib.sha256(vendor).hexdigest() == man["vendor_sha256"], "vendor image is the one named in the manifest")
    check(hashlib.sha256(patched).hexdigest() == man["sha256"], "hardened image is the one named in the manifest")
    check(len(vendor) == len(patched) == man["size"], "same size (%d bytes)" % len(patched))

    print("header")
    check(vendor[4:16] == patched[4:16], "size, flags and magic unchanged")
    check(u32(vendor, 0) == zlib.crc32(vendor[HEADER_SIZE:HEADER_SIZE + CRC_LEN]) & 0xFFFFFFFF, "vendor CRC is right (the method is understood)")
    check(u32(patched, 0) == zlib.crc32(patched[HEADER_SIZE:HEADER_SIZE + CRC_LEN]) & 0xFFFFFFFF, "hardened CRC is right")
    check(vendor[HEADER_SIZE + CRC_LEN:] == patched[HEADER_SIZE + CRC_LEN:], "bytes after the CRC range unchanged")

    print("differences")
    new = man["new_code"]
    allowed = set(range(0, 4))
    allowed.update(range(new["offset"], new["offset"] + new["size"]))
    words = [c for c in man["changes"] if "old" in c and c["offset"] != 0]
    for c in words:
        allowed.update(range(c["offset"], c["offset"] + 4))
    diff = [i for i in range(len(vendor)) if vendor[i] != patched[i]]
    stray = [i for i in diff if i not in allowed]
    check(not stray, "every differing byte belongs to a listed change (%d bytes differ)" % len(diff)
          + ("; first stray at %#x" % stray[0] if stray else ""))
    check(set(vendor[new["offset"]:new["offset"] + new["size"]]) == {0xFF}, "the added code replaces erased bytes only")
    check(new["offset"] >= HEADER_SIZE and new["offset"] + new["size"] <= HEADER_SIZE + CRC_LEN, "the added code lies inside the CRC range")
    check(new["addr"] == FLASH_BASE + new["offset"], "its address matches its place in the file")
    blob = patched[new["offset"]:new["offset"] + new["size"]]
    listed = [c for c in man["changes"] if "sha256" in c]
    check(len(listed) == 1 and hashlib.sha256(blob).hexdigest() == listed[0]["sha256"], "its bytes are the ones listed")

    print("changed instructions")
    sym = man["symbols"]
    starts = set(sym.values())
    lo, hi = new["addr"], new["addr"] + new["size"]
    text = [s for s in new["sections"] if s["name"].startswith(".text")]
    text_lo = min(s["addr"] for s in text)
    text_hi = max(s["addr"] + s["size"] for s in text)
    for c in words:
        off, a = c["offset"], c["addr"]
        ok = addr_of(off) == a and "%08x" % u32(vendor, off) == c["old"] and "%08x" % u32(patched, off) == c["new"]
        old, neww = u32(vendor, off), u32(patched, off)
        note = "%s -> %s" % (describe(old), describe(neww))
        if neww >> 26 in (2, 3):
            t = jump_target(a, neww)
            ok = ok and (old >> 26) == (neww >> 26) and t in starts and text_lo <= t < text_hi
            name = [k for k, v in sym.items() if v == t]
            note = "%s %#x -> %s %s" % (describe(old), jump_target(a, old), describe(neww), name[0] if name else "?")
        elif (neww >> 26) in (9, 15):
            # same instruction form, same registers, only the constant differs
            ok = ok and (old & 0xFFFF0000) == (neww & 0xFFFF0000)
        elif neww in (0x03E00008, 0):
            pass
        elif (old, neww) == (0x8E040088, 0x02002021):
            # lw a0,0x88(s0) -> move a0,s0: the delay slot of a redirected
            # call, which now passes the structure instead of a field of it
            prev = u32(patched, off - 4)
            ok = ok and prev >> 26 == 3 and text_lo <= jump_target(a - 4, prev) < text_hi
            note = "lw a0,0x88(s0) -> move a0,s0 after a call into the added code"
        else:
            ok = False
        check(ok, "%#x  %s  (%s)" % (a, note, c["what"]))
    # The disabled handlers: "jr ra" followed by "nop" at the function start.
    stubs = [c["addr"] for c in words if c["new"] == "03e00008"]
    for a in stubs:
        check(u32(patched, a - FLASH_BASE + 4) == 0, "%#x: the instruction after 'jr ra' is a nop" % a)
    check(len(stubs) == 2, "two handlers are disabled")
    # Constant pairs: the pointers the changed lui/addiu instructions build.
    def cstr(a):
        o = a - FLASH_BASE
        return patched[o:patched.index(b"\0", o)]
    for name in ("hs_cookie_fmt", "hs_conn_headers", "hs_fw_fmt", "hs_marker"):
        check(lo <= sym[name] < hi, "%s = %r" % (name, cstr(sym[name])[:70]))
    check(cstr(sym["hs_conn_headers"]).startswith(b"Connection: close\r\n"), "the header text still begins with 'Connection: close'")
    check(cstr(sym["hs_cookie_fmt"]).startswith(b"%s%s;Max-Age=%d"), "the cookie format still begins with the vendor format")
    check(cstr(sym["hs_cookie_fmt"]).count(b"%") == 3 and cstr(sym["hs_fw_fmt"]).count(b"%") == 1,
          "the formats take the same arguments as the vendor formats")

    print("added code")
    vendor_calls = set()
    bad = []
    n_mfc0 = 0

    def word_at(a):
        return u32(patched, a - FLASH_BASE)

    # Places a branch can land on: constants known before them are forgotten
    # there, so a call target is accepted only when it is built in the
    # straight line of instructions in front of the call.
    labels = set()
    for a in range(text_lo, text_hi, 4):
        w = word_at(a)
        op = w >> 26
        if op in (1, 4, 5, 6, 7, 20, 21, 22, 23):
            labels.add((a + 4 + ((w & 0xFFFF) - (0x10000 if w & 0x8000 else 0)) * 4) & 0xFFFFFFFF)
        elif op in (2, 3):
            labels.add(jump_target(a, w))
    labels.update(v for v in sym.values() if text_lo <= v < text_hi)

    SAVED = set(range(16, 24)) | {30}                 # s0-s7, s8: kept by a called function
    regs = {}
    forget_after = None                               # (address of a delay slot, what to forget)
    for a in range(text_lo, text_hi, 4):
        if a in labels:
            regs = {}
        w = word_at(a)
        op, rs, rt, rd, fn = w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w >> 11) & 31, w & 63
        transfer = None                                 # "call", "jump" or None
        if op in (2, 3):
            t = jump_target(a, w)
            transfer = "call" if op == 3 else "jump"
            if not text_lo <= t < text_hi:
                bad.append("%#x: direct jump out of the added code to %#x" % (a, t))
        elif op in (1, 4, 5, 6, 7, 20, 21, 22, 23):
            # falls through with every register unchanged; where it lands is a label
            if op == 1 and rt in (16, 17, 18, 19):
                transfer = "call"                       # bltzal and friends
            t = (a + 4 + ((w & 0xFFFF) - (0x10000 if w & 0x8000 else 0)) * 4) & 0xFFFFFFFF
            if not text_lo <= t < text_hi:
                bad.append("%#x: branch out of the added code to %#x" % (a, t))
        elif op == 15:
            regs[rt] = (w & 0xFFFF) << 16
        elif op in (9, 13) and rs in regs:
            regs[rt] = (regs[rs] + ((w & 0xFFFF) - (0x10000 if op == 9 and w & 0x8000 else 0))) & 0xFFFFFFFF
        elif op == 0 and fn == 9:                       # jalr
            transfer = "call"
            t = regs.get(rs)
            if t is None or (lo <= t < hi):
                bad.append("%#x: indirect call through a register without a vendor constant" % a)
            else:
                vendor_calls.add(t)
        elif op == 0 and fn == 8:                       # jr
            transfer = "jump"
            if rs != 31:
                bad.append("%#x: indirect jump" % a)
        elif op == 16:                                  # coprocessor 0
            if rs == 0 and rd == 9 and (w & 0x7FF) == 0:
                n_mfc0 += 1
                regs.pop(rt, None)
            else:
                bad.append("%#x: privileged instruction %08x" % (a, w))
        elif op == 0 and fn in (12, 13):                # syscall, break
            bad.append("%#x: syscall/break" % a)
        elif op == 0 and fn in (26, 27) or (op == 0 and 48 <= fn <= 54):   # div, divu, traps
            bad.append("%#x: division or trap" % a)
        elif op == 47 or op in (17, 18, 19):            # cache, other coprocessors
            bad.append("%#x: instruction %08x" % (a, w))
        elif op == 0 and fn in (0x21, 0x25) and rt == 0 and rs in regs:
            regs[rd] = regs[rs]                         # move
        elif op == 0:
            regs.pop(rd, None)                          # any other register operation
        elif op in (8, 10, 11, 12, 14) or 32 <= op <= 38 or op in (9, 13):
            regs.pop(rt, None)                          # immediate operations and loads
        if forget_after and forget_after[0] == a:
            regs = {r: v for r, v in regs.items() if forget_after[1] == "call" and r in SAVED}
            forget_after = None
        if transfer:
            forget_after = (a + 4, transfer)
    for b in bad[:6]:
        print("       " + b)
    check(not bad, "no jump out of the block, no privileged instruction, no division (%d instructions)" % ((text_hi - text_lo) // 4))
    check(n_mfc0 >= 1, "the cycle counter is read (%d places)" % n_mfc0)
    known = man.get("vendor_functions", {})
    unknown = sorted(t for t in vendor_calls if t not in known.values())
    check(not unknown, "indirect calls go only to the vendor functions named in the manifest: %s%s" % (
        " ".join(k for k, v in sorted(known.items(), key=lambda kv: kv[1]) if v in vendor_calls),
        ("; unknown: " + " ".join("%#x" % t for t in unknown)) if unknown else ""))

    print("\n%s (%d problems)" % ("all checks passed" if not problems else "FAILED", len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
