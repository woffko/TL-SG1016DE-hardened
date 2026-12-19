#!/usr/bin/env python3
"""Build the hardened TL-SG1016DE v7 image from the vendor image.

    python3 -I mkpatched.py VENDOR.bin OUT.bin [--manifest OUT.json]

The vendor image must be 1.0.1 Build 20240628 Rel.34903 (SHA-256 below).
Every changed instruction is checked against the value it must have in that
image before it is replaced; the build stops at the first mismatch.

What changes (see README.md for the reasons):

  * src/harden.c is compiled and stored in the unused, erased part of the
    image, inside the range the header CRC covers.
  * A few vendor instructions (listed in the manifest) are redirected to
    it, all in code that runs only when an HTTP request is handled.
  * The two UDP management handlers (ports 29808 and 1040) return at their
    first instruction.
  * The header CRC is recomputed.

Code that runs while the switch starts is not touched.
"""
import argparse
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import minild  # noqa: E402
import tpfw  # noqa: E402

VENDOR_SHA256 = "8510ca8e089dbf1418e4a8c52e0cd38da40da1ae0180a829f175d10b04281091"
REVISION = "h1"

FREE_OFF = 0xD2860            # first byte of the erased run in the vendor image
NEW_BASE = tpfw.FLASH_BASE + FREE_OFF
NEW_MAX = 0x4000              # room reserved for the added code

# Vendor addresses.  src/vendor.h has the same numbers for the C code.
PARSER = 0xBF01C514
DISPATCHER = 0xBFC3B384
LOGIN = 0xBFC3F3E0
COOKIE_GEN = 0xBFC3F290
UTILITY_RX = 0xBFC48B80
TDDP_RX = 0xBFC4B468

JR_RA = 0x03E00008
NOP = 0x00000000


def lui(rt, imm):
    return (0x0F << 26) | (rt << 16) | (imm & 0xFFFF)


def addiu(rt, rs, imm):
    return (0x09 << 26) | (rs << 21) | (rt << 16) | (imm & 0xFFFF)


def hi(addr):
    return ((addr + 0x8000) >> 16) & 0xFFFF


def lo(addr):
    return addr & 0xFFFF


class Builder:
    def __init__(self, vendor):
        self.vendor = tpfw.Image(vendor)
        self.img = tpfw.Image(vendor)
        self.changes = []

    def word(self, addr, old, new, what):
        have = self.vendor.word(addr)
        if have != old:
            raise SystemExit("%#x: expected %08x, found %08x (%s)" % (addr, old, have, what))
        self.img.put_word(addr, new)
        self.changes.append(dict(addr=addr, offset=self.img.off(addr), old="%08x" % old,
                                 new="%08x" % new, what=what))

    def blob(self, addr, data, what):
        off = self.img.off(addr)
        old = bytes(self.vendor.data[off:off + len(data)])
        if old != b"\xFF" * len(data):
            raise SystemExit("%#x: the target area is not erased (%s)" % (addr, what))
        self.img.put(addr, data)
        self.changes.append(dict(addr=addr, offset=off, size=len(data),
                                 sha256=hashlib.sha256(data).hexdigest(), what=what))


def vendor_functions(header):
    """Name -> address of the vendor functions src/vendor.h lists."""
    text = open(header).read()
    part = text[text.index("---- vendor functions"):text.index("---- vendor variables")]
    return {m.group(1): int(m.group(2), 16)
            for m in re.finditer(r"^#define\s+(V_[A-Z0-9_]+)\s+0x([0-9a-fA-F]+)u", part, re.M)}


def build(vendor, workdir):
    digest = hashlib.sha256(vendor).hexdigest()
    if digest != VENDOR_SHA256:
        raise SystemExit("not the expected vendor image (sha256 %s)" % digest)
    b = Builder(vendor)
    if b.vendor.crc() != b.vendor.header()[0]:
        raise SystemExit("vendor image: header CRC does not match")

    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "harden.c")
    code, sym, layout, relocs = minild.build(os.path.normpath(src), NEW_BASE, workdir)
    if len(code) > NEW_MAX:
        raise SystemExit("added code is %d bytes, more than reserved" % len(code))
    if FREE_OFF + NEW_MAX > tpfw.HEADER_SIZE + tpfw.CRC_LEN:
        raise SystemExit("added code would leave the CRC range")
    b.blob(NEW_BASE, code, "added code and constants (src/harden.c)")

    # Every address the patched instructions build must have 0xbfce as its
    # upper half, as the vendor instructions around them assume.
    for name in ("hs_cookie_fmt", "hs_conn_headers", "hs_fw_fmt"):
        if hi(sym[name]) != 0xBFCE:
            raise SystemExit("%s at %#x is outside the reach of the patched instructions" % (name, sym[name]))

    jal, j = tpfw.enc_jal, tpfw.enc_j

    # 1. Request check in front of the HTTP parser (three call sites in the
    #    receive function, which runs from RAM).
    for site in (0xBF01CC4C, 0xBF01CD38, 0xBF01CD94):
        b.word(site, jal(PARSER), jal(sym["hp_parse"]), "receive: call the request check, which calls the parser")

    # 2. Session, origin and host checks in front of the dispatcher.
    b.word(0xBFC3C938, jal(DISPATCHER), jal(sym["hp_dispatch"]), "gate: call the checks, which call the dispatcher")

    # 3. Log-in attempts counted.
    b.word(0xBFC3C708, j(LOGIN), j(sym["hp_login"]), "dispatcher: /logon.cgi goes through the attempt counter")

    # 4. Session cookie from the new generator; a client without a session
    #    gets a fixed value.
    b.word(0xBFC3F5B4, jal(COOKIE_GEN), jal(sym["hp_cookie_login"]), "log-in: new cookie generator")
    b.word(0xBFC3F7DC, jal(COOKIE_GEN), jal(sym["hp_cookie_stranger"]), "page without session: fixed cookie value")

    # 5. Set-Cookie attributes.  lui a1,0xbfce stays; the low half changes.
    b.word(0xBFC3E000, addiu(5, 5, 0x8AAC), addiu(5, 5, lo(sym["hs_cookie_fmt"])),
           "log-in page: Set-Cookie format with HttpOnly and SameSite=Strict")

    # 6. Three more response headers with every answer that has headers.
    b.word(0xBF01C16C, lui(5, 0xBFCD), lui(5, hi(sym["hs_conn_headers"])), "response header: upper half of the new text")
    b.word(0xBF01C170, addiu(5, 5, 0x7BCC), addiu(5, 5, lo(sym["hs_conn_headers"])), "response header: lower half of the new text")

    # 7. The System Info page shows the revision after the firmware version.
    #    s1 holds 0xbfce0000 there.
    b.word(0xBFC3F130, addiu(5, 17, 0x8A84), addiu(5, 17, lo(sym["hs_fw_fmt"])),
           "System Info: firmware version followed by the revision")

    # 8. Settings restore: the 802.1Q mode read at the first piece of the
    #    file is kept in static memory until the last piece (vendor defect:
    #    a local variable used across two calls).
    b.word(0xBFC3DDF0, jal(0xBFC54390), jal(sym["hp_vlan_mode_save"]), "settings restore: remember the 802.1Q mode")
    b.word(0xBFC3DF0C, jal(0xBFC543B0), jal(sym["hp_vlan_mode_apply"]), "settings restore: apply the remembered mode")

    # 9. The filter in front of the device description handler reads the
    #    request as a C string, past its end.  The bounded version gets the
    #    request structure (s0) in place of the text pointer.
    b.word(0xBFC3B9AC, jal(0xBFC3B280), jal(sym["hp_xss_scan"]), "device description: pattern filter that stays inside the request")
    b.word(0xBFC3B9B0, 0x8E040088, 0x02002021, "device description: pass the request (move a0,s0) instead of its text (lw a0,0x88(s0))")

    # 10. The two UDP management protocols: the receive handlers return at once.
    for addr, first, name in ((UTILITY_RX, 0x27BDFE98, "UDP 29808 (Easy Smart utility)"),
                              (TDDP_RX, 0x27BDFE08, "UDP 1040 (TDDP)")):
        second = b.vendor.word(addr + 4)
        b.word(addr, first, JR_RA, "%s handler: return" % name)
        b.word(addr + 4, second, NOP, "%s handler: delay slot" % name)

    b.img.fix_crc()
    b.changes.append(dict(addr=tpfw.FLASH_BASE, offset=0, old="%08x" % b.vendor.header()[0],
                          new="%08x" % b.img.header()[0], what="header CRC-32"))

    out = bytes(b.img.data)
    manifest = dict(
        revision=REVISION,
        base="TL-SG1016DE(UN) 7.0 1.0.1 Build 20240628 Rel.34903",
        vendor_sha256=VENDOR_SHA256,
        sha256=hashlib.sha256(out).hexdigest(),
        size=len(out),
        new_code=dict(addr=NEW_BASE, offset=FREE_OFF, size=len(code),
                      sections=[dict(name=n, addr=a, size=s) for n, a, s in layout]),
        symbols={k: v for k, v in sorted(sym.items(), key=lambda kv: kv[1])},
        vendor_functions=vendor_functions(os.path.join(os.path.dirname(os.path.normpath(src)), "vendor.h")),
        changes=b.changes,
    )
    return out, manifest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("vendor")
    ap.add_argument("out")
    ap.add_argument("--manifest")
    args = ap.parse_args()
    with open(args.vendor, "rb") as f:
        vendor = f.read()
    outdir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(outdir, exist_ok=True)
    out, manifest = build(vendor, os.path.join(outdir, "obj"))
    with open(args.out, "wb") as f:
        f.write(out)
    mpath = args.manifest or os.path.splitext(args.out)[0] + ".json"
    with open(mpath, "w") as f:
        json.dump(manifest, f, indent=1)
        f.write("\n")
    diff = sum(1 for a, c in zip(vendor, out) if a != c)
    print("%s: %d bytes, %d differ from the vendor image, %d listed changes" % (
        args.out, len(out), diff, len(manifest["changes"])))
    print("added code %d bytes at %#x" % (manifest["new_code"]["size"], NEW_BASE))
    print("sha256 %s" % manifest["sha256"])


if __name__ == "__main__":
    main()
