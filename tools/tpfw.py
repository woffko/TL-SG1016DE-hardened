#!/usr/bin/env python3
"""Shared helpers for the TL-SG1016DE v7 firmware image (big-endian MIPS32).

The image runs in place from flash at 0xBFC08000 (image offset 0, the 16-byte
header included).  Start-up code copies three blocks to the on-chip SRAM at
0xBF000000; their addresses are read from that code, never assumed.

As a program: disassemble a range.

    python3 -I tpfw.py IMAGE ADDR [COUNT]      COUNT instructions (default 64)
    python3 -I tpfw.py IMAGE ADDR --fn         up to the first "jr ra"
"""
import struct
import sys
import zlib

FLASH_BASE = 0xBFC08000
SRAM_BASE = 0xBF000000
SRAM_SIZE = 0x20000
HEADER_SIZE = 0x10
MAGIC = 0x16444507
CRC_LEN = 0xF6FF0          # bytes after the header covered by the header CRC


def u32(buf, off):
    return struct.unpack_from(">I", buf, off)[0]


def s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


class Image:
    def __init__(self, data):
        self.data = bytearray(data)
        self.blocks = self._ram_blocks()

    @classmethod
    def load(cls, path):
        with open(path, "rb") as f:
            return cls(f.read())

    # ---- layout -----------------------------------------------------------
    def _ram_blocks(self):
        """(ram address, image offset, size) of the blocks copied at start."""
        consts = []
        off = 0x620
        while off < 0x700:
            a, b = u32(self.data, off), u32(self.data, off + 4)
            if (a >> 26) == 0x0F and (b >> 26) == 0x09 and ((a >> 16) & 31) == ((b >> 16) & 31):
                consts.append((((a & 0xFFFF) << 16) + s16(b)) & 0xFFFFFFFF)
                off += 8
            else:
                off += 4
        if len(consts) < 11:
            raise SystemExit("start-up code not recognised")
        d1, s1, e1, d2, s2, e2, bss0, bss1, d3, s3, e3 = consts[:11]
        self.bss = (bss0 + 4, bss1)
        blocks = [(d1, s1 - FLASH_BASE, e1 - s1),
                  (d2, s2 - FLASH_BASE, e2 - s2 + 4),
                  (d3, s3 - FLASH_BASE, e3 - d3)]
        for vma, off, size in blocks:
            if not (SRAM_BASE <= vma < SRAM_BASE + SRAM_SIZE and 0 < off < len(self.data)
                    and 0 < size < SRAM_SIZE):
                raise SystemExit("unexpected RAM block %#x %#x %#x" % (vma, off, size))
        return blocks

    def off(self, addr):
        """Image offset that holds the initial content of a run-time address."""
        for vma, off, size in self.blocks:
            if vma <= addr < vma + size:
                return off + addr - vma
        if FLASH_BASE <= addr < FLASH_BASE + len(self.data):
            return addr - FLASH_BASE
        raise KeyError("address %#x is not backed by the image" % addr)

    def has(self, addr):
        try:
            self.off(addr)
            return True
        except KeyError:
            return False

    def flash_addr(self, off):
        return FLASH_BASE + off

    # ---- access -----------------------------------------------------------
    def word(self, addr):
        return u32(self.data, self.off(addr))

    def bytes_at(self, addr, n):
        o = self.off(addr)
        return bytes(self.data[o:o + n])

    def cstr(self, addr, limit=4096):
        o = self.off(addr)
        e = self.data.find(b"\0", o, o + limit)
        return bytes(self.data[o:e if e >= 0 else o + limit])

    def put(self, addr, blob):
        o = self.off(addr)
        self.data[o:o + len(blob)] = blob

    def put_word(self, addr, w):
        self.put(addr, struct.pack(">I", w & 0xFFFFFFFF))

    # ---- header -----------------------------------------------------------
    def crc(self):
        return zlib.crc32(bytes(self.data[HEADER_SIZE:HEADER_SIZE + CRC_LEN])) & 0xFFFFFFFF

    def fix_crc(self):
        struct.pack_into(">I", self.data, 0, self.crc())

    def header(self):
        return struct.unpack_from(">4I", self.data, 0)


# ---- instruction encoders ---------------------------------------------------
REG = {n: i for i, n in enumerate(
    "zero at v0 v1 a0 a1 a2 a3 t0 t1 t2 t3 t4 t5 t6 t7 "
    "s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 k0 k1 gp sp fp ra".split())}

NOP = 0


def enc_j(target):
    return (2 << 26) | ((target >> 2) & 0x03FFFFFF)


def enc_jal(target):
    return (3 << 26) | ((target >> 2) & 0x03FFFFFF)


def jump_target(pc, w):
    return ((pc + 4) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)


def is_jal(w):
    return (w >> 26) == 3


def is_j(w):
    return (w >> 26) == 2


JR_RA = 0x03E00008


# ---- disassembly -------------------------------------------------------------
def disasm(img, addr, count=64, until_ret=False, out=sys.stdout):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN)
    hi = {}
    n = 0
    stop_after = None
    while True:
        try:
            raw = img.bytes_at(addr, 4)
        except KeyError:
            break
        w = u32(raw, 0)
        ins = next(md.disasm(raw, addr), None)
        text = "%-8s %s" % (ins.mnemonic, ins.op_str) if ins else ".word    0x%08x" % w
        note = ""
        op = w >> 26
        rs, rt = (w >> 21) & 31, (w >> 16) & 31
        if op == 0x0F:
            hi[rt] = (w & 0xFFFF) << 16
        elif op in (0x09, 0x0D) and rs in hi and (op == 0x0D or True):
            val = (hi[rs] + (s16(w) if op == 0x09 else (w & 0xFFFF))) & 0xFFFFFFFF
            note = "  ; %#x" % val
            if img.has(val) and val >= SRAM_BASE:
                s = img.cstr(val, 60)
                if len(s) >= 3 and all(32 <= c < 127 or c in (9, 10, 13) for c in s):
                    note += " %r" % s.decode("latin-1")
            if rt != rs:
                hi.pop(rt, None)
        elif op in (0x20, 0x21, 0x23, 0x24, 0x25, 0x28, 0x29, 0x2B) and rs in hi:
            note = "  ; [%#x]" % ((hi[rs] + s16(w)) & 0xFFFFFFFF)
        if op in (2, 3):
            note = "  ; -> %#x" % jump_target(addr, w)
        out.write("%08x: %08x  %s%s\n" % (addr, w, text, note))
        n += 1
        addr += 4
        if stop_after is not None:
            if stop_after == 0:
                break
            stop_after -= 1
        if until_ret and w == JR_RA and stop_after is None:
            stop_after = 0
        if not until_ret and n >= count:
            break
        if until_ret and n > 4000:
            break


def main():
    img = Image.load(sys.argv[1])
    addr = int(sys.argv[2], 16)
    if len(sys.argv) > 3 and sys.argv[3] == "--fn":
        disasm(img, addr, until_ret=True)
    else:
        disasm(img, addr, int(sys.argv[3]) if len(sys.argv) > 3 else 64)


if __name__ == "__main__":
    main()


# ---- cross references ---------------------------------------------------------
def code_refs(img, lo=None, hi=None):
    """Map target address -> list of (site, kind) found in the flash image.

    kind: 'jal', 'j' (direct), 'pair' (lui + addiu/ori within 8 instructions,
    same register), 'word' (a 32-bit word with that value).  The RAM blocks
    are scanned through their load copies and reported at RAM addresses.
    """
    d = img.data
    refs = {}

    def add(t, site, kind):
        refs.setdefault(t, []).append((site, kind))

    def runtime(off):
        for vma, boff, size in img.blocks:
            if boff <= off < boff + size:
                return vma + off - boff
        return FLASH_BASE + off

    n = len(d) // 4
    for i in range(n):
        off = i * 4
        w = u32(d, off)
        pc = runtime(off)
        op = w >> 26
        if op in (2, 3):
            add(jump_target(pc, w), pc, "jal" if op == 3 else "j")
        elif op == 0x0F:
            rt = (w >> 16) & 31
            for k in range(1, 9):
                if off + 4 * k + 4 > len(d):
                    break
                x = u32(d, off + 4 * k)
                xop, xrs, xrt = x >> 26, (x >> 21) & 31, (x >> 16) & 31
                if xop in (0x09, 0x0D) and xrs == rt:
                    val = (((w & 0xFFFF) << 16) + (s16(x) if xop == 0x09 else (x & 0xFFFF))) & 0xFFFFFFFF
                    add(val, pc, "pair")
                if xop == 0x0F and xrt == rt:
                    break
        if 0xBF000000 <= w < 0xC0000000:
            add(w, pc, "word")
    return refs
