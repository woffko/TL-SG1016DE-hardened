#!/usr/bin/env python3
"""Work out the load address of a big-endian MIPS firmware image.

Usage: python3 -I tp_layout.py IMAGE [HEADER_SIZE]
Votes with jal targets that land on a stack-frame prologue and with lui/addiu
pairs that land on the start of a string.
"""
import re
import struct
import sys
from collections import Counter


def main():
    data = open(sys.argv[1], "rb").read()
    hdr = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x10
    print("header words:", " ".join("%08x" % w for w in struct.unpack_from(">4I", data, 0)))
    print("file size %#x, size field + %#x = %#x" % (
        len(data), hdr, struct.unpack_from(">I", data, 4)[0] + hdr))
    body = data[hdr:]
    n = len(body) // 4
    words = struct.unpack(">%dI" % n, body[: n * 4])

    prologues = {i * 4 for i, w in enumerate(words) if (w >> 16) == 0x27BD and (w & 0x8000)}
    jal_targets = Counter((w & 0x03FFFFFF) << 2 for w in words if (w >> 26) == 3)
    luis = Counter(w & 0xFFFF for w in words if (w >> 26) == 0x0F)
    print("most common lui immediates:", ["%04x:%d" % kv for kv in luis.most_common(8)])

    votes = Counter()
    for tgt, cnt in jal_targets.items():
        for off in prologues:
            base = tgt - off
            if base % 0x1000 == 0 and 0 <= base < 0x10000000:
                votes[base] += 1
    print("jal-target votes (low 28 bits of base):")
    for base, cnt in votes.most_common(5):
        print("  %#010x : %d of %d distinct targets" % (base, cnt, len(jal_targets)))

    starts = {m.start() for m in re.finditer(rb"(?<=\x00)[\x20-\x7e]{5,}\x00", body)}
    best = votes.most_common(1)[0][0]
    for seg in (0x80000000, 0xA0000000, 0x90000000, 0xB0000000, 0x00000000):
        base = seg | best
        hits = 0
        for i in range(n - 1):
            w = words[i]
            if (w >> 26) != 0x0F:
                continue
            rt = (w >> 16) & 31
            for j in range(i + 1, min(i + 6, n)):
                x = words[j]
                if (x >> 26) == 0x09 and ((x >> 21) & 31) == rt:
                    imm = x & 0xFFFF
                    if imm & 0x8000:
                        imm -= 0x10000
                    addr = ((w & 0xFFFF) << 16) + imm
                    if (addr - base) in starts:
                        hits += 1
                    break
        print("string hits with base %#010x: %d" % (base, hits))


if __name__ == "__main__":
    main()
