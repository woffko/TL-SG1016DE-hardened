#!/usr/bin/env python3
"""Disassemble a range of a big-endian MIPS32 firmware image.

Usage: dis.py IMAGE BASE START_ADDR COUNT
BASE is the run-time address of image offset 0 (hex).
"""
import sys

import capstone


def main():
    data = open(sys.argv[1], "rb").read()
    base = int(sys.argv[2], 16)
    start = int(sys.argv[3], 16)
    count = int(sys.argv[4])
    md = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN)
    md.skipdata = True
    off = start - base
    for ins in md.disasm(data[off:off + count * 4], start):
        print("%08x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))


if __name__ == "__main__":
    main()
