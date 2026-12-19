#!/usr/bin/env python3
"""Wrap the TL-SG1016DE v7 firmware (big-endian MIPS, RTL838x) in an ELF file.

The image executes in place from SPI flash at 0xBFC08000 (image offset 0,
including the 16-byte header). Its start-up code copies three blocks to the
128 KiB on-chip SRAM at 0xBF000000 and clears the BSS; the addresses are read
from that code, so the script fails loudly when the layout differs.

Usage: python3 -I mkelf_mips.py IMAGE OUTPUT.elf
"""
import struct
import sys

FLASH_BASE = 0xBFC08000
RESET_OFF = 0x410
SRAM_BASE = 0xBF000000
SRAM_SIZE = 0x20000


def words(img, off, count):
    return struct.unpack_from(">%dI" % count, img, off)


def lui_addiu(w_lui, w_add):
    """Value built by a lui/addiu pair, or None."""
    if (w_lui >> 26) != 0x0F or (w_add >> 26) != 0x09:
        return None
    imm = w_add & 0xFFFF
    if imm & 0x8000:
        imm -= 0x10000
    return (((w_lui & 0xFFFF) << 16) + imm) & 0xFFFFFFFF


def find_pairs(img, start, end):
    """Constants loaded by consecutive lui/addiu pairs in a code range."""
    out = []
    off = start
    while off < end:
        a, b = words(img, off, 2)
        v = lui_addiu(a, b)
        if v is not None and ((a >> 16) & 31) == ((b >> 16) & 31):
            out.append((off, v))
            off += 8
        else:
            off += 4
    return out


def main():
    src, dst = sys.argv[1], sys.argv[2]
    img = open(src, "rb").read()
    consts = [v for _, v in find_pairs(img, 0x620, 0x700)]
    # Expected order: dst1, src1, end1, dst2, src2, end2, bss start, bss end,
    # dst3, src3, end3 (run-time addresses).
    if len(consts) < 11:
        raise SystemExit("start-up code not recognised: %d constants" % len(consts))
    dst1, src1, end1, dst2, src2, end2, bss0, bss1, dst3, src3, end3 = consts[:11]
    blocks = [
        (dst1, src1 - FLASH_BASE, end1 - src1, 7),
        (dst2, src2 - FLASH_BASE, end2 - src2 + 4, 7),
        (dst3, src3 - FLASH_BASE, end3 - dst3, 7),
    ]
    for vma, off, size, _ in blocks:
        if not (SRAM_BASE <= vma < SRAM_BASE + SRAM_SIZE and 0 < off < len(img) and 0 < size < SRAM_SIZE):
            raise SystemExit("unexpected block vma=%#x off=%#x size=%#x" % (vma, off, size))

    segs = [(FLASH_BASE, 0, len(img), len(img), 5)]
    for vma, off, size, flags in blocks:
        segs.append((vma, off, size, size, flags))
    segs.append((bss0 + 4, None, 0, bss1 - bss0 - 4, 6))  # BSS
    segs.append((end3, None, 0, SRAM_BASE + SRAM_SIZE - end3, 6))  # stack

    ehsize, phentsize = 52, 32
    hdr_len = ehsize + phentsize * len(segs)
    pad = (-hdr_len) % 0x1000
    base_off = hdr_len + pad
    ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\0" * 8  # ELF32, big endian
    ehdr = ident + struct.pack(
        ">HHIIIIIHHHHHH", 2, 8, 1, FLASH_BASE + RESET_OFF, ehsize, 0,
        0x70001001,  # MIPS32R2, O32, noreorder
        ehsize, phentsize, len(segs), 0, 0, 0)
    phdrs = b""
    for vma, off, filesz, memsz, flags in segs:
        fileoff = base_off + (off if off is not None else len(img))
        phdrs += struct.pack(">IIIIIIII", 1, fileoff, vma, vma, filesz, memsz, flags, 4)
    with open(dst, "wb") as out:
        out.write(ehdr + phdrs + b"\0" * pad + img)
    for vma, off, filesz, memsz, flags in segs:
        print("%#010x..%#010x  file %-8s flags %d" % (
            vma, vma + memsz, "-" if off is None else hex(off), flags))


if __name__ == "__main__":
    main()
