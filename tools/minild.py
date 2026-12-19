#!/usr/bin/env python3
"""Compile src/harden.c for the switch and place it at a fixed address.

No MIPS linker is installed here, and the job is small: one relocatable
object, code and constants only, three relocation types.  build() returns
the bytes to store at BASE and the addresses of the global functions.

    python3 -I minild.py SRC.c BASE_HEX OUT.bin      (also prints the symbols)
"""
import os
import struct
import subprocess
import sys

CFLAGS = [
    "--target=mips-unknown-none-elf", "-march=mips32", "-mabi=32", "-EB",
    "-msoft-float", "-mno-abicalls", "-fno-pic", "-G0", "-ffreestanding",
    "-nostdlib", "-fno-builtin", "-Os", "-fno-jump-tables",
    "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
    "-fomit-frame-pointer", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror",
]

R_MIPS_32, R_MIPS_26, R_MIPS_HI16, R_MIPS_LO16 = 2, 4, 5, 6
SHT_PROGBITS, SHT_SYMTAB, SHT_NOBITS, SHT_REL = 1, 2, 8, 9
SHF_WRITE, SHF_ALLOC, SHF_EXEC = 1, 2, 4


def s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def compile_c(src, obj, clang="clang"):
    os.makedirs(os.path.dirname(obj), exist_ok=True)
    subprocess.run([clang] + CFLAGS + ["-c", src, "-o", obj], check=True)


def link(obj_bytes, base):
    d = obj_bytes
    if d[:6] != b"\x7fELF\x01\x02":
        raise SystemExit("not a big-endian ELF32 object")
    e_type, e_machine = struct.unpack_from(">HH", d, 16)
    if e_type != 1 or e_machine != 8:
        raise SystemExit("not a MIPS relocatable object")
    e_shoff, = struct.unpack_from(">I", d, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(">HHH", d, 46)
    secs = []
    for i in range(e_shnum):
        name, typ, flags, addr, off, size, lnk, info, align, entsize = struct.unpack_from(
            ">10I", d, e_shoff + i * e_shentsize)
        secs.append(dict(name=name, type=typ, flags=flags, off=off, size=size,
                         link=lnk, info=info, align=max(align, 1), entsize=entsize))
    strtab = secs[e_shstrndx]

    def cstr(sec, o):
        s = sec["off"] + o
        return d[s:d.index(b"\0", s)].decode()

    for s in secs:
        s["name"] = cstr(strtab, s["name"])

    # Layout: executable sections first, then read-only data.
    keep = [s for s in secs if s["type"] == SHT_PROGBITS and s["flags"] & SHF_ALLOC and s["size"]]
    for s in secs:
        if s["flags"] & SHF_WRITE and s["size"]:
            raise SystemExit("writable section %s (%d bytes): the code runs from flash" % (s["name"], s["size"]))
        if s["type"] == SHT_NOBITS and s["size"]:
            raise SystemExit("section %s needs RAM" % s["name"])
    keep.sort(key=lambda s: 0 if s["flags"] & SHF_EXEC else 1)
    out = bytearray()
    for s in keep:
        if s["name"] == ".pdr":
            continue
        while (base + len(out)) % max(s["align"], 4):
            out.append(0)
        s["addr"] = base + len(out)
        out += d[s["off"]:s["off"] + s["size"]]
    while len(out) % 4:
        out.append(0)

    symsec = next(s for s in secs if s["type"] == SHT_SYMTAB)
    symstr = secs[symsec["link"]]
    syms = []
    for i in range(symsec["size"] // 16):
        name, value, size, info, other, shndx = struct.unpack_from(">IIIBBH", d, symsec["off"] + i * 16)
        syms.append(dict(name=cstr(symstr, name), value=value, info=info, shndx=shndx))

    def sym_addr(i):
        s = syms[i]
        if s["shndx"] == 0 or s["shndx"] >= 0xFF00:
            raise SystemExit("undefined or special symbol %r" % s["name"])
        sec = secs[s["shndx"]]
        if "addr" not in sec:
            raise SystemExit("symbol %r lives in dropped section %s" % (s["name"], sec["name"]))
        return sec["addr"] + s["value"]

    def rd(a):
        return struct.unpack_from(">I", out, a - base)[0]

    def wr(a, w):
        struct.pack_into(">I", out, a - base, w & 0xFFFFFFFF)

    counts = {}
    for rs in secs:
        if rs["type"] != SHT_REL:
            continue
        target = secs[rs["info"]]
        if "addr" not in target:
            continue
        pending = []                     # (address, symbol index) of HI16 waiting for a LO16
        for i in range(rs["size"] // 8):
            r_off, r_info = struct.unpack_from(">II", d, rs["off"] + i * 8)
            typ, si = r_info & 0xFF, r_info >> 8
            a = target["addr"] + r_off
            S = sym_addr(si)
            w = rd(a)
            counts[typ] = counts.get(typ, 0) + 1
            if typ == R_MIPS_32:
                wr(a, w + S)
            elif typ == R_MIPS_26:
                dest = S + ((w & 0x03FFFFFF) << 2)
                if (dest ^ (a + 4)) & 0xF0000000 or dest & 3:
                    raise SystemExit("jump out of range at %#x" % a)
                wr(a, (w & 0xFC000000) | ((dest >> 2) & 0x03FFFFFF))
            elif typ == R_MIPS_HI16:
                pending.append((a, si))
            elif typ == R_MIPS_LO16:
                lo = s16(w)
                for ha, hsi in [p for p in pending if p[1] == si]:
                    hw = rd(ha)
                    val = S + ((hw & 0xFFFF) << 16) + lo
                    wr(ha, (hw & 0xFFFF0000) | (((val + 0x8000) >> 16) & 0xFFFF))
                pending = [p for p in pending if p[1] != si]
                wr(a, (w & 0xFFFF0000) | ((S + lo) & 0xFFFF))
            else:
                raise SystemExit("relocation type %d is not handled" % typ)
        if pending:
            raise SystemExit("HI16 without LO16 in %s" % rs["name"])

    exports = {}
    for i, s in enumerate(syms):
        if (s["info"] >> 4) == 1 and (s["info"] & 15) in (1, 2) and s["shndx"] not in (0,) and s["shndx"] < 0xFF00:
            exports[s["name"]] = sym_addr(i)
    layout = [(s["name"], s["addr"], s["size"]) for s in keep if "addr" in s]
    return bytes(out), exports, layout, counts


def build(src, base, workdir):
    obj = os.path.join(workdir, os.path.splitext(os.path.basename(src))[0] + ".o")
    compile_c(src, obj)
    with open(obj, "rb") as f:
        return link(f.read(), base)


def main():
    src, base, dst = sys.argv[1], int(sys.argv[2], 16), sys.argv[3]
    blob, exports, layout, counts = build(src, base, os.path.dirname(os.path.abspath(dst)))
    with open(dst, "wb") as f:
        f.write(blob)
    for name, addr, size in layout:
        print("%-18s %#x  %d bytes" % (name, addr, size))
    for name, addr in sorted(exports.items(), key=lambda kv: kv[1]):
        print("  %#x %s" % (addr, name))
    print("relocations:", counts, "total", len(blob), "bytes")


if __name__ == "__main__":
    main()
