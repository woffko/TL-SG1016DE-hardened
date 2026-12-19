#!/usr/bin/env python3
"""Numeric checks on the TL-SG1016DE v7 image (support for the static review).

  1. header: the image is protected by a plain CRC-32 only
  2. the web session cookie generator has no entropy and runs into a fixed
     point (function at 0xBFC3F290)

Also exports the helpers used by tp_rsa.py.

Usage: python3 -I tp_checks.py IMAGE
"""
import random
import struct
import sys
import zlib

DATA_VMA = 0xBF000400   # start-up code copies image offset 0x720 here
DATA_OFF = 0x720
CRC_SPAN = 0xF6FF0      # bytes after the 16-byte header covered by the CRC
KEY_CFG = b"Ei2HNryt8ysSdRRI54XNQHBEbOIRqNjQ"   # prefix of the 256-byte RC4 key
KEY_RSA = b"PKdhtXMmr18n2L9K88eMlGn7CcctT9Rw"   # prefix of the key hiding the RSA key


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


def full_key(img, prefix):
    pos = img.find(prefix)
    return img[pos:pos + 256]


def ram(img, addr, size):
    """Initial contents of a .data address."""
    off = DATA_OFF + addr - DATA_VMA
    return img[off:off + size]


def cookie_step(state, sock):
    x = ((sock + state) * 0x693DC8A + 0x1E240) & 0xFFFFFFFF
    return x, (x * 0xD0F44A + 0x5902D) & 0xFFFFFFFF


def rot16(v):
    return ((v >> 16) | (v << 16)) & 0xFFFFFFFF


def main():
    img = open(sys.argv[1], "rb").read()

    print("== header")
    crc, size, flags, magic = struct.unpack_from(">IIII", img, 0)
    calc = zlib.crc32(img[0x10:0x10 + CRC_SPAN]) & 0xFFFFFFFF
    print("crc=%08x size=%#x flags=%08x magic=%08x" % (crc, size, flags, magic))
    print("crc32 of the %#x bytes after the header = %08x -> %s"
          % (CRC_SPAN, calc, "matches" if calc == crc else "DIFFERS"))

    print("== session cookie generator")
    seed = struct.unpack(">I", ram(img, 0xBF001410, 4))[0]
    print("initial state (constant in the image): %#x" % seed)
    random.seed(1)
    seeds = [seed, 0, 0xFFFFFFFF] + [random.getrandbits(32) for _ in range(200)]
    for sock in range(8):
        finals, need = set(), 0
        for start in seeds:
            s, hist = start, []
            for _ in range(40):
                x, s = cookie_step(s, sock)
                hist.append((x, s))
            finals.add(hist[-1])
            need = max(need, 1 + next(i for i in range(40) if hist[i] == hist[-1]))
        (x, s), = finals
        print("socket %d: any state gives the same cookie after %d generations: "
              "H_P_SSID=tplink_%u<MAC><IP>%x" % (sock, need, rot16(x), rot16(s)))


if __name__ == "__main__":
    main()
