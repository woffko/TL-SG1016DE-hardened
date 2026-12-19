#!/usr/bin/env python3
"""Recover the RSA key that the TL-SG1016DE v7 firmware uses to decrypt the
session key of the UDP 29808 protocol (command 0x210), and test it.

Prints only whether the key works and its size, never the key itself.

Usage: python3 -I tp_rsa.py IMAGE
"""
import base64
import struct
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from tp_checks import KEY_RSA, full_key, ram, rc4  # noqa: E402


def main():
    img = open(sys.argv[1], "rb").read()
    k = full_key(img, KEY_RSA)
    a = rc4(k, ram(img, 0xBF0015A4, 0x80))
    b = rc4(k, ram(img, 0xBF001628, 0x80))
    pos = img.find(b"BgIAAACkAABSU0Ex")
    blob = base64.b64decode(img[pos:img.find(b"\0", pos)])
    n_pub = int.from_bytes(blob[20:148], "little")
    print("public blob modulus: %d bits, odd=%s" % (n_pub.bit_length(), n_pub & 1))
    m = 0x1234567
    for oa in ("big", "little"):
        for ob in ("big", "little"):
            va, vb = int.from_bytes(a, oa), int.from_bytes(b, ob)
            for label, n, d in (("A=n B=d", va, vb), ("A=d B=n", vb, va)):
                if n & 1 and n.bit_length() > 1000 and pow(pow(m, 65537, n), d, n) == m:
                    print("WORKING PAIR: %s, A %s endian, B %s endian, modulus %d bits, "
                          "equals public blob modulus: %s" % (label, oa, ob, n.bit_length(), n == n_pub))
    print("A bits big/little: %d/%d  B bits big/little: %d/%d" % (
        int.from_bytes(a, "big").bit_length(), int.from_bytes(a, "little").bit_length(),
        int.from_bytes(b, "big").bit_length(), int.from_bytes(b, "little").bit_length()))


if __name__ == "__main__":
    main()
