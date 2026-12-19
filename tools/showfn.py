#!/usr/bin/env python3
"""Print functions from the pseudocode dump by entry address.

Usage: python3 -I showfn.py DECOMP ADDR [ADDR...] [--max N]
"""
import sys


def main():
    args = sys.argv[1:]
    limit = None
    if "--max" in args:
        i = args.index("--max")
        limit = int(args[i + 1])
        del args[i:i + 2]
    path, wanted = args[0], {a.lower().replace("0x", "").replace("fun_", "") for a in args[1:]}
    show = False
    n = 0
    for line in open(path, encoding="utf-8", errors="replace"):
        if line.startswith("//==== FUNC "):
            show = line.split()[2] in wanted
            n = 0
        if show:
            n += 1
            if limit is None or n <= limit:
                sys.stdout.write(line)
            elif n == limit + 1:
                sys.stdout.write("  ... (truncated)\n")


if __name__ == "__main__":
    main()
