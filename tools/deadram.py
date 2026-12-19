#!/usr/bin/env python3
"""Find RAM that only never-executed code refers to.

Usage: python3 -I deadram.py IMAGE DECOMP ROOT [ROOT...]

ROOT is the entry of a function that nothing calls (for example the telnet
server start).  The script checks that claim, grows the set of functions that
are reachable only through the roots, and lists the RAM addresses that only
those functions load.  Addresses are found from lui/addiu pairs and data
words in the image itself; the pseudocode dump is used for function bounds.
"""
import bisect
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tpfw  # noqa: E402


def load_functions(decomp):
    """(start, size) of every function in the pseudocode dump."""
    funcs = []
    for line in open(decomp, encoding="utf-8", errors="replace"):
        if line.startswith("//==== FUNC "):
            p = line.split()
            funcs.append((int(p[2], 16), int(p[4].split("=")[1])))
    funcs.sort()
    return funcs


def analyse(img, funcs, roots):
    """Returns (dead functions, runs).  A run is (first, last, count, lo, hi):
    RAM addresses first..last are loaded only by dead code; lo and hi are the
    nearest addresses below and above that live code loads."""
    size = dict(funcs)
    starts = [f for f, _ in funcs]

    def owner(a):
        i = bisect.bisect_right(starts, a) - 1
        if i >= 0 and starts[i] <= a < starts[i] + size[starts[i]]:
            return starts[i]
        return None

    refs = tpfw.code_refs(img)
    for r in roots:
        if refs.get(r):
            raise SystemExit("root %#x is referenced: %s" % (r, refs[r][:4]))

    # Everything reachable from the roots.
    out_edges = {}
    for t, sites in refs.items():
        if t in size:
            for s, kind in sites:
                o = owner(s)
                if o is not None:
                    out_edges.setdefault(o, set()).add(t)
    reach, todo = set(), list(roots)
    while todo:
        f = todo.pop()
        if f in reach:
            continue
        reach.add(f)
        todo.extend(out_edges.get(f, ()))

    # Keep only functions whose every reference comes from the kept set.
    dead = set(reach)
    changed = True
    while changed:
        changed = False
        for f in sorted(dead):
            for s, kind in refs.get(f, []):
                if owner(s) not in dead:
                    dead.discard(f)
                    changed = True
                    break

    ram_dead, ram_live = set(), set()
    for t, sites in refs.items():
        if not (tpfw.SRAM_BASE <= t < tpfw.SRAM_BASE + tpfw.SRAM_SIZE):
            continue
        for s, kind in sites:
            (ram_dead if owner(s) in dead else ram_live).add(t)
    only = sorted(ram_dead - ram_live)
    live = sorted(ram_live)
    # Group into runs bounded by the nearest live address on each side.
    runs = []
    for a in only:
        i = bisect.bisect_left(live, a)
        lo = live[i - 1] if i else tpfw.SRAM_BASE
        hi = live[i] if i < len(live) else tpfw.SRAM_BASE + tpfw.SRAM_SIZE
        if runs and runs[-1][1] == lo and runs[-1][2] == hi:
            runs[-1][3].append(a)
        else:
            runs.append([a, lo, hi, [a]])
    return dead, [(m[0], m[-1], len(m), lo, hi) for _, lo, hi, m in runs]


def main():
    img = tpfw.Image.load(sys.argv[1])
    funcs = load_functions(sys.argv[2])
    dead, runs = analyse(img, funcs, [int(a, 16) for a in sys.argv[3:]])
    print("functions reachable only through the roots: %d" % len(dead))
    print(" ".join("%x" % f for f in sorted(dead)))
    print("RAM address runs loaded only by that code: %d" % len(runs))
    for first, last, count, lo, hi in runs:
        print("  %#x..%#x  (%d addresses; live below %#x, live above %#x, gap %d bytes)" % (
            first, last, count, lo, hi, hi - first))


if __name__ == "__main__":
    main()
