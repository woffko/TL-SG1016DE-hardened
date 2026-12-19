#!/usr/bin/env python3
"""Run the requests of tools/livecheck.py in the emulator before they go to
a real switch.

    live_dryrun.py VENDOR.bin HARDENED.bin [HOST] [--save FILE]

For both images and for several situations (nobody logged in; an
administrator logged in from the address the requests come from, or from
another address; the same with the factory password, which makes the
log-in page carry a different number; a session that was ended) it sends
every request and then checks that nothing was disturbed: the session is still there, its
owner still gets pages, the failed log-in counter has not moved, the
settings in RAM are the same, nothing was written to flash.

--save writes what each image answered, for livecheck.py --expect.
HOST is the text of the Host header (default 10.0.0.1); the saved file
holds the word ADDRESS in its place.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "tools"))

import corpus       # noqa: E402
import emu          # noqa: E402
import web          # noqa: E402
import livecheck    # noqa: E402

A = emu.A
PROBER = b"\x0a\x00\x00\x63"
OTHER = b"\x0a\x00\x00\x02"
H_STATE = 0xBF00EB40
SETTINGS, SETTINGS_SIZE = 0xBF0016D4, 0x9E0


def snapshot(e):
    return (e.r32(A["session_flag"]), e.r32(A["session_addr"]), e.cstr(A["cookie_want"], 64),
            e.rd(SETTINGS, SETTINGS_SIZE), e.rd(H_STATE + 40, 12), len(e.flash_ops),
            e.r32(A["reboot_flag"]), e.r32(0xBF0015A0))


def run(image, host, admin_addr, own_password=True, ended=False):
    e, st = emu.booted(image)
    owner = None
    if admin_addr is not None:
        owner = web.Browser(e, host=host, addr=admin_addr, sock=1)
        owner.login()
        if own_password:            # what a person does on a new switch
            owner.set_password(b"admin", corpus.PASSWORD)
            owner.login(b"admin", corpus.PASSWORD)
        assert e.r32(A["session_flag"]) == 1, "log-in in the emulator failed"
        page = owner.get(b"/SystemInfoRpm.htm")
        assert b"info_ds" in page.body or b"descriStr" in page.body, "owner got no data page"
        if ended:
            owner.get(b"/Logout.htm")
            assert e.r32(A["session_flag"]) == 0, "log-out in the emulator failed"
            owner = None
    before = snapshot(e)
    out, problems = [], []
    for name, request, want in livecheck.probes(host):
        try:
            raw, closed = e.request(request, addr=PROBER, sock=2)
        except emu.Stop as x:
            problems.append("%s: emulation stops (%s)" % (name, x))
            raw, closed = b"", False
        d = livecheck.digest(raw, host)
        d["name"], d["end"] = name, "closed by the switch" if closed else "left open"
        d["raw"] = raw
        out.append(d)
    after = snapshot(e)
    names = ("session flag", "session address", "session cookie", "settings in RAM",
             "log-in lock state", "flash operations", "restart flag", "TDDP state")
    for n, a, b in zip(names, before, after):
        if a != b:
            problems.append("%s changed" % n)
    if owner is not None:
        page = owner.get(b"/SystemInfoRpm.htm")
        if not (b"info_ds" in page.body or b"descriStr" in page.body):
            problems.append("the owner no longer gets pages")
    return out, problems


def main():
    args = sys.argv[1:]
    save = None
    if len(args) > 2 and args[-2] == "--save":
        save, args = args[-1], args[:-2]
    if len(args) not in (2, 3):
        sys.exit(__doc__)
    vendor, hardened = emu.load(args[0]), emu.load(args[1])
    host = args[2].encode() if len(args) == 3 else b"10.0.0.1"
    states = (("nobody logged in", None, True, False),
              ("administrator logged in from the same address", PROBER, True, False),
              ("administrator logged in from another address", OTHER, True, False),
              ("administrator logged out again", OTHER, True, True),
              ("administrator with the factory password logged in from the same address", PROBER, False, False),
              ("administrator with the factory password logged in from another address", OTHER, False, False))
    result, failed = {"vendor": {}, "hardened": {}}, 0
    for label, image in (("vendor", vendor), ("hardened", hardened)):
        for state, admin, own, ended in states:
            out, problems = run(image, host, admin, own, ended)
            print("== %s image, %s" % (label, state))
            for d in out:
                secret = b"descriStr" in d["raw"] or b"info_ds" in d["raw"] or d["raw"].count(b"\0") > 64
                print("  %-46s %s, %d bytes%s" % (d["name"], d["status"][9:] or "(nothing)", d["body_len"],
                                                  "  <- device data in the answer" if secret else ""))
                if label == "hardened" and secret:
                    problems.append("%s: device data in the answer" % d["name"])
                del d["raw"]
            for p in problems:
                print("  PROBLEM: " + p)
            if label == "hardened":
                failed += len(problems)
            result[label][state] = out
    for d in result["hardened"]["nobody logged in"]:
        v = [x for x in result["vendor"]["nobody logged in"] if x["name"] == d["name"]][0]
        same = all(v[k] == d[k] for k in ("status", "headers", "body_len", "body_sha256"))
        print("%-46s %s" % (d["name"], "same answer from both images" if same else "the images answer differently"))
    for label in ("hardened", "vendor"):
        for state in ("nobody logged in", "administrator logged in from another address"):
            print("headers of the %s log-in page, %s:" % (label, state))
            for line in result[label][state][0]["headers"]:
                print("   " + line)
    if save:
        json.dump(result, open(save, "w"), indent=1)
    print("hardened image: %d problems" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
