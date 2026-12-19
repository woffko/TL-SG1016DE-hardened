#!/usr/bin/env python3
"""Check every address in src/vendor.h against the vendor image.

    python3 -I sitecheck.py VENDOR.bin src/vendor.h [DECOMP]

The addresses were found by reading the code.  This script finds them again
from properties of the image itself (which strings a function loads, the
order of its calls, which variables it reads and writes), so a wrong number
in the header, or a different firmware build, is caught before anything is
built on it.

DECOMP is the pseudocode dump (work/decomp.c); it is used only for function
bounds in the check that the RAM given to the added code is unused.  Without
it that check is skipped and reported as such.

Exit status 0 when every check holds.
"""
import bisect
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deadram  # noqa: E402
import tpfw  # noqa: E402

TELNET_START = 0xBFC34190       # start of the telnet server; nothing calls it
STATE_SIZE = 64

LOADS = {32: "r", 33: "r", 35: "r", 36: "r", 37: "r", 40: "w", 41: "w", 43: "w", 9: "a", 13: "a"}

problems = []


def check(cond, text):
    print("  %s %s" % ("ok  " if cond else "FAIL", text))
    if not cond:
        problems.append(text)
    return cond


class Code:
    def __init__(self, img):
        self.img = img
        self.refs = tpfw.code_refs(img)
        # Function starts: every call target, and every other referenced
        # address (jump, loaded address, pointer in data) whose first
        # instruction makes a stack frame.
        starts = set()
        for t, sites in self.refs.items():
            if t & 3 or not img.has(t):
                continue
            w = img.word(t)
            if any(k == "jal" for _, k in sites) or (w >> 16 == 0x27BD and w & 0x8000):
                starts.add(t)
        self.starts = sorted(starts)

    def start_of(self, a):
        """The called function that contains address a."""
        i = bisect.bisect_right(self.starts, a) - 1
        return self.starts[i] if i >= 0 else None

    def end_of(self, a):
        i = bisect.bisect_right(self.starts, a)
        return self.starts[i] if i < len(self.starts) else a + 0x1000

    def first_return(self, a):
        """Address after the delay slot of the first 'jr ra' at or after a."""
        pc = a
        while self.img.word(pc) != tpfw.JR_RA:
            pc += 4
        return pc + 8

    def scan(self, lo, hi):
        """Events in [lo, hi): ('call', pc, target) and ('ref', pc, kind, addr)."""
        regs, out = {}, []
        for pc in range(lo, hi, 4):
            if not self.img.has(pc):
                break
            w = self.img.word(pc)
            op, rs, rt = w >> 26, (w >> 21) & 31, (w >> 16) & 31
            if op == 15:
                regs[rt] = (w & 0xFFFF) << 16
            elif op in LOADS and rs in regs:
                v = (regs[rs] + (w & 0xFFFF if op == 13 else tpfw.s16(w))) & 0xFFFFFFFF
                out.append(("ref", pc, LOADS[op], v))
            elif op == 3:
                out.append(("call", pc, tpfw.jump_target(pc, w)))
        return out

    def functions_loading(self, *texts):
        """Called functions that load the address of every given string."""
        found = None
        for text in texts:
            here = set()
            start = 0
            data = bytes(self.img.data)
            while True:
                off = data.find(text, start)
                if off < 0:
                    break
                start = off + 1
                if off and data[off - 1] != 0:
                    continue                      # not the start of a string
                for site, kind in self.refs.get(tpfw.FLASH_BASE + off, []):
                    if kind == "pair":
                        here.add(self.start_of(site))
            found = here if found is None else found & here
        return sorted(f for f in found if f is not None)


def defines(path):
    out = {}
    for m in re.finditer(r"^#define\s+([VH]_[A-Z0-9_]+)\s+0x([0-9a-fA-F]+)u", open(path).read(), re.M):
        out[m.group(1)] = int(m.group(2), 16)
    return out


def main():
    img = tpfw.Image.load(sys.argv[1])
    D = defines(sys.argv[2])
    decomp = sys.argv[3] if len(sys.argv) > 3 else None
    c = Code(img)
    used = set()

    def same(name, got, how):
        used.add(name)
        ok = got == D[name] if not isinstance(got, (list, set, tuple)) else list(got) == [D[name]]
        shown = got if not isinstance(got, (list, set, tuple)) else (list(got)[0] if len(got) == 1 else None)
        check(ok, "%-16s %#x  %s%s" % (name, D[name], how, "" if ok else " -> found %s" % (
            "%#x" % shown if shown is not None else [("%#x" % g) for g in got])))

    print("functions")
    same("V_HTTP_PARSE", c.functions_loading(b"boundary=\0", b"If-Modified-Since: \0"),
         "the only function that loads 'boundary=' and 'If-Modified-Since: '")
    same("V_DISPATCH", c.functions_loading(b"/arrow.gif\0", b"H_P_SSID=tplink_\0"),
         "the only function that loads '/arrow.gif' and the cookie name")
    same("V_LOGIN", c.functions_loading(b"cpassword\0", b"Login\0"),
         "the only function that loads 'cpassword' and 'Login'")
    page = c.functions_loading(b"var logonInfo = new Array(\n\0")
    same("V_LOGIN_PAGE", page, "the only function that loads 'var logonInfo = new Array('")

    # The response functions, from the order of the calls in the log-in page:
    # compare, clear, begin, status, format, header, printf, write, end.
    lp = D["V_LOGIN_PAGE"]
    ev = c.scan(lp, c.first_return(lp))
    order = list(dict.fromkeys(e[2] for e in ev if e[0] == "call"))
    check(len(order) == 9, "the log-in page calls nine different functions before it returns")
    if len(order) == 9:
        for name, idx, how in (("V_RESP_BEGIN", 2, "third"), ("V_RESP_STATUS", 3, "fourth"), ("V_RESP_HEADER", 5, "sixth"),
                               ("V_RESP_PRINTF", 6, "seventh"), ("V_RESP_WRITE", 7, "eighth"), ("V_RESP_END", 8, "last")):
            same(name, order[idx], "%s function the log-in page calls" % how)
    # A stronger tie for two of them: what is in a1 when they are called.
    def arg_before(target, text):
        want = tpfw.FLASH_BASE + bytes(img.data).find(text)
        for e in ev:
            if e[0] == "call" and e[2] == target:
                # the argument is set before the call or in its delay slot
                before = [r[3] for r in ev if r[0] == "ref" and r[2] == "a" and r[1] <= e[1] + 4]
                if before and before[-1] == want:
                    return True
        return False
    check(arg_before(D["V_RESP_HEADER"], b"Content-Type: text/html\0"), "  the header function is called with 'Content-Type: text/html'")
    check(arg_before(D["V_RESP_PRINTF"], b"<script>\n\0"), "  the printf function is called with '<script>'")

    # The two calls in the settings-restore handler that carry the 802.1Q
    # mode, and the defect: the first gets the address of a stack variable,
    # the second reads that variable in a later call of the handler.
    restore = c.start_of(0xBFC3DDF0)
    get_site, set_site = 0xBFC3DDF0, 0xBFC3DF0C
    check(c.start_of(set_site) == restore, "both 802.1Q calls are in one function (%#x)" % restore)
    same("V_VLAN_MODE_GET", tpfw.jump_target(get_site, img.word(get_site)), "called at %#x" % get_site)
    same("V_VLAN_MODE_SET", tpfw.jump_target(set_site, img.word(set_site)), "called at %#x" % set_site)
    def near(site, op, reg):
        for pc in (site + 4, site - 4, site - 8):
            w = img.word(pc)
            if w >> 26 == op and (w >> 21) & 31 == 29 and (w >> 16) & 31 == reg:
                return w & 0xFFFF
        return None
    a_get, a_set = near(get_site, 9, 4), near(set_site, 35, 4)
    check(a_get is not None and a_get == a_set,
          "  the first gets the address of the stack word at sp+%s, the second is given the value of that word" % a_get)

    print("variables")
    login = D["V_LOGIN"]
    lev = c.scan(login, c.end_of(login))
    w32 = [e[3] for e in lev if e[0] == "ref" and e[2] == "w" and img.word(e[1]) >> 26 == 43]
    w8 = [e[3] for e in lev if e[0] == "ref" and e[2] == "w" and img.word(e[1]) >> 26 == 40]
    w16 = [e[3] for e in lev if e[0] == "ref" and e[2] == "w" and img.word(e[1]) >> 26 == 41]
    same("V_SESSION_FLAG", sorted(set(w32)), "the only word the log-in function stores to")
    same("V_LOGIN_ERROR", sorted(set(w8)), "the only byte the log-in function stores to")
    check(sorted(set(w16)) == [D["V_SESSION_FLAG"] + 0x10], "  the idle counter is the halfword 16 bytes after the flag")
    # The address compared with the client address: loaded in the log-in
    # function, the log-in page and the gate.
    def loaded_in(lo, hi):
        return set(e[3] for e in c.scan(lo, hi) if e[0] == "ref" and e[2] == "a" and 0xBF000000 <= e[3] < 0xBF020000)
    gate = c.start_of(0xBFC3C938)             # the function that calls the dispatcher
    check(gate is not None and c.refs.get(gate) and all(k != "jal" for _, k in c.refs[gate]),
          "the dispatcher is called at 0xbfc3c938 from a function reached only through a pointer (%#x)" % gate)
    common = loaded_in(login, c.end_of(login)) & loaded_in(lp, c.first_return(lp)) & loaded_in(gate, 0xBFC3C938)
    same("V_SESSION_ADDR", sorted(common), "the only RAM address loaded by log-in, log-in page and gate alike")
    # The cookie the log-in page prints: loaded between 'Set-Cookie: ' and the next call.
    setc = tpfw.FLASH_BASE + bytes(img.data).find(b"Set-Cookie: \0")
    nxt, armed = None, False
    for e in ev:
        if e[0] == "ref" and e[3] == setc:
            armed = True
        elif armed and e[0] == "ref" and 0xBF000000 <= e[3] < 0xBF020000:
            nxt = e[3]
        elif armed and e[0] == "call":
            break
    same("V_COOKIE_NEXT", nxt, "the string the log-in page puts after 'Set-Cookie: '")
    # The cookie a request is compared with: loaded in the dispatcher right after the cookie name.
    disp = D["V_DISPATCH"]
    name_at = tpfw.FLASH_BASE + bytes(img.data).find(b"H_P_SSID=tplink_\0")
    dev = c.scan(disp, c.end_of(disp))
    want, armed = None, False
    for e in dev:
        if e[0] == "ref" and e[3] == name_at:
            armed = True
        elif armed and e[0] == "ref" and e[2] == "a" and 0xBF000000 <= e[3] < 0xBF020000:
            want = e[3]
            break
    same("V_COOKIE_WANT", want, "the first RAM string the dispatcher loads after the cookie name")
    check(D["V_COOKIE_WANT"] - D["V_COOKIE_NEXT"] == 100, "  the two cookie buffers are 100 bytes apart")
    # The reassembly buffer: the receive function is the one that calls the
    # parser; it loads the buffer, and stores its fill level 0x604 after it.
    callers = sorted(set(c.start_of(s) for s, k in c.refs[D["V_HTTP_PARSE"]] if k == "jal"))
    check(len(callers) == 1, "the parser is called from one function (%s)" % " ".join("%#x" % a for a in callers))
    rev = c.scan(callers[0], c.end_of(callers[0]))
    loaded = set(e[3] for e in rev if e[0] == "ref" and e[2] == "a")
    stored = set(e[3] for e in rev if e[0] == "ref" and e[2] == "w")
    used.add("V_REASM_BUF")
    check(D["V_REASM_BUF"] in loaded and D["V_REASM_BUF"] + 0x604 in stored,
          "V_REASM_BUF      %#x  loaded by the receive function, which keeps the fill level at +0x604" % D["V_REASM_BUF"])
    # The clock: the function that acknowledges the timer interrupt
    # (register 0xb800310c) increments two words.
    timer = [f for f in c.starts if 0xBF000000 <= f < 0xBF020000
             and any(e[0] == "ref" and e[3] == 0xB800310C for e in c.scan(f, c.end_of(f)))]
    clock = []
    for f in timer:
        e2 = c.scan(f, c.end_of(f))
        rd = [e[3] for e in e2 if e[0] == "ref" and e[2] == "r" and 0xBF000000 <= e[3] < 0xBF020000]
        wr = [e[3] for e in e2 if e[0] == "ref" and e[2] == "w"]
        clock = [a for a in dict.fromkeys(rd) if a in wr]
    check(len(timer) == 1 and len(clock) >= 2, "one function in RAM acknowledges the timer interrupt (%s)" % " ".join("%#x" % f for f in timer))
    if len(clock) >= 2:
        same("V_TICKS", clock[0], "the first word the timer interrupt reads and writes back")
        same("V_UPTIME_SEC", [a for a in clock if a != clock[0] and abs(a - clock[0]) == 4],
             "the word next to it that the interrupt also updates")

    print("the pattern filter of the device description handler")
    xs_site = 0xBFC3B9AC
    xs = tpfw.jump_target(xs_site, img.word(xs_site))
    check(c.start_of(xs_site) == D["V_DISPATCH"] and img.word(xs_site) >> 26 == 3 and img.word(xs_site + 4) == 0x8E040088,
          "the dispatcher calls it at %#x with the request text (lw a0,0x88(s0)) and keeps the request in s0" % xs_site)
    xev = c.scan(xs, c.end_of(xs))
    msgs = {}
    for text in (b"detect XSS pattern \n\0", b"No detect XSS pattern \n\0"):
        data = bytes(img.data)
        at = [i for i in range(len(data)) if data.startswith(text, i) and data[i - 1] == 0]
        msgs[text] = [tpfw.FLASH_BASE + i for i in at if any(e[0] == "ref" and e[3] == tpfw.FLASH_BASE + i for e in xev)]
    same("V_XSS_FOUND_MSG", msgs[b"detect XSS pattern \n\0"], "'detect XSS pattern' as that function loads it")
    same("V_XSS_NONE_MSG", msgs[b"No detect XSS pattern \n\0"], "'No detect XSS pattern' as that function loads it")
    # the table: the one address in the image's constant data the function copies from (0x54 bytes = 21 pointers)
    tabs = sorted(set(e[3] for e in xev if e[0] == "ref" and e[2] == "a" and 0xBFC08000 <= e[3] < 0xBFCE0000
                      and e[3] not in (D["V_XSS_FOUND_MSG"], D["V_XSS_NONE_MSG"])))
    same("V_XSS_PATTERNS", tabs, "the only other constant that function loads")
    pats = [img.cstr(img.word(D["V_XSS_PATTERNS"] + 4 * i), 40) for i in range(21)]
    check(pats[0] == b"<script>" and b"%3C" in pats and b'"' in pats and all(0 < len(x) < 32 for x in pats),
          "  21 pointers to short strings, the first is '<script>'")
    after = img.word(D["V_XSS_PATTERNS"] + 4 * 21)
    check(not (0xBFC08000 <= after < 0xBFCE0000 and img.cstr(after, 40) in pats), "  the word after the table is not another pattern")
    calls = [e[2] for e in xev if e[0] == "call"]
    # the console function is the one called right after each message is loaded
    con = set()
    for i, e in enumerate(xev):
        if e[0] == "ref" and e[3] in (D["V_XSS_FOUND_MSG"], D["V_XSS_NONE_MSG"]):
            near = [x for x in xev if x[0] == "call" and abs(x[1] - e[1]) <= 8]
            con.update(x[2] for x in near)
    same("V_CONSOLE_PRINTF", sorted(con), "the function called with those messages")

    print("memory for the added code")
    used.add("H_STATE")
    st = D["H_STATE"]
    bss0, bss1 = img.bss
    check(bss0 <= st and st + STATE_SIZE <= bss1, "H_STATE          %#x  lies in the area the start-up code clears (%#x..%#x)" % (st, bss0, bss1))
    hit = sorted(t for t in c.refs if st - 4 < t < st + STATE_SIZE)
    check(not hit, "  no instruction or data word in the image refers to an address inside it")
    if decomp:
        dead, runs = deadram.analyse(img, deadram.load_functions(decomp), [TELNET_START])
        inside = [r for r in runs if r[0] <= st and st + STATE_SIZE <= r[4]]
        check(bool(inside), "  it lies between RAM addresses that only the never-started telnet server loads"
              + (" (%#x .. next live address %#x)" % (inside[0][0], inside[0][4]) if inside else ""))
        if inside:
            buf = inside[0][1]            # the last dead address before it: start of the buffer
            check(buf <= st and st + STATE_SIZE <= buf + 0x200,
                  "  and inside the 512-byte buffer at %#x that only the telnet server clears and uses" % buf)
    else:
        print("  skip the check against the telnet server's code (no pseudocode dump given)")

    left = sorted(set(D) - used)
    check(not left, "every address in the header was checked" + ("; not checked: " + " ".join(left) if left else ""))
    print("\n%s (%d problems)" % ("all checks passed" if not problems else "FAILED", len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
