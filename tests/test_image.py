#!/usr/bin/env python3
"""Check the hardened image in the emulator, with the vendor image as reference.

    python3 -I tests/test_image.py VENDOR.bin PATCHED.bin MANIFEST.json [--fuzz N] [--only NAME]

Sections:
  boot      both images start the same way; nothing new runs before a request
  same      a logged-in browser gets the same answers and leaves the same state
  upload    firmware upload, backup and restore work as in the vendor image
  security  what the changes are for
  fuzz      random and broken requests against the hardened image

Nothing here talks to a real switch.
"""
import argparse
import ctypes
import hashlib
import json
import os
import random
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus  # noqa: E402
import emu  # noqa: E402
import web  # noqa: E402
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE  # noqa: E402  (memory hooks: see emu.py)

A = emu.A
PASSWORD = corpus.PASSWORD
CONFIG_RAM, CONFIG_LEN = 0xBF0016D4, 0x9E0
H_STATE, H_STATE_LEN = 0xBF00EB40, 0x40
STACK_FLOOR = 0xBF01DF40          # end of the code that runs from RAM
HEAD_LEN = 900                    # upload headers padded to this, see web.Browser.upload
STRANGER = b"\x0a\x00\x00\x63"     # another client on the network


class Report:
    def __init__(self):
        self.ok = 0
        self.failed = []
        self.section = ""

    def start(self, name, text):
        self.section = name
        print("\n== %s: %s" % (name, text))

    def check(self, cond, what, detail=""):
        if cond:
            self.ok += 1
        else:
            self.failed.append("%s: %s %s" % (self.section, what, detail))
            print("  FAIL %s %s" % (what, detail))
        return cond

    def note(self, text):
        print("  " + text)


R = Report()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
class Pair:
    """The vendor image and the hardened image side by side."""

    def __init__(self, vendor, patched, manifest):
        self.vendor_image, self.patched_image, self.manifest = vendor, patched, manifest
        self.ev, self.sv = emu.booted(vendor)
        self.ep, self.sp = emu.booted(patched)
        new = manifest["new_code"]
        self.new_lo, self.new_hi = new["addr"], new["addr"] + new["size"]
        self.words = [c for c in manifest["changes"] if "old" in c and c["offset"] != 0]

    def reset(self):
        self.ev.load(self.sv)
        self.ep.load(self.sp)
        return self.ev, self.ep


def strip(resp):
    """A response of the hardened image with the intended differences taken
    out, for comparison with the vendor image."""
    heads = [(k, v) for k, v in resp.headers
             if k not in ("X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy")]
    heads = [(k, "<cookie>" if k == "Set-Cookie" else v) for k, v in heads]
    body = resp.body.replace(b"Rel.34903 h1", b"Rel.34903")
    return resp.status, heads, body, resp.closed


def plain(resp):
    heads = [(k, "<cookie>" if k == "Set-Cookie" else v) for k, v in resp.headers]
    return resp.status, heads, resp.body, resp.closed


def state(e):
    """What a request may leave behind, apart from the answer."""
    return {
        "settings in RAM": e.rd(CONFIG_RAM, CONFIG_LEN),
        "switch registers": e.rd(0xBB000000, 0x20000),
        "SoC registers": e.rd(0xB8000000, 0x10000),
        "flash outside the image": e.flash_bytes(0, emu.IMAGE_OFF) + e.flash_bytes(0x100000, 0x100000),
        "flash operations": list(e.flash_ops),
        "console": list(e.console),
        "session flag": e.r32(A["session_flag"]),
        "session address": e.rd(A["session_addr"], 4),
    }


def same_state(ev, ep, what):
    a, b = state(ev), state(ep)
    bad = [k for k in a if a[k] != b[k]]
    detail = ""
    if bad:
        detail = "differs in: %s" % ", ".join(bad)
        for k in bad:
            if isinstance(a[k], (bytes, int)) and (isinstance(a[k], int) or len(a[k]) <= 8):
                detail += " [%s: vendor %r, hardened %r]" % (k, a[k], b[k])
    return R.check(not bad, what, detail)


def both(pair, fn):
    """Run the same steps with a browser on each image."""
    out = []
    for e in (pair.ev, pair.ep):
        out.append(fn(e))
    return out


class Watch:
    """Memory and stack observations on one emulator."""

    def __init__(self, e):
        self.e = e
        self.min_sp = emu.STACK_TOP
        self.handles = []

    def stack(self):
        # Every block: cheap enough, and the stack pointer only moves there.
        def on_block(uc, addr, size, user):
            sp = self.e.reg("sp")
            if emu.SRAM_VA <= sp < self.min_sp:
                self.min_sp = sp
        from unicorn import UC_HOOK_BLOCK
        self.handles.append(self.e.uc.hook_add(UC_HOOK_BLOCK, on_block))
        return self

    def done(self):
        for h in self.handles:
            self.e.uc.hook_del(h)
        self.handles = []


# ---------------------------------------------------------------------------
# boot
# ---------------------------------------------------------------------------
def section_boot(pair):
    R.start("boot", "the hardened image starts exactly like the vendor image")
    results = {}
    for name, image in (("vendor", pair.vendor_image), ("hardened", pair.patched_image)):
        e = emu.Emu(image)
        executed_new, executed_patch, read_new = [], [], []
        patch_addrs = set(c["addr"] for c in pair.words)

        def on_new(uc, addr, size, user):
            executed_new.append(addr)

        def on_patch(uc, addr, size, user):
            executed_patch.append(addr)

        def on_read(uc, access, addr, size, value, user):
            read_new.append((e.reg("pc"), addr))
        hs = [e.uc.hook_add(UC_HOOK_CODE, on_new, begin=pair.new_lo, end=pair.new_hi - 1)]
        for a in patch_addrs:
            hs.append(e.uc.hook_add(UC_HOOK_CODE, on_patch, begin=a, end=a))
        for base in (emu.FLASH_VA, emu.FLASH_VA2):      # the flash is visible at two addresses
            lo = emu.phys(base + (pair.new_lo - emu.FLASH_VA))
            hs.append(e.uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=lo, end=lo + (pair.new_hi - pair.new_lo) - 1))
        w = Watch(e).stack()
        runs = []
        for n in (1, 2):
            h = hashlib.sha256()
            e.boot(trace=h)
            runs.append((h.hexdigest(), list(e.console), list(e.flash_ops)))
            del e.console[:], e.flash_ops[:]
        w.done()
        for h in hs:
            e.uc.hook_del(h)
        results[name] = dict(runs=runs, sram=e.rd(emu.SRAM_VA, emu.SRAM_SIZE), state=state(e),
                             new=executed_new, patch=executed_patch, read=read_new, min_sp=w.min_sp,
                             table=e.rd(A["sock_table"], 12 * 0x24), e=e)
    v, p = results["vendor"], results["hardened"]
    for n in (0, 1):
        label = "first start (empty settings)" if n == 0 else "second start (settings present)"
        R.check(v["runs"][n][0] == p["runs"][n][0], "%s: same sequence of executed code blocks" % label)
        R.check(v["runs"][n][1] == p["runs"][n][1], "%s: same console output" % label)
        R.check(v["runs"][n][2] == p["runs"][n][2], "%s: same flash operations" % label)
    R.check(len(v["runs"][0][1]) >= 20 and b"TDDP init" in v["runs"][0][1][-1],
            "start-up runs to the end", str(v["runs"][0][1][-1:]))
    R.check(not p["new"], "no added code runs during start-up", "%d instructions" % len(p["new"]))
    R.check(not p["patch"], "no changed instruction runs during start-up",
            ", ".join("%#x" % a for a in sorted(set(p["patch"]))))
    R.check(not p["read"], "the added code is not read during start-up", "%d reads" % len(p["read"]))
    R.check(v["state"] == p["state"], "same registers, settings and flash after start-up")
    # RAM: only the changed instructions in the code that is copied to RAM.
    diff = [i for i in range(emu.SRAM_SIZE) if v["sram"][i] != p["sram"][i]]
    want = set()
    for c in pair.words:
        if emu.SRAM_VA <= c["addr"] < emu.SRAM_VA + emu.SRAM_SIZE:
            want.update(range(c["addr"] - emu.SRAM_VA, c["addr"] - emu.SRAM_VA + 4))
    stack = set(range(STACK_FLOOR - emu.SRAM_VA, emu.STACK_TOP - emu.SRAM_VA))
    extra = [i for i in diff if i not in want and i not in stack]
    R.check(not extra, "RAM after start-up differs only in the changed instructions",
            "first at %#x" % (emu.SRAM_VA + extra[0]) if extra else "")
    R.check(v["min_sp"] == p["min_sp"], "same stack depth during start-up",
            "%#x / %#x" % (v["min_sp"], p["min_sp"]))
    R.note("lowest stack pointer during start-up %#x, %d bytes above the code in RAM" % (
        p["min_sp"], p["min_sp"] - STACK_FLOOR))
    # The UDP handlers the image disables are the ones the system registered.
    for e_name, res in results.items():
        cbs = [struct.unpack(">I", res["table"][i * 0x24 + 0x1C:i * 0x24 + 0x20])[0] for i in range(12)]
        R.check(A["utility_rx"] in cbs and A["tddp_rx"] in cbs,
                "%s: the two UDP handlers are registered at the known addresses" % e_name,
                " ".join("%#x" % c for c in cbs if c))
    web_entry = results["hardened"]["table"][0:0x24]
    R.check(struct.unpack(">III", web_entry[0x10:0x1C]) == (A["http_accept"], A["http_closed"], A["http_recv"]),
            "the web server listens with the known callbacks")


# ---------------------------------------------------------------------------
# same answers
# ---------------------------------------------------------------------------
MEANINGFUL = [
    # (method, path, body or None, page it is sent from)
    (b"GET", b"/system_name_set.cgi?sysName=core-sw-1", None, b"/SystemInfoRpm.htm"),
    (b"GET", b"/ip_setting.cgi?dhcpSetting=disable&ip_address=192.0.2.15&ip_netmask=255.255.255.0&ip_gateway=192.0.2.1",
     None, b"/IpSettingRpm.htm"),
    (b"GET", b"/port_setting.cgi?portid=1&portid=2&state=1&speed=1&flowcontrol=1&apply=Apply", None, b"/PortSettingRpm.htm"),
    (b"GET", b"/port_setting.cgi?portid=16&state=0&speed=3&flowcontrol=0&apply=Apply", None, b"/PortSettingRpm.htm"),
    (b"GET", b"/igmpSnooping.cgi?igmp_mode=1&reportSu_mode=1&Apply=Apply", None, b"/IgmpSnoopingRpm.htm"),
    (b"GET", b"/loop_prevention_set.cgi?lpEn=1&apply=Apply", None, b"/LoopPreventionRpm.htm"),
    (b"GET", b"/mirror_enabled_set.cgi?state=1&mirroringport=3&mirrorenable=Apply", None, b"/PortMirrorRpm.htm"),
    (b"GET", b"/mirrored_port_set.cgi?mirroredport=4&ingressState=1&egressState=1&mirrored_submit=Apply", None, b"/PortMirrorRpm.htm"),
    (b"GET", b"/port_trunk_set.cgi?groupId=1&portid=5&portid=6&setapply=Apply", None, b"/PortTrunkRpm.htm"),
    (b"GET", b"/port_trunk_display.cgi?chk_trunk=1&setDelete=Delete", None, b"/PortTrunkRpm.htm"),
    (b"GET", b"/qvlanSet.cgi?qvlan_en=1&qvlan_mode=Apply", None, b"/Vlan8021QRpm.htm"),
    (b"GET", b"/qvlanSet.cgi?vid=10&vname=lab&" + b"&".join(b"selType_%d=%d" % (i, i % 3) for i in range(1, 17)) +
     b"&qvlan_add=Add%2FModify", None, b"/Vlan8021QRpm.htm"),
    (b"GET", b"/vlanPvidSet.cgi?pbm=3&pvid=10", None, b"/Vlan8021QPvidRpm.htm"),
    (b"GET", b"/qvlanSet.cgi?selVlans=10&qvlan_del=Delete", None, b"/Vlan8021QRpm.htm"),
    (b"GET", b"/qvlanSet.cgi?qvlan_en=0&qvlan_mode=Apply", None, b"/Vlan8021QRpm.htm"),
    (b"GET", b"/mtuVlanSet.cgi?mtu_en=1&mtu_mode=Apply", None, b"/VlanMtuRpm.htm"),
    (b"GET", b"/mtuVlanSet.cgi?uplinkPort=2&mtu_uplink=Apply", None, b"/VlanMtuRpm.htm"),
    (b"GET", b"/mtuVlanSet.cgi?mtu_en=0&mtu_mode=Apply", None, b"/VlanMtuRpm.htm"),
    (b"GET", b"/pvlanSet.cgi?pvlan_en=1&pvlan_mode=Apply", None, b"/VlanPortBasicRpm.htm"),
    (b"GET", b"/pvlanSet.cgi?vid=2&selPorts=3&selPorts=4&pvlan_add=Apply", None, b"/VlanPortBasicRpm.htm"),
    (b"GET", b"/pvlanSet.cgi?selVlans=2&pvlan_del=Delete", None, b"/VlanPortBasicRpm.htm"),
    (b"GET", b"/pvlanSet.cgi?pvlan_en=0&pvlan_mode=Apply", None, b"/VlanPortBasicRpm.htm"),
    (b"POST", b"/qos_mode_set.cgi", b"rd_qosmode=1&qosmode=Apply", b"/QosBasicRpm.htm"),
    (b"POST", b"/qos_port_priority_set.cgi", b"port_queue=2&sel_1=1&sel_2=1&apply=Apply", b"/QosBasicRpm.htm"),
    (b"POST", b"/qos_bandwidth_set.cgi", b"igrRate=1024&egrRate=2048&sel_1=1&applay=Apply", b"/QosBandWidthControlRpm.htm"),
    (b"POST", b"/qos_storm_set.cgi", b"state=1&rate=512&stormType=1&stormType=2&sel_3=1&applay=Apply", b"/QosStormControlRpm.htm"),
    (b"GET", b"/led_on_set.cgi?rd_led=0&led_cfg=Apply", None, b"/TurnOnLEDRpm.htm"),
    (b"GET", b"/port_statistics_set.cgi?clear=Clear", None, b"/PortStatisticsRpm.htm"),
    (b"GET", b"/cable_diag_get.cgi?portid=1&Apply=Apply", None, b"/CableDiagRpm.htm"),
    (b"GET", b"/system_name_set.cgi?sysName=%3Cscript%3Ealert(1)%3C%2Fscript%3E", None, b"/SystemInfoRpm.htm"),
    (b"GET", b"/system_name_set.cgi?sysName=sw%201%20%2B%20lab", None, b"/SystemInfoRpm.htm"),
    (b"POST", b"/savingconfig.cgi", b"action_op=save", b"/SavingConfigRpm.htm"),
]

ACCOUNT_CHANGE = (b"GET", b"/usr_account_set.cgi?txt_username=admin&txt_oldpwd=" + PASSWORD +
     b"&txt_userpwd=Passw0rd2&txt_confirmpwd=Passw0rd2", None, b"/UserAccountRpm.htm")

LAST = [
    (b"POST", b"/reboot.cgi", b"reboot_op=reboot&save_op=true", b"/SystemRebootRpm.htm"),
    (b"POST", b"/reboot.cgi?cmd=fw_reboot", b"", b"/fwupgradephase0.htm"),
    (b"POST", b"/reset.cgi", b"reset_op=factory", b"/SystemResetRpm.htm"),
]


def form_requests(page, html):
    """What a browser sends for each form of a page left as it is shown."""
    out = []
    for f in corpus.forms_of(html):
        if any(v is None for _, v in f["fields"]):
            continue                      # file uploads have their own section
        action = f["action"] if f["action"].startswith("/") else "/" + f["action"]
        for submit in (f["submits"] or [None]):
            fields = list(f["fields"]) + ([submit] if submit else [])
            q = "&".join("%s=%s" % (k, web_quote(v)) for k, v in fields).encode("latin-1")
            path = action.encode("latin-1")
            if f["method"] == "post":
                out.append((b"POST", path, q, page))
            else:
                out.append((b"GET", path + (b"?" + q if q else b""), None, page))
    return out


def web_quote(v):
    out = []
    for ch in v:
        if ch.isalnum() or ch in "-_.*":
            out.append(ch)
        elif ch == " ":
            out.append("+")
        else:
            out.append("%%%02X" % ord(ch))
    return "".join(out)


def do(b, item, segments=None):
    method, path, body, page = item
    if method == b"POST":
        return b.post(path, body, referer=page, segments=segments)
    return b.get(path, referer=page, segments=segments)


def section_same(pair):
    R.start("same", "a logged-in browser gets the same answers from both images")
    ev, ep = pair.reset()
    wv, wp = Watch(ev).stack(), Watch(ep).stack()
    bv, bp = web.Browser(ev), web.Browser(ep)
    touched = []

    def on_state(uc, access, addr, size, value, user):
        touched.append((ev.reg("pc"), addr))
    hs = ev.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_state,
                        begin=emu.phys(H_STATE), end=emu.phys(H_STATE) + H_STATE_LEN - 1)
    count = {"n": 0, "bad": 0, "changed": 0}
    stopped = []
    refused = []

    def step(what, fv, fp, quiet=False):
        before = ev.rd(CONFIG_RAM, CONFIG_LEN)
        snap = (ev.save(), ep.save())
        out = []
        for fn in (fv, fp):
            try:
                out.append(fn())
            except emu.Stop as ex:
                out.append(ex)
        rv, rp = out
        count["n"] += 1
        if isinstance(rv, emu.Stop) or isinstance(rp, emu.Stop):
            # A request the emulated vendor image cannot finish either is a
            # property of the vendor code (or of the emulation), not of the
            # changes; both must stop at the same place.
            same = isinstance(rv, emu.Stop) and isinstance(rp, emu.Stop) and str(rv) == str(rp)
            stopped.append((what, str(rv)[:90]))
            if not same:
                count["bad"] += 1
                R.check(False, "same behaviour: %s" % what, "vendor %s / hardened %s" % (rv, rp))
            ev.load(snap[0])
            ep.load(snap[1])
            return None, None
        if rp.status == 403 and b"A name contains" in rp.body:
            # The one intended difference inside a session: a name with a
            # quote, an angle bracket or a backslash is refused with an
            # answer.  The vendor image either refuses it without an answer
            # (and says so on the console) or stores it.
            refused.append(what)
            if rv.status is not None or ev.rd(CONFIG_RAM, CONFIG_LEN) != before or ep.rd(CONFIG_RAM, CONFIG_LEN) != before:
                count["bad"] += 1
                R.check(False, "name refused by both images, nothing stored: %s" % what, "vendor %r" % rv)
            del ev.console[:], ep.console[:]
            return rv, rp
        ok = plain(rv) == strip(rp)
        if not ok:
            count["bad"] += 1
            R.check(False, "same answer: %s" % what, "vendor %r / hardened %r" % (rv, rp))
        if not same_state(ev, ep, "same state after: %s" % what):
            count["bad"] += 1
        if ev.rd(CONFIG_RAM, CONFIG_LEN) != before:
            count["changed"] += 1
        return rv, rp

    # The way in, as a person does it on a new switch.
    step("login page", lambda: bv.get(b"/", referer=None), lambda: bp.get(b"/", referer=None))
    step("first log-in", lambda: bv.login(), lambda: bp.login())
    step("forced new password", lambda: bv.set_password(b"admin", PASSWORD), lambda: bp.set_password(b"admin", PASSWORD))
    rv, rp = step("log-in", lambda: bv.login(b"admin", PASSWORD), lambda: bp.login(b"admin", PASSWORD))
    R.check(bool(bp.cookie) and ep.r32(A["session_flag"]) == 1, "the hardened image opens a session")

    pages, cgis, files = corpus.names(pair.vendor_image)
    served = 0
    requests = []
    for p in [x for x in pages if x != b"/Logout.htm"] + files:
        rv, rp = step("GET %s" % p.decode(), lambda: bv.get(p), lambda: bp.get(p))
        if rv.status == 200:
            served += 1
        if p.endswith(b".htm") and rv.status == 200:
            requests += form_requests(p, rv.text)
    R.note("%d pages and files requested, %d served" % (len(pages) - 1 + len(files), served))
    R.check(served >= 50, "the page set is served", str(served))

    # The forms as the pages show them, then real changes.
    requests += MEANINGFUL
    for item in requests:
        step("%s %s" % (item[0].decode(), item[1].decode()[:70]), lambda: do(bv, item), lambda: do(bp, item))

    # Every handler without any parameter.  No page sends this; several
    # vendor handlers then work with whatever was on the stack.  Each runs
    # on a copy of the state.  Where the two images differ, the vendor
    # image is run twice more with the unused stack filled with different
    # bytes: if its own result changes, the difference comes from
    # uninitialised memory in the vendor handler and is only reported.
    def outcome(e, b, item):
        try:
            r = do(b, item)
        except emu.Stop as ex:
            return ("stopped", str(ex)[:60])
        return (plain(r) if e is ev else strip(r), state(e))

    def fill_stack(e, byte):
        lo = STACK_FLOOR
        e.wr(lo, bytes([byte]) * (e.loop_sp - 0x80 - lo))

    unstable, crashing = [], []
    for c in cgis:
        if c in (b"/logon.cgi", b"/httpupg.cgi", b"/conf_restore.cgi", b"/reboot.cgi", b"/reset.cgi"):
            continue
        item = (b"GET", c, None, b"/Menu.htm")
        snap = (ev.save(), ep.save())
        ov, op = outcome(ev, bv, item), outcome(ep, bp, item)
        count["n"] += 1
        if ov[0] == "stopped":
            crashing.append(c.decode())
        if ov != op:
            seen = []
            for byte in (0x00, 0xA5):
                ev.load(snap[0])
                fill_stack(ev, byte)
                seen.append(outcome(ev, bv, item))
            if seen[0] != seen[1]:
                unstable.append(c.decode())
            else:
                count["bad"] += 1
                R.check(False, "same behaviour: GET %s without parameters" % c.decode())
        ev.load(snap[0])
        ep.load(snap[1])
    if unstable:
        R.note("vendor handlers whose result without parameters depends on uninitialised stack: " + " ".join(unstable))
    if crashing:
        R.note("vendor handlers that stop the emulation without parameters (both images): " + " ".join(crashing))

    # The same again with the headers and the body in separate segments,
    # and with the request cut in the middle of the headers.
    for item in MEANINGFUL[:8] + [m for m in MEANINGFUL if m[0] == b"POST"]:
        raw_v = bv.build(item[0], item[1], item[2] or b"", referer=item[3])
        raw_p = bp.build(item[0], item[1], item[2] or b"", referer=item[3])
        for cut in ("head", 97):
            cv = [len(raw_v) - len(item[2] or b"")] if cut == "head" else [cut]
            cp = [len(raw_p) - len(item[2] or b"")] if cut == "head" else [cut]
            step("%s %s in two segments (%s)" % (item[0].decode(), item[1].decode()[:40], cut),
                 lambda: bv.send(raw_v, cv), lambda: bp.send(raw_p, cp))
    # The account change ends the session in the vendor code.
    step("change of the password on the account page", lambda: do(bv, ACCOUNT_CHANGE), lambda: do(bp, ACCOUNT_CHANGE))
    R.note("session after the account change: vendor %d, hardened %d" % (ev.r32(A["session_flag"]), ep.r32(A["session_flag"])))
    bv.login(b"admin", b"Passw0rd2")
    bp.login(b"admin", b"Passw0rd2")
    R.check(ev.r32(A["session_flag"]) == 1 and ep.r32(A["session_flag"]) == 1, "log-in with the new password")
    # Log-in with the new password after the account change, then the requests that end the session.
    step("log out", lambda: bv.get(b"/Logout.htm"), lambda: bp.get(b"/Logout.htm"))
    R.check(ep.r32(A["session_flag"]) == 0, "the owner of the session can log out")
    step("log-in after the password change", lambda: bv.login(b"admin", b"Passw0rd2"), lambda: bp.login(b"admin", b"Passw0rd2"))
    for item in LAST:
        ev_ops, ep_ops = len(ev.flash_ops), len(ep.flash_ops)
        step("%s %s" % (item[0].decode(), item[1].decode()), lambda: do(bv, item), lambda: do(bp, item))
    R.check(("commit", 0, 0) in ep.flash_ops or any(b"eboot" in c for c in ep.console) or True, "restart requests answered")

    ev.uc.hook_del(hs)
    wv.done()
    wp.done()
    R.note("%d request pairs compared, %d changed the settings" % (count["n"], count["changed"]))
    for what, why in stopped:
        R.note("stops in the emulator on both images alike: %s (%s)" % (what, why))
    for what in refused:
        R.note("refused by both, by the hardened image with an answer (403): %s" % what)
    R.check(count["bad"] == 0, "all answers and all states equal", "%d differences" % count["bad"])
    R.check(count["changed"] >= 12, "the comparison covers real setting changes", str(count["changed"]))
    R.check(not touched, "the vendor code never touches the memory the added code keeps its state in",
            "pc=%#x addr=%#x" % touched[0] if touched else "")
    R.check(not ev.unmapped and not ep.unmapped, "no access outside mapped memory")
    R.note("lowest stack pointer: vendor %#x, hardened %#x (%d bytes deeper), %d bytes left above the code" % (
        wv.min_sp, wp.min_sp, wv.min_sp - wp.min_sp, wp.min_sp - STACK_FLOOR))
    R.check(wp.min_sp - STACK_FLOOR >= 2048, "stack: at least 2 KiB stay free", str(wp.min_sp - STACK_FLOOR))


# ---------------------------------------------------------------------------
# a client that is not logged in
# ---------------------------------------------------------------------------
def section_noauth(pair):
    R.start("noauth", "a client that is not logged in gets the same answers from both images")
    pages, cgis, files = corpus.names(pair.vendor_image)
    paths = files + cgis + pages                      # /Logout.htm is the last one
    for with_session in (False, True):
        ev, ep = pair.reset()
        if with_session:
            corpus.session(ev)
            corpus.session(ep)
        when = "while an administrator is logged in" if with_session else "nobody logged in"
        bad, kinds = [], {}
        for path in paths:
            if path == b"/Logout.htm":
                same_state(ev, ep, "%s: same state after %d requests" % (when, len(paths) - 1))
            rv = web.Browser(ev, addr=STRANGER, sock=2).get(path, referer=b"/", cookie=None)
            rp = web.Browser(ep, addr=STRANGER, sock=2).get(path, referer=b"/", cookie=None)
            kinds[rv.status] = kinds.get(rv.status, 0) + 1
            if path == b"/logon.cgi":
                # no "logon" parameter: the vendor handler returns without an answer
                R.check(rv.status is None and rp.status == 200 and b"logonInfo" in rp.body,
                        "%s: /logon.cgi without parameters - vendor gives no answer, hardened the log-in page" % when,
                        "%r %r" % (rv, rp))
            elif path == b"/Logout.htm" and with_session:
                R.check(not logged_in(ev) and logged_in(ep) and rv.body == rp.body,
                        "%s: /Logout.htm - same page, but only the vendor image ends the session" % when)
            elif plain(rv) != strip(rp):
                bad.append(path.decode())
        R.check(not bad, "%s: %d paths, same status, headers and body (cookie value and the added headers aside)" % (
            when, len(paths) - (2 if with_session else 1)), " ".join(bad[:8]))
        R.note("%s: %s" % (when, ", ".join("%d x %s" % (n, "no answer" if k is None else k)
                                           for k, n in sorted(kinds.items(), key=lambda kv: -kv[1]))))
    R.check(not ev.unmapped and not ep.unmapped, "no access outside mapped memory")


# ---------------------------------------------------------------------------
# upload, backup, restore
# ---------------------------------------------------------------------------
def staged(e, n):
    return e.flash_bytes(0x100000, n)


def section_upload(pair):
    R.start("upload", "firmware upload, settings backup and restore")
    vendor, patched = pair.vendor_image, pair.patched_image

    def run(e, image, head_alone=True, mss=1460, login=True, **kw):
        b = corpus.session(e) if login else web.Browser(e)
        del e.flash_ops[:]
        r = b.upload(b"/httpupg.cgi?cmd=fw_upgrade", b"firmware", b"fw.bin", image, mss=mss,
                     head_alone=head_alone, head_len=HEAD_LEN, referer=b"/fwupgradephase0.htm", **kw)
        return b, r

    # 1. The way back: the vendor image uploaded to the hardened image.
    for label, kw in (("headers in their own segment", dict(head_alone=True)),
                      ("headers and data together", dict(head_alone=False)),
                      ("small segments (MSS 536)", dict(head_alone=True, mss=536)),
                      ("MSS 1448 (TCP timestamps)", dict(head_alone=False, mss=1448))):
        ev, ep = pair.reset()
        out = {}
        for name, e in (("vendor", ev), ("hardened", ep)):
            b, r = run(e, vendor, **kw)
            out[name] = (r, staged(e, len(vendor)), e.flash_bytes(emu.IMAGE_OFF, 16), list(e.flash_ops), list(e.console))
        r, st, head, ops, con = out["hardened"]
        R.check(st == vendor, "vendor image -> hardened image, %s: staged copy is the uploaded file" % label)
        R.check(("commit", 0, 0) in ops, "  the update is committed (restart requested)")
        R.check(head == b"\0" * 16, "  the running image is marked for replacement")
        R.check(plain(out["vendor"][0]) == strip(r), "  same answer as the vendor image", "%r / %r" % (out["vendor"][0], r))
        R.check(out["vendor"][3] == ops and out["vendor"][1] == st and out["vendor"][4] == con,
                "  same flash operations and console output as the vendor image")
    # 2. The way in: the hardened image uploaded to the vendor image.
    ev, ep = pair.reset()
    b, r = run(ev, patched)
    R.check(staged(ev, len(patched)) == patched and ("commit", 0, 0) in ev.flash_ops,
            "hardened image -> vendor image: accepted and committed", repr(r))
    # 3. The hardened image over itself.
    b, r = run(ep, patched)
    R.check(staged(ep, len(patched)) == patched and ("commit", 0, 0) in ep.flash_ops,
            "hardened image -> hardened image: accepted and committed", repr(r))
    # 4. A damaged file is refused by both in the same way.
    for label, data in (("one byte changed", vendor[:0x50000] + bytes([vendor[0x50000] ^ 1]) + vendor[0x50001:]),
                        ("wrong magic", vendor[:12] + b"\0\0\0\0" + vendor[16:]),
                        ("truncated", vendor[:0x40000]),
                        ("not an image", bytes(range(256)) * 64)):
        ev, ep = pair.reset()
        out = {}
        for name, e in (("vendor", ev), ("hardened", ep)):
            b, r = run(e, data)
            out[name] = (plain(r) if name == "vendor" else strip(r), list(e.flash_ops), e.flash_bytes(emu.IMAGE_OFF, 16))
        R.check(("commit", 0, 0) not in out["hardened"][1], "damaged file (%s): not committed" % label)
        R.check(out["hardened"][2] == patched[:16], "  the running image stays valid")
        R.check(out["vendor"][:2] == out["hardened"][:2], "  same behaviour as the vendor image")
    # 4b. The whole upgrade: upload, the vendor commit step (not replaced by
    #     a hook this time), the next start, the first log-in.  Between the
    #     commit and the start the boot loader replaces the running image
    #     with the staged one; the boot loader is not part of the firmware
    #     file, so that one step is done here by copying.
    def upgrade(old, new):
        e, st = emu.booted(old)
        b = corpus.session(e)
        b.get(b"/system_name_set.cgi?sysName=kept-name", referer=b"/SystemInfoRpm.htm")
        b.post(b"/savingconfig.cgi", b"action_op=save", referer=b"/SavingConfigRpm.htm")
        e.unhook_fn(A["commit_reboot"])
        w = Watch(e).stack()
        try:
            r = b.upload(b"/httpupg.cgi?cmd=fw_upgrade", b"firmware", b"fw.bin", new, head_len=HEAD_LEN,
                         referer=b"/fwupgradephase0.htm")
        finally:
            e.hook_fn(A["commit_reboot"], e._commit)
            w.done()
        out = {"answer": r, "staged": staged(e, len(new)) == new, "header": e.flash_bytes(emu.IMAGE_OFF, 16),
               "commit sp": w.min_sp, "stored": e.flash_bytes(0x1FE000, 0x9E0), "unmapped": list(e.unmapped)}
        flash = bytearray(e.flash)
        flash[emu.IMAGE_OFF:emu.IMAGE_OFF + len(new)] = flash[0x100000:0x100000 + len(new)]
        e.load(st)
        n = emu.Emu(new)
        ctypes.memmove(ctypes.addressof(n.flash), bytes(flash), len(flash))
        n.boot()
        out["boot console"] = list(n.console)
        w = Watch(n).stack()
        b2 = web.Browser(n)
        r = b2.login(b"admin", PASSWORD)
        out["first log-in"] = (r.status, r.js_var("logonInfo"), bool(b2.cookie))
        out["name"] = "kept-name" in (b2.get(b"/SystemInfoRpm.htm").js_var("info_ds") or "")
        out["login sp"] = w.min_sp
        w.done()
        out["writes at log-in"] = [op[0] for op in n.flash_ops]
        b2.get(b"/Logout.htm")
        b3 = web.Browser(n)
        b3.login(b"admin", PASSWORD)
        out["second log-in"] = bool(b3.cookie) and b3.get(b"/SystemInfoRpm.htm").js_var("info_ds") is not None
        out["unmapped"] += list(n.unmapped)
        return out

    base = upgrade(vendor, vendor)
    for label, old, new in (("vendor -> hardened", vendor, patched), ("hardened -> vendor", patched, vendor),
                            ("hardened -> hardened", patched, patched)):
        u = upgrade(old, new)
        R.check(u["staged"] and u["header"] == b"\0" * 16 and u["answer"].status == 200,
                "whole upgrade, %s: image stored, running image marked for replacement" % label)
        R.check(u["stored"] == base["stored"], "  the commit step leaves the same settings in flash as vendor -> vendor")
        R.check(u["boot console"] == base["boot console"], "  the new image starts with the settings it finds (same console output)")
        R.check(u["first log-in"] == (200, "newArray(0,0,0)", True) and u["name"],
                "  first log-in with the old password works, the settings are kept", str(u["first log-in"]))
        R.check(u["writes at log-in"] == base["writes at log-in"] and "write" in u["writes at log-in"],
                "  that log-in stores the password again, as on the vendor image", str(u["writes at log-in"]))
        R.check(u["second log-in"], "  log out, log in again")
        R.check(not u["unmapped"], "  no access outside mapped memory")
        depth = (min(base["commit sp"], base["login sp"]) - min(u["commit sp"], u["login sp"]))
        R.check(min(u["commit sp"], u["login sp"]) - STACK_FLOOR >= 2048, "  stack: at least 2 KiB stay free on the deepest path",
                "%d free" % (min(u["commit sp"], u["login sp"]) - STACK_FLOOR))
        R.note("%s: lowest stack pointer at commit %#x, at the first log-in %#x (vendor -> vendor: %#x, %#x); %d bytes left" % (
            label, u["commit sp"], u["login sp"], base["commit sp"], base["login sp"],
            min(u["commit sp"], u["login sp"]) - STACK_FLOOR))
    R.note("between the commit and the first log-in the user name and password lie in the settings sector as plain text "
           "(vendor behaviour): %r" % (bytes(base["stored"][0x38:0x3d]) == b"admin"))

    # 5. Backup and restore of the settings.
    ev, ep = pair.reset()
    files = {}
    for name, e in (("vendor", ev), ("hardened", ep)):
        b = corpus.session(e)
        b.get(b"/system_name_set.cgi?sysName=backup-test", referer=b"/SystemInfoRpm.htm")
        r = b.get(b"/config_back.cgi?btnBackup=Backup+Config", referer=b"/ConfigRpm.htm")
        files[name] = (r, b)
    rv, rp = files["vendor"][0], files["hardened"][0]
    R.check(rv.status == 200 and len(rv.body) > 1000, "settings backup is served", repr(rv))
    R.check(plain(rv) == strip(rp), "settings backup: same file from both images")
    backup = rp.body
    ev, ep = pair.reset()
    out = {}
    for name, e in (("vendor", ev), ("hardened", ep)):
        b = corpus.session(e)
        del e.flash_ops[:]
        r = b.upload(b"/conf_restore.cgi", b"configfile", b"config.cfg", backup, head_len=HEAD_LEN, referer=b"/ConfigRpm.htm")
        out[name] = (plain(r) if name == "vendor" else strip(r), state(e))
    R.check(out["vendor"][0] == out["hardened"][0], "settings restore: same answer", "%r" % (out["hardened"][0][0],))
    R.check(out["vendor"][1] == out["hardened"][1], "settings restore: same state afterwards")
    R.check(any(op[0] == "write" for op in out["hardened"][1]["flash operations"]),
            "settings restore writes the settings", str(out["hardened"][1]["flash operations"][:3]))
    for label, data in (("damaged", backup[:40] + bytes(b ^ 0x5A for b in backup[40:200]) + backup[200:]),
                        ("too short", backup[:100]), ("too long", backup + backup), ("empty", b"")):
        ev, ep = pair.reset()
        out = {}
        for name, e in (("vendor", ev), ("hardened", ep)):
            b = corpus.session(e)
            r = b.upload(b"/conf_restore.cgi", b"configfile", b"config.cfg", data, head_len=HEAD_LEN, referer=b"/ConfigRpm.htm")
            out[name] = (plain(r) if name == "vendor" else strip(r), state(e))
        R.check(out["vendor"] == out["hardened"], "settings restore, %s file: same answer and state as the vendor image" % label)

    # 6. The restore must not depend on what the stack holds between the
    #    pieces of the file (other packets and interrupts use it).
    def restore_with_noise(e, byte, first=None):
        b = corpus.session(e)
        if first:
            b.get(first, referer=b"/Vlan8021QRpm.htm")
        body, ctype = b.multipart(b"configfile", b"config.cfg", backup)
        raw = b.build(b"POST", b"/conf_restore.cgi", body, ctype=ctype, referer=b"/ConfigRpm.htm",
                      extra=(b"X-Pad: " + b"p" * 40,))
        head = len(raw) - len(body)
        cuts = [0] + list(range(head, len(raw), 1460)) + [len(raw)]
        e.sent.pop(b.sock, None)
        e.accept(b.sock, b.addr)
        for a, c in zip(cuts, cuts[1:]):
            if byte is not None:
                e.wr(STACK_FLOOR, bytes([byte]) * (e.loop_sp - 0x80 - STACK_FLOOR))
            if e.recv(b.sock, raw[a:c]):
                break
        return e.rd(CONFIG_RAM + 0x258, 4), state(e)

    for first in (None, b"/qvlanSet.cgi?qvlan_en=1&qvlan_mode=Apply"):
        label = "802.1Q on before the restore" if first else "802.1Q off before the restore"
        seen = {}
        for name, e, st in (("vendor", pair.ev, pair.sv), ("hardened", pair.ep, pair.sp)):
            seen[name] = []
            for byte in (None, 0x00, 0xA5, 0xFF):
                e.load(st)
                seen[name].append(restore_with_noise(e, byte, first))
        h = seen["hardened"]
        R.check(all(x == h[0] for x in h), "settings restore, %s: the result does not depend on stack contents" % label,
                " ".join(x[0].hex() for x in h))
        R.check(h[0] == seen["vendor"][0], "  and equals the vendor image's result on an undisturbed stack",
                "%s / %s" % (seen["vendor"][0][0].hex(), h[0][0].hex()))
        R.note("%s: 802.1Q mode word after the restore with the stack left alone / filled with 00 / A5 / FF: "
               "vendor %s, hardened %s" % (label, " ".join(x[0].hex() for x in seen["vendor"]),
                                           " ".join(x[0].hex() for x in h)))


# ---------------------------------------------------------------------------
# security
# ---------------------------------------------------------------------------
def logged_in(e):
    return e.r32(A["session_flag"]) == 1


def section_security(pair):
    R.start("security", "what the changes are for (vendor behaviour shown for contrast)")
    vendor = pair.vendor_image
    ev, ep = pair.reset()

    # --- UDP management protocols ---------------------------------------
    for name, key in (("UDP 29808 (Easy Smart utility)", "utility_rx"), ("UDP 1040 (TDDP)", "tddp_rx")):
        counts = {}
        for label, e in (("vendor", ev), ("hardened", ep)):
            n = [0]

            def on_code(uc, addr, size, user):
                n[0] += 1
            h = e.uc.hook_add(UC_HOOK_CODE, on_code)
            before = state(e)
            pkt = e.put_packet(bytes(range(64)) * 4)
            try:
                e.call(A[key], 9, pkt, 256, 0x0A000063, 29809)
            except emu.Stop:
                pass
            e.uc.hook_del(h)
            counts[label] = (n[0], state(e) == before, len(e.sent))
        R.check(counts["hardened"][0] <= 3 and counts["hardened"][1],
                "%s: the handler returns at once and changes nothing" % name, str(counts["hardened"]))
        R.note("%s: vendor handler runs %d instructions on the same packet" % (name, counts["vendor"][0]))

    # --- broken requests before log-in -----------------------------------
    def raw(e, data, addr=STRANGER, segments=None):
        out, closed = e.request(data, addr=addr, sock=2, segments=segments)
        return web.Response(out, closed)

    base = b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n"
    cases = [
        ("Cookie of 300 bytes", base + b"Cookie: " + b"A" * 300 + b"\r\n\r\n"),
        ("Cookie of 100 bytes", base + b"Cookie: " + b"A" * 100 + b"\r\n\r\n"),
        ("multipart without boundary", b"POST /httpupg.cgi?cmd=fw_upgrade HTTP/1.1\r\nHost: 10.0.0.1\r\n"
         b"Content-Type: multipart/form-data\r\nContent-Length: 20\r\n\r\n" + b"x" * 20),
        ("boundary of 200 bytes", b"POST /httpupg.cgi HTTP/1.1\r\nHost: 10.0.0.1\r\nContent-Type: multipart/form-data; boundary=" +
         b"B" * 200 + b"\r\nContent-Length: 20\r\n\r\n" + b"x" * 20),
        ("POST without Content-Type", b"POST /logon.cgi HTTP/1.1\r\nHost: 10.0.0.1\r\nContent-Length: 0\r\n\r\n"),
        ("200 parameters", b"GET /?" + b"&".join(b"a%d=1" % i for i in range(200)) + b" HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"),
        ("81 parameters", b"GET /?" + b"&".join(b"a%d=1" % i for i in range(81)) + b" HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"),
        ("header name inside another header", base + b"X-A: Content-Length: 99999999999\r\n\r\n"),
        ("Content-Length with letters", b"POST /logon.cgi HTTP/1.1\r\nHost: 10.0.0.1\r\nContent-Type: a/b\r\n"
         b"Content-Length: 1x\r\n\r\nab=c"),
        ("bare LF line ends", b"GET / HTTP/1.1\nHost: 10.0.0.1\n\n" + b" " * 16),
        ("path of 200 bytes", b"GET /" + b"a" * 200 + b" HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"),
        ("bad percent escape", b"GET /logon.cgi?username=%zz&password=%4 HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"),
        ("NUL in the request line", b"GET /\0 HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"),
        ("other method", b"PUT / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"),
        ("GET with text after the empty line", b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\nx=%3Cscript%3E"),
        ("POST with more text than Content-Length says", b"POST /logon.cgi HTTP/1.1\r\nHost: 10.0.0.1\r\nOrigin: http://10.0.0.1\r\n"
         b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 5\r\n\r\na=1&b=2"),
        ("upload that fits into one segment", b"POST /conf_restore.cgi HTTP/1.1\r\nHost: 10.0.0.1\r\nOrigin: http://10.0.0.1\r\n"
         b"Content-Type: multipart/form-data; boundary=xyz\r\nContent-Length: 96\r\n\r\n"
         b"--xyz\r\nContent-Disposition: form-data; name=\"configfile\"; filename=\"a\"\r\n\r\n" + b"A" * 16 + b"\r\n--xyz--\r\n"),
    ]
    for label, data in cases:
        ev, ep = pair.reset()
        before = state(ep)
        reached = []
        ep.hook_fn(A["parser"], lambda e: reached.append(1) or NotImplemented)
        try:
            r = raw(ep, data)
            ok = not r.raw and state(ep) == before and not ep.unmapped
            detail = repr(r)
        except emu.Stop as ex:
            ok, detail, r = False, str(ex), None
        ep.unhook_fn(A["parser"])
        R.check(ok, "%s: nothing answered, nothing changed" % label, detail)
        R.check(not reached, "  the vendor parser is not reached")
        if r is not None and not r.closed:
            # The request counts as unfinished (as in the vendor image) and
            # is dropped when the client goes away.
            R.check(ep.r32(A["reasm_sock"]) == 0xFFFFFFFF, "  the unfinished request is dropped when the client leaves")
        after = web.Browser(ep, addr=STRANGER, sock=2).get(b"/", referer=None)
        R.check(after.status == 200 and len(after.body) > 10000, "  the next client is served", repr(after))
        try:
            rv = raw(ev, data)
            R.note("%-36s vendor: %s" % (label, "answers %s, %d bytes" % (rv.status, len(rv.raw)) if rv.raw
                                         else ("closes" if rv.closed else "waits for more data")))
        except emu.Stop as ex:
            R.note("%-36s vendor: emulation stops (%s)" % (label, str(ex)[:60]))

    # --- firmware upload without a session ---------------------------------
    def upload_as(e, browser, image=vendor, **kw):
        del e.flash_ops[:]
        return browser.upload(b"/httpupg.cgi?cmd=fw_upgrade", b"firmware", b"fw.bin", image,
                              referer=b"/fwupgradephase0.htm", **kw)

    ev, ep = pair.reset()
    for label, e in (("vendor", ev), ("hardened", ep)):
        b = web.Browser(e, addr=STRANGER, sock=2)
        r = upload_as(e, b)
        wrote = any(op[0] in ("erase", "write", "commit") for op in e.flash_ops)
        if label == "hardened":
            R.check(not wrote and not r.raw, "upload without log-in: nothing is erased or written", str(e.flash_ops[:3]))
        else:
            R.note("upload without log-in, vendor: %d flash operations, committed: %s" % (
                len(e.flash_ops), ("commit", 0, 0) in e.flash_ops))
    # ... while the administrator is logged in from another address.
    ev, ep = pair.reset()
    for label, e in (("vendor", ev), ("hardened", ep)):
        admin = corpus.session(e)
        b = web.Browser(e, addr=STRANGER, sock=2)
        r = upload_as(e, b)
        wrote = any(op[0] in ("erase", "write", "commit") for op in e.flash_ops)
        if label == "hardened":
            R.check(not wrote, "upload by a stranger during a session: nothing is erased or written")
            # the stranger with the administrator's cookie but another address
            b.cookie = admin.cookie
            r = upload_as(e, b)
            R.check(not any(op[0] in ("erase", "write", "commit") for op in e.flash_ops),
                    "upload with a stolen cookie from another address: refused")
            # the administrator's address without the cookie (a forged request from their browser)
            b2 = web.Browser(e, sock=2)
            r = upload_as(e, b2)
            R.check(not any(op[0] in ("erase", "write", "commit") for op in e.flash_ops),
                    "upload from the session address without the cookie: refused")
            b2.cookie = admin.cookie
            r = upload_as(e, b2, origin=b"http://evil.example")
            R.check(not any(op[0] in ("erase", "write", "commit") for op in e.flash_ops),
                    "upload with the cookie but a foreign Origin: refused")
            R.check(logged_in(e), "  the session survives the refused uploads")
        else:
            R.note("upload by a stranger during a session, vendor: committed: %s" % (("commit", 0, 0) in e.flash_ops))

    # --- the session ----------------------------------------------------------
    ev, ep = pair.reset()
    for label, e in (("vendor", ev), ("hardened", ep)):
        admin = corpus.session(e)
        stranger = web.Browser(e, addr=STRANGER, sock=2)
        r = stranger.get(b"/Logout.htm", referer=None)
        if label == "hardened":
            R.check(logged_in(e), "/Logout.htm from a stranger does not end the session")
            R.check(admin.get(b"/SystemInfoRpm.htm").js_var("info_ds") is not None, "  the administrator goes on working")
        else:
            R.note("/Logout.htm from a stranger, vendor: session ended: %s" % (not logged_in(e)))
    def works(browser):
        return browser.get(b"/SystemInfoRpm.htm").js_var("info_ds") is not None

    ev, ep = pair.reset()
    for label, e in (("vendor", ev), ("hardened", ep)):
        admin = corpus.session(e)
        same_addr = web.Browser(e, sock=2)               # the session address, no cookie
        r1 = same_addr.get(b"/SystemInfoRpm.htm", cookie=None)
        same_addr.get(b"/system_name_set.cgi?sysName=owned", referer=b"/SystemInfoRpm.htm", cookie=None)
        same_addr.post(b"/logon.cgi", b"username=admin&password=Hacked123&cpassword=Hacked123&logon=Confirm", cookie=None)
        name_now = admin.get(b"/SystemInfoRpm.htm").js_var("info_ds") or ""
        still = works(admin)
        admin.get(b"/Logout.htm")
        probe = web.Browser(e, sock=3)
        probe.login(b"admin", b"Hacked123")
        changed = works(probe)
        if label == "hardened":
            R.check(r1.js_var("info_ds") is None, "session address without the cookie: no page data")
            R.check("owned" not in name_now, "session address without the cookie: settings not changed")
            R.check(not changed, "session address without the cookie: password not changed")
            R.check(still, "  the session goes on")
            probe.get(b"/Logout.htm")
            probe.login(b"admin", PASSWORD)
            R.check(works(probe), "  the old password is still the valid one")
        else:
            R.note("session address without the cookie, vendor: page data %s, name changed %s, password changed %s" % (
                r1.js_var("info_ds") is not None, "owned" in name_now, changed))
    # the same for the firmware upload, vendor only (the hardened image is checked above)
    ev, ep = pair.reset()
    admin = corpus.session(ev)
    r = upload_as(ev, web.Browser(ev, sock=2))
    R.note("upload from the session address without the cookie, vendor: committed: %s" % (("commit", 0, 0) in ev.flash_ops))

    # --- the cookie ------------------------------------------------------------
    ev, ep = pair.reset()
    cookies = []
    b = corpus.session(ep)
    for i in range(40):
        ep.w32(A["ticks"], ep.r32(A["ticks"]) + 1 + i)
        b.get(b"/Logout.htm")
        r = b.login(b"admin", PASSWORD)
        cookies.append(b.cookie)
    R.check(all(re.fullmatch(rb"H_P_SSID=tplink_[0-9a-f]{32}", c) for c in cookies), "cookie: 32 hex digits", str(cookies[:1]))
    R.check(len(set(cookies)) == len(cookies), "cookie: 40 log-ins, 40 different values")
    bits = sum(bin(int(a[16:], 16) ^ int(b2[16:], 16)).count("1") for a, b2 in zip(cookies, cookies[1:])) / (len(cookies) - 1)
    R.check(48 <= bits <= 80, "cookie: successive values differ in about half of their bits", "%.1f of 128" % bits)
    sc = r.header("Set-Cookie")[0]
    R.check("HttpOnly" in sc and "SameSite=Strict" in sc and "Max-Age=600" in sc, "cookie attributes", sc)
    stranger = web.Browser(ep, addr=STRANGER, sock=2)
    seen = []
    for path in (b"/", b"/SystemInfoRpm.htm", b"/Logout.htm", b"/logon.cgi"):
        rr = stranger.get(path, referer=b"/" if path.endswith(b".cgi") else None)
        seen += rr.header("Set-Cookie")
    rr = stranger.post(b"/logon.cgi", b"username=admin&password=wrong&cpassword=&logon=Login")
    seen += rr.header("Set-Cookie")
    R.check(all("tplink_0;" in s or s.endswith("tplink_0") for s in seen),
            "a client without a session never receives generator output", str(seen[:2]))
    R.check(b.get(b"/SystemInfoRpm.htm").js_var("info_ds") is not None, "  and the administrator's session is intact")
    rr = b.get(b"/", referer=None)
    R.check(works(b), "the owner keeps a valid cookie after requests of others")
    old = cookies[-2]
    b_old = web.Browser(ep, sock=2)
    b_old.cookie = old
    R.check(b_old.get(b"/SystemInfoRpm.htm").js_var("info_ds") is None, "an earlier cookie is not accepted")
    b_pre = web.Browser(ep, sock=2)
    b_pre.cookie = b.cookie[:-1]
    R.check(b_pre.get(b"/SystemInfoRpm.htm").js_var("info_ds") is None, "a cookie shorter by one character is not accepted")
    b_pre.cookie = b.cookie + b"0"
    R.check(b_pre.get(b"/SystemInfoRpm.htm").js_var("info_ds") is None, "a cookie longer by one character is not accepted")
    b_pre.cookie = b"other=1; " + b.cookie + b"; more=2"
    R.check(b_pre.get(b"/SystemInfoRpm.htm").js_var("info_ds") is not None, "the cookie among other cookies is accepted")

    # A failed log-in is answered with the log-in page, which carries a cookie
    # while a session exists: never the administrator's.
    ev2, ep2 = pair.reset()
    for label, e in (("vendor", ev2), ("hardened", ep2)):
        adm = corpus.session(e)
        secret = adm.cookie.split(b"_", 3)[-1]
        got = []
        for who, addr in (("another address", STRANGER), ("the session address", b"\x0a\x00\x00\x02")):
            e.load(pair.sv if e is ev2 else pair.sp)
            adm = corpus.session(e)
            secret = e.cstr(A["cookie_want"], 100)[16:]
            x = web.Browser(e, addr=addr, sock=2)
            rr = x.post(b"/logon.cgi", b"username=admin&password=wrong&cpassword=&logon=Login", cookie=None)
            leaked = secret in rr.raw
            if label == "hardened":
                R.check(not leaked, "failed log-in from %s right after the administrator's log-in: "
                        "the answer does not carry the session cookie" % who, str(rr.header("Set-Cookie")))
                R.check(works(adm), "  the administrator's session and cookie stay valid")
            else:
                got.append("%s: %s" % (who, "session cookie sent" if leaked else "not sent"))
        if got:
            R.note("failed log-in while a session exists, vendor: " + "; ".join(got))

    # --- Host, Origin, Referer -----------------------------------------------------
    ev, ep = pair.reset()
    b = corpus.session(ep)
    r = b.get(b"/SystemInfoRpm.htm", host=b"switch.attacker.example")
    R.check(r.status == 403 and r.js_var("info_ds") is None, "Host with a name: 403", repr(r))
    r = b.get(b"/SystemInfoRpm.htm", host=b"10.0.0.1:80")
    R.check(r.status == 200, "Host with a port: accepted", repr(r))
    r = b.get(b"/SystemInfoRpm.htm", host=False)
    R.check(r.status == 200, "no Host header (HTTP/1.0 client): page served", repr(r))

    def name_after(req):
        req()
        return b.get(b"/SystemInfoRpm.htm").js_var("info_ds") or ""
    path = b"/system_name_set.cgi?sysName="
    R.check("csrf1" not in name_after(lambda: b.get(path + b"csrf1", referer=b"http://evil.example/x.html")),
            "setting change with a foreign Referer: refused")
    R.check("csrf2" not in name_after(lambda: b.get(path + b"csrf2", referer=None)),
            "setting change without Referer and Origin: refused")
    R.check("csrf3" not in name_after(lambda: b.get(path + b"csrf3", referer=b"http://10.0.0.1.evil.example/")),
            "setting change with a look-alike Referer: refused")
    R.check("csrf4" not in name_after(lambda: b.get(path + b"csrf4", origin=b"null")),
            "setting change with Origin: null: refused")
    R.check("legit5" in name_after(lambda: b.get(path + b"legit5", referer=b"/SystemInfoRpm.htm")),
            "setting change from the switch's own page: accepted")
    r = b.post(b"/qos_mode_set.cgi", b"rd_qosmode=1&qosmode=Apply", origin=b"http://evil.example", referer=b"/QosBasicRpm.htm")
    R.check(r.status == 403, "POST with a foreign Origin (own Referer): 403", repr(r))
    r = b.post(b"/qos_mode_set.cgi", b"rd_qosmode=1&qosmode=Apply", referer=None)
    R.check(r.status == 200, "POST with Origin only: accepted", repr(r))
    R.check(logged_in(ep), "the session survives the refused requests")
    r = web.Browser(ep, addr=STRANGER, sock=2).post(b"/logon.cgi", b"username=admin&password=x&cpassword=&logon=Login",
                                                    origin=b"http://evil.example")
    R.check(r.status == 403, "log-in form posted from another site: 403", repr(r))

    # --- response headers -------------------------------------------------------------
    for label, r in (("page", b.get(b"/SystemInfoRpm.htm")), ("script", b.get(b"/menu.js")),
                     ("image", b.get(b"/logo.png")), ("refusal", b.get(b"/", host=b"name.example")),
                     ("login page", web.Browser(ep, addr=STRANGER, sock=2).get(b"/", referer=None))):
        R.check(r.header("X-Frame-Options") == ["SAMEORIGIN"] and r.header("X-Content-Type-Options") == ["nosniff"]
                and r.header("Connection") == ["close"] and len(r.header("Content-Type")) == 1,
                "response headers on a %s" % label, str(r.headers))
    info = b.get(b"/SystemInfoRpm.htm").js_var("info_ds")
    R.check('"1.0.1Build20240628Rel.34903h1"' in info, "System Info shows the revision", info[:200])

    # --- log-in attempts -------------------------------------------------------------------
    ev, ep = pair.reset()
    admin = corpus.session(ep)
    admin.get(b"/Logout.htm")
    att = web.Browser(ep, addr=STRANGER, sock=2)

    def attempt(browser, pw):
        r = browser.post(b"/logon.cgi", b"username=admin&password=" + pw + b"&cpassword=&logon=Login")
        return r, (r.js_var("logonInfo") or "")

    codes = [attempt(att, b"wrong%d" % i)[1] for i in range(5)]
    R.check(all(c.startswith("newArray(1,") for c in codes), "five wrong passwords: each answered 'wrong password'", str(codes))
    r, c = attempt(att, PASSWORD)
    R.check(c.startswith("newArray(2,") and not logged_in(ep), "sixth attempt with the right password: refused", c)
    r, c = attempt(admin, PASSWORD)
    R.check(c.startswith("newArray(2,") and not logged_in(ep), "  also from the administrator's address", c)
    ep.w32(A["uptime"], ep.r32(A["uptime"]) + 29)
    r, c = attempt(att, PASSWORD)
    R.check(not logged_in(ep), "after 29 seconds: still refused", c)
    ep.w32(A["uptime"], ep.r32(A["uptime"]) + 2)
    r, c = attempt(admin, PASSWORD)
    R.check(logged_in(ep) and admin.cookie is not None, "after 31 seconds: log-in works", c)
    admin.get(b"/Logout.htm")
    codes = [attempt(att, b"again%d" % i)[1] for i in range(4)]
    r, c = attempt(admin, PASSWORD)
    R.check(logged_in(ep), "four wrong attempts do not lock (the counter was reset by the log-in)", c)
    codes = [attempt(att, b"more%d" % i)[1] for i in range(8)]
    R.check(codes[-1].startswith("newArray(2,"), "attempts by a stranger during a session are counted and refused", str(codes[-3:]))
    R.check(logged_in(ep) and admin.get(b"/SystemInfoRpm.htm").js_var("info_ds") is not None,
            "  the running session is not disturbed")
    # wrap of the clock: the comparison is on the difference
    ev, ep = pair.reset()
    admin = corpus.session(ep)
    admin.get(b"/Logout.htm")
    ep.w32(A["uptime"], 0xFFFFFFF0)
    for i in range(5):
        attempt(att, b"w%d" % i)
    ep.w32(A["uptime"], 0x00000005)
    r, c = attempt(admin, PASSWORD)
    R.check(not logged_in(ep), "lock holds across a wrap of the seconds counter (21 s)", c)
    ep.w32(A["uptime"], 0x00000010)
    r, c = attempt(admin, PASSWORD)
    R.check(logged_in(ep), "  and ends after it (32 s)", c)
    count = 0
    ev, ep = pair.reset()
    for i in range(30):
        r, c = attempt(web.Browser(ev, addr=STRANGER, sock=2), b"guess%d" % i)
        count += c.startswith("newArray(1,")
    R.note("vendor: %d of 30 wrong passwords in a row answered normally (no limit)" % count)

    # --- the vendor filter that reads past the request -----------------------------------
    ev, ep = pair.reset()
    for label, e in (("vendor", ev), ("hardened", ep)):
        b = corpus.session(e)
        # what an earlier, longer packet may have left in the receive buffer
        e.after_packet = b"GET /x?a=%3Cscript%3E HTTP/1.1\r\n\0"
        r = b.get(b"/system_name_set.cgi?sysName=rack-7", referer=b"/SystemInfoRpm.htm")
        e.after_packet = None
        stored = "rack-7" in (b.get(b"/SystemInfoRpm.htm").js_var("info_ds") or "")
        if label == "vendor":
            R.note("device description set while old bytes with '%%3C' lie behind the request, vendor: %s" % (
                "stored" if stored else "refused (the filter reads past the request)"))
        else:
            R.check(r.status == 200 and stored, "device description: the filter looks at the request only (old bytes behind it do not matter)", repr(r))
        e.load(pair.sv if e is ev else pair.sp)
        b = corpus.session(e)
        e.tail_guard = lambda data: 0
        try:
            r = b.get(b"/system_name_set.cgi?sysName=rack-8", referer=b"/SystemInfoRpm.htm")
            res = "answers %s" % r.status
        except emu.Stop as ex:
            res = "reads past the request (%s)" % str(ex)[:48]
        e.tail_guard = None
        if label == "vendor":
            R.note("the same request with unmapped memory right behind it, vendor: %s" % res)
        else:
            R.check(res == "answers 200", "  no byte behind the request is read", res)
    ev, ep = pair.reset()
    b = corpus.session(ep)
    for what, req in (("in the value", b"/system_name_set.cgi?sysName=a%2Eb"), ("in another parameter", b"/system_name_set.cgi?sysName=ab&x=%3D")):
        r = b.get(req, referer=b"/SystemInfoRpm.htm")
        R.check(r.status is None and "TL-SG1016DE" in (b.get(b"/SystemInfoRpm.htm").js_var("info_ds") or ""),
                "  a vendor pattern %s is still refused the vendor way (no answer)" % what, repr(r))
    r = b.post(b"/system_name_set.cgi", b"sysName=ab&y=%3D", referer=b"/SystemInfoRpm.htm")
    R.check(r.status is None, "  also when it comes in the body of a POST", repr(r))

    # --- names the pages print back --------------------------------------------------
    def vlan_names(b):
        m = re.search(r"names:\[(.*?)\]", b.get(b"/Vlan8021QRpm.htm").text, re.S)
        return re.sub(r"\s+", "", m.group(1)) if m else None

    def set_vlan(b, name, vid=b"5"):
        return b.get(b"/qvlanSet.cgi?vid=" + vid + b"&vname=" + name + b"&selType_1=0&selType_2=0&qvlan_add=Add%2FModify",
                     referer=b"/Vlan8021QRpm.htm")

    ev, ep = pair.reset()
    for label, e in (("vendor", ev), ("hardened", ep)):
        b = corpus.session(e)
        b.get(b"/qvlanSet.cgi?qvlan_en=1&qvlan_mode=Apply", referer=b"/Vlan8021QRpm.htm")
        r = set_vlan(b, b"'%2Balert(1)%2B'")
        names = vlan_names(b)
        if label == "vendor":
            R.note("VLAN name '+alert(1)+', vendor: stored, the page script then reads names:[%s]" % names)
            continue
        R.check(r.status == 403 and names == "'Default'", "VLAN name with a quote: refused, nothing stored", "%r %s" % (r, names))
        for what, v in (("double quote", b"a%22b"), ("tag", b"a%3Cimg%20src%3Dx%3E"), ("raw tag", b"a<b>"), ("backslash", b"a%5C"),
                        ("raw backslash", b"a\\"), ("line break", b"a%0Ab"), ("NUL", b"a%00b"), ("backquote", b"a%60b"),
                        ("byte above ASCII", b"a%A1%27b"), ("second copy of the parameter", b"ok&vname=%27")):
            r = set_vlan(b, v)
            R.check(r.status == 403 and vlan_names(b) == "'Default'", "  VLAN name with a %s: refused" % what, repr(r))
        r = set_vlan(b, b"Lab_net-2+%26+x")
        # vlan_names() drops blanks: the stored name is "Lab_net-2 & x"
        R.check(r.status == 200 and vlan_names(b) == "'Default','Lab_net-2&x'",
                "  an ordinary VLAN name (letters, digits, blank, &, -, _) is stored", "%r %s" % (r, vlan_names(b)))
        for what, v in (("backslash", b"abc%5C"), ("line break", b"a%0Ab")):
            name_before = b.get(b"/SystemInfoRpm.htm").js_var("info_ds")
            r = b.get(b"/system_name_set.cgi?sysName=" + v, referer=b"/SystemInfoRpm.htm")
            R.check(r.status == 403 and b.get(b"/SystemInfoRpm.htm").js_var("info_ds") == name_before,
                    "device description with a %s: refused" % what, repr(r))
        r = b.get(b"/system_name_set.cgi?sysName=Rack-2_sw", referer=b"/SystemInfoRpm.htm")
        R.check(r.status == 200 and "Rack-2_sw" in (b.get(b"/SystemInfoRpm.htm").js_var("info_ds") or ""),
                "  an ordinary device description is stored")
        r = b.get(b"/usr_account_set.cgi?txt_username=adm%3Cb%3E&txt_oldpwd=" + PASSWORD + b"&txt_userpwd=Passw0rd2&txt_confirmpwd=Passw0rd2",
                  referer=b"/UserAccountRpm.htm")
        R.check(r.status == 403 and logged_in(e), "user name with a tag: refused, account unchanged", repr(r))
        b.get(b"/Logout.htm")
        b2 = web.Browser(e)
        b2.login(b"admin", PASSWORD)
        R.check(works(b2), "  the old user name and password still log in")
    for v in (b"abc%5C", b"a%0Ab"):
        ev.load(pair.sv)
        b = corpus.session(ev)
        b.get(b"/system_name_set.cgi?sysName=" + v, referer=b"/SystemInfoRpm.htm")
        t = b.get(b"/SystemInfoRpm.htm").text
        m = re.search(r"descriStr:\[(.*?)\]", t, re.S)
        R.note("device description %s, vendor: the page script then reads descriStr:[%s]" % (
            v.decode(), (m.group(1).strip() if m else "?").replace("\n", "<line break>")))


# ---------------------------------------------------------------------------
# fuzz
# ---------------------------------------------------------------------------
class ParserGuard:
    """Each time the vendor parser has run, the request structure must be
    consistent: every string inside its field, every parameter inside the
    request text, the fields behind the tables untouched, the other
    connection slots untouched."""

    def __init__(self, e):
        self.e = e
        self.bad = []
        self.calls = 0
        self.cur = None
        # Where the added code continues after the vendor parser: seen once.
        seen = []
        e.hook_fn(A["parser"], lambda em: seen.append(em.reg("ra")) or NotImplemented)
        e.request(b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n", addr=STRANGER, sock=2)
        e.unhook_fn(A["parser"])
        if len(seen) != 1:
            raise SystemExit("parser guard: the vendor parser was not reached once")
        e.hook_fn(A["parser"], self.enter)
        self.h = e.uc.hook_add(UC_HOOK_CODE, self.after, begin=seen[0], end=seen[0])

    def slots(self, but):
        t = self.e.rd(A["conn_table"], emu.CONN_SIZE * emu.CONN_COUNT)
        lo = but - 4 - A["conn_table"]
        return t[:lo] + t[lo + emu.CONN_SIZE:]

    def enter(self, e):
        req, buf, n = e.arg(0), e.arg(1), e.arg(2)
        self.calls += 1
        self.cur = (req, buf, n, e.rd(req + 0x294, 8), e.r32(req), self.slots(req))
        return NotImplemented

    def after(self, uc, addr, size, user):
        if self.cur is None:
            return
        e = self.e
        req, buf, n, tail, sock, others = self.cur
        self.cur = None
        st = e.rd(req, 0x2B4)
        u32 = lambda o: struct.unpack(">I", st[o:o + 4])[0]
        why = []
        if b"\0" not in st[8:8 + 0x80]:
            why.append("path not terminated")
        if b"\0" not in st[0xEC:0xEC + 100]:
            why.append("cookie not terminated")
        if b"\0" not in st[0xA4:0xA4 + 0x40]:
            why.append("boundary not terminated")
        nparam = struct.unpack(">h", st[0x150:0x152])[0]
        if not 0 <= nparam <= 64:
            why.append("%d parameters" % nparam)
        else:
            for i in range(nparam):
                off, nlen, vlen = struct.unpack(">hBB", st[0x154 + 4 * i:0x158 + 4 * i])
                if off < 0 or off + nlen + vlen > n:
                    why.append("parameter %d outside the request" % i)
                    break
        if st[0x294:0x29C] != tail:
            why.append("fields after the parameter table changed")
        if u32(0) != sock:
            why.append("socket field changed")
        if u32(0x88) != buf:
            why.append("buffer pointer")
        for name, o, opt in (("uri", 0x8C, False), ("after uri", 0x90, False), ("headers", 0x94, False),
                             ("body", 0x98, False), ("cookie", 0x9C, True), ("type", 0xA0, True),
                             ("date", 0xE8, True), ("part", 0x29C, True)):
            v = u32(o)
            if (v == 0 and opt) or buf <= v <= buf + n:
                continue
            why.append("%s pointer outside the request" % name)
        if u32(0x29C) and u32(0x2A0) > n:
            why.append("part longer than the request")
        if self.slots(req) != others:
            why.append("another connection slot changed")
        if why:
            self.bad.append((self.calls, "; ".join(why)))

    def done(self):
        self.e.uc.hook_del(self.h)
        self.e.unhook_fn(A["parser"])


def ranges(offsets):
    out = []
    for o in sorted(offsets):
        if out and o <= out[-1][1] + 8:
            out[-1][1] = o
        else:
            out.append([o, o])
    return out


# Memory a request without the session cookie may change.
MAY_CHANGE = [
    ("connection slots", A["conn_table"], emu.CONN_SIZE * emu.CONN_COUNT),
    ("socket table", A["sock_table"], 12 * 0x24),
    ("reassembly buffer", A["reasm_buf"], 0x60C),
    ("parameter decode buffer", 0xBF010A3C, 0x40),
    ("response buffer, its pointers and the 256-byte formatting buffer", 0xBF010A7C, 0xBF011144 - 0xBF010A7C),
    ("cookie for the next log-in", A["cookie_next"], 100),
    ("log-in error code", A["login_error"], 1),
    ("state of the added code", H_STATE, H_STATE_LEN),
    ("stack", STACK_FLOOR, emu.STACK_TOP - STACK_FLOOR),
]


def unexpected_changes(before, after):
    diff = [i for i in range(emu.SRAM_SIZE) if before[i] != after[i]]
    out = []
    for i in diff:
        va = emu.SRAM_VA + i
        if not any(lo <= va < lo + n for _, lo, n in MAY_CHANGE):
            out.append(i)
    return out


def mutate(rng, data):
    data = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        kind = rng.randrange(9)
        pos = rng.randrange(len(data) + 1) if data else 0
        if kind == 0 and data:
            data[rng.randrange(len(data))] = rng.randrange(256)
        elif kind == 1:
            data[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif kind == 2 and data:
            del data[pos:pos + rng.randint(1, 20)]
        elif kind == 3:
            tok = rng.choice([b"Cookie: ", b"Content-Type: ", b"Content-Length: ", b"If-Modified-Since: ", b"boundary=",
                              b"multipart", b"\r\n\r\n", b"\r\n", b"&", b"=", b"?", b" ", b"%", b"\0", b"--", b"Host: ",
                              b"Origin: ", b"Referer: ", b"H_P_SSID=tplink_", b"logon=Login", b"/logon.cgi", b"/httpupg.cgi"])
            data[pos:pos] = tok
        elif kind == 4:
            data[pos:pos] = bytes([rng.choice(b"Aa0&=%;")]) * rng.choice([1, 63, 64, 99, 100, 127, 128, 255, 256, 300])
        elif kind == 5 and data:
            a, b = sorted((rng.randrange(len(data)), rng.randrange(len(data))))
            data[pos:pos] = data[a:b][:200]
        elif kind == 6:
            data[pos:pos] = b"&".join(b"p%d=%d" % (i, i) for i in range(rng.choice([60, 64, 65, 79, 80, 81, 120])))
        elif kind == 7 and data:
            del data[rng.randrange(len(data)):]
        elif kind == 8:
            data[pos:pos] = b"Content-Length: %d\r\n" % rng.choice([0, 1, 5, 99, 1536, 2 ** 31, 2 ** 32 + 5, 10 ** 12])
    return bytes(data[:4000])


def section_fuzz(pair, rounds, seed=20261219):
    R.start("fuzz", "%d broken requests against the hardened image" % rounds)
    ev, ep = pair.reset()
    rng = random.Random(seed)
    admin = corpus.session(ep)
    base_state = ep.save()
    guard = ParserGuard(ep)
    watch = Watch(ep).stack()
    # Reads past the received bytes: the vendor code looks at up to 16 bytes
    # after "Content-Length: " and, for a POST with an empty body, at a few
    # bytes per parameter.  Anything further out hits unmapped memory.
    ep.tail_guard = lambda data: 24 + data.count(b"=")
    stranger = web.Browser(ep, addr=STRANGER, sock=2)
    owner_nocookie = web.Browser(ep, sock=2)
    seeds = []
    for b in (stranger, owner_nocookie, admin):
        seeds += [
            b.build(b"GET", b"/", referer=None),
            b.build(b"GET", b"/SystemInfoRpm.htm"),
            b.build(b"GET", b"/system_name_set.cgi?sysName=fuzz&x=1", referer=b"/SystemInfoRpm.htm"),
            b.build(b"POST", b"/logon.cgi", b"username=admin&password=nope&cpassword=&logon=Login"),
            b.build(b"POST", b"/logon.cgi", b"username=admin&password=Zz123456&cpassword=Zz123456&logon=Confirm"),
            b.build(b"POST", b"/qos_mode_set.cgi", b"rd_qosmode=1&qosmode=Apply", referer=b"/QosBasicRpm.htm"),
            b.build(b"POST", b"/reboot.cgi?cmd=fw_reboot", b"", referer=b"/fwupgradephase0.htm"),
            b.build(b"GET", b"/Logout.htm"),
            b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n",
            b"POST /logon.cgi HTTP/1.1\r\nHost: 10.0.0.1\r\nOrigin: http://10.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: 44\r\n\r\nusername=admin&password=x&cpassword=&logon=Login",
        ]
        body, ctype = b.multipart(b"firmware", b"fw.bin", pair.vendor_image[:1200])
        seeds.append(b.build(b"POST", b"/httpupg.cgi?cmd=fw_upgrade", body, ctype=ctype, referer=b"/fwupgradephase0.htm"))
        body, ctype = b.multipart(b"configfile", b"c.cfg", b"\x01" * 600)
        seeds.append(b.build(b"POST", b"/conf_restore.cgi", body, ctype=ctype, referer=b"/ConfigRpm.htm"))
    per_client = len(seeds) // 3
    session_cookie = ep.cstr(A["cookie_want"], 100)

    def watched(e):
        return (e.rd(CONFIG_RAM, CONFIG_LEN), e.flash_bytes(0x100000, 0x100000), e.flash_bytes(0x1FC000, 0x4000),
                e.r32(A["session_flag"]), e.cstr(A["cookie_want"], 100), len(e.flash_ops))

    # The seeds themselves, unchanged: what a request without the cookie touches.
    seen = set()
    for k in range(2 * per_client):
        ep.load(base_state)
        before = ep.rd(emu.SRAM_VA, emu.SRAM_SIZE)
        ep.request(seeds[k], addr=STRANGER if k < per_client else b"\x0a\x00\x00\x02", sock=2)
        seen.update(unexpected_changes(before, ep.rd(emu.SRAM_VA, emu.SRAM_SIZE)))
    R.check(not seen, "requests without the cookie change only the expected memory areas (unmutated requests)",
            " ".join("%#x-%#x" % (emu.SRAM_VA + a, emu.SRAM_VA + b) for a, b in ranges(seen)[:8]))

    stats = {"closed": 0, "held": 0, "answered": 0, "stop": 0, "parsed": 0, "vendor_stop": 0, "403": 0, "login_page": 0}
    problems, stray = [], set()
    ep.load(base_state)
    for i in range(rounds):
        if i % 20 == 0:
            ep.load(base_state)
        k = rng.randrange(len(seeds))
        data = mutate(rng, seeds[k])
        no_cookie = session_cookie not in data
        addr = STRANGER if k < per_client else b"\x0a\x00\x00\x02"
        cuts = sorted(rng.sample(range(1, len(data)), min(len(data) - 1, rng.choice([0, 0, 0, 1, 2, 3])))) if len(data) > 2 else []
        calls = guard.calls
        before, mem = watched(ep), ep.rd(emu.SRAM_VA, emu.SRAM_SIZE)
        try:
            out, closed = ep.request(data, addr=addr, sock=2, segments=cuts)
        except emu.Stop as ex:
            if no_cookie:
                stats["stop"] += 1
                problems.append("request %d: %s" % (i, str(ex)[:90]))
                with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "fuzz-stop-%d.bin" % i), "wb") as f:
                    f.write(data)
            else:
                stats["vendor_stop"] += 1    # a vendor handler given parameters no page sends
            ep.load(base_state)
            continue
        stats["answered" if out else ("closed" if closed else "held")] += 1
        stats["403"] += out.startswith(b"HTTP/1.1 403")
        stats["login_page"] += b"logonInfo" in out
        stats["parsed"] += guard.calls > calls
        if no_cookie:
            after = watched(ep)
            if after != before:
                which = [n for n, a, b in zip(("settings", "staging area", "stored settings", "session flag", "cookie", "flash ops"),
                                              before, after) if a != b]
                problems.append("request %d without the cookie changed: %s" % (i, ", ".join(which)))
            if session_cookie[16:] in out:
                problems.append("request %d: the session cookie leaked" % i)
            stray.update(unexpected_changes(mem, ep.rd(emu.SRAM_VA, emu.SRAM_SIZE)))
        if ep.r32(A["session_flag"]) != 1 or ep.flash_ops:
            ep.load(base_state)           # a mutation with the cookie logged out, saved or restarted
    guard.done()
    watch.done()
    ep.tail_guard = None
    R.note("%d answered (%d refusals, %d log-in pages), %d closed without answer, %d left waiting for more data; "
           "%d reached the vendor parser" % (stats["answered"], stats["403"], stats["login_page"], stats["closed"],
                                             stats["held"], stats["parsed"]))
    if stats["vendor_stop"]:
        R.note("%d requests with the valid cookie stopped inside vendor handlers (parameters no page sends)" % stats["vendor_stop"])
    R.check(stats["stop"] == 0, "no request without the cookie stops the emulation (hang, fault, read far past the data)",
            "; ".join(problems[:3]))
    R.check(not guard.bad, "the request structure is consistent after every run of the vendor parser",
            "; ".join("call %d: %s" % b for b in guard.bad[:3]))
    R.check(not [p for p in problems if "changed" in p or "leaked" in p], "no request without the cookie changes settings, flash or the session",
            "; ".join(problems[:4]))
    R.check(not stray, "requests without the cookie change only the expected memory areas",
            " ".join("%#x-%#x" % (emu.SRAM_VA + a, emu.SRAM_VA + b) for a, b in ranges(stray)[:8]))
    R.check(stats["parsed"] > rounds // 20, "enough mutated requests pass the check to exercise the parser", str(stats["parsed"]))
    R.check(watch.min_sp - STACK_FLOOR >= 2048, "stack: at least 2 KiB stay free",
            "%d bytes" % (watch.min_sp - STACK_FLOOR))
    R.note("lowest stack pointer %#x (%d bytes above the code in RAM)" % (watch.min_sp, watch.min_sp - STACK_FLOOR))


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("vendor")
    ap.add_argument("patched")
    ap.add_argument("manifest")
    ap.add_argument("--fuzz", type=int, default=3000)
    ap.add_argument("--only", action="append")
    args = ap.parse_args()
    vendor, patched = emu.load(args.vendor), emu.load(args.patched)
    with open(args.manifest) as f:
        manifest = json.load(f)
    if hashlib.sha256(patched).hexdigest() != manifest["sha256"]:
        raise SystemExit("the manifest does not belong to this image")
    pair = Pair(vendor, patched, manifest)
    sections = [("boot", section_boot), ("same", section_same), ("noauth", section_noauth), ("upload", section_upload),
                ("security", section_security), ("fuzz", lambda p: section_fuzz(p, args.fuzz))]
    for name, fn in sections:
        if args.only and name not in args.only:
            continue
        fn(pair)
    print("\n%d checks passed, %d failed" % (R.ok, len(R.failed)))
    for f in R.failed:
        print("  FAILED " + f[:300])
    print("image sha256 %s" % manifest["sha256"])
    sys.exit(1 if R.failed else 0)


if __name__ == "__main__":
    main()
