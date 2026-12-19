#!/usr/bin/env python3
"""Run functions of the TL-SG1016DE v7 firmware in Unicorn.

The image is mapped where it runs (flash at 0xBFC00000, also visible at
0xB4000000 as on the device), the SRAM is filled the way the start-up code
fills it, and single firmware functions are called with a model of the
socket layer around them.  Hardware registers are memory with two rules
(see _mmio_read); the image is started from its first instruction with
Emu.boot().  Nothing here talks to a real switch.

Unicorn 2.1 limitation that shapes the tests: a memory hook whose callback
fires for an instruction in a branch delay slot leaves the engine unusable.
So no memory hooks on RAM; overruns are caught with unmapped memory behind
the data (tail_guard) and by checking structures at code hooks.
"""
import ctypes
import os
import struct
import sys

from unicorn import (UC_ARCH_MIPS, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE, UC_HOOK_MEM_UNMAPPED, UC_MODE_BIG_ENDIAN, UC_MODE_MIPS32,
                     UC_PROT_ALL, Uc, UcError)
from unicorn import mips_const as mc

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import tpfw  # noqa: E402

FLASH_VA, FLASH_VA2, FLASH_SIZE = 0xBFC00000, 0xB4000000, 0x200000
SRAM_VA, SRAM_SIZE = 0xBF000000, 0x20000
IMAGE_OFF = 0x8000
RET_VA = 0xBFC00100            # inside the boot loader area, never executed
STACK_TOP = 0xBF01F800         # what the start-up code sets
SCRATCH_VA, SCRATCH_SIZE = 0xA0100000, 0x100000   # packets from "the network"
ENTRY_VA = 0xBFC08410          # first instruction of the image
MAIN_LOOP_VA = 0xBFC2ECF0      # first call of the task runner in main()
MMIO = ((0xB8000000, 0x10000), (0xBB000000, 0x20000))
SMI_CTRL, SMI_DATA = 0x1B00A1BC, 0x1B00A1C0

A = {  # addresses in firmware 1.0.1 Build 20240628
    "http_recv": 0xBF01CBD8, "http_accept": 0xBFC3B1D8, "http_closed": 0xBFC3B188,
    "http_init": 0xBFC3B0A8, "gate": 0xBFC3C848, "set_handler": 0xBFC3ADF4,
    "parser": 0xBF01C514, "complete": 0xBF01C420, "dispatcher": 0xBFC3B384,
    "tcp_send": 0xBFC385A4, "sock_close": 0xBFC3870C, "sock_new": 0xBFC382C0,
    "sock_bind": 0xBFC3867C, "sock_listen": 0xBFC38610, "sock_ctx_set": 0xBFC383BC,
    "console_printf": 0xBFC11684,
    "utility_rx": 0xBFC48B80, "tddp_rx": 0xBFC4B468,
    "sock_accepted": 0xBFC381CC, "sock_closed": 0xBFC38124,
    "udelay": 0xBFC10B58, "mdelay": 0xBFC10B8C, "sign_check": 0xBFC4AE30,
    "flash_dev": 0xBF018E68, "flash_erase": 0xBF0193AC, "flash_write": 0xBF019054,
    "crc32": 0xBF01A938, "commit_reboot": 0xBFC514EC,
    "conn_table": 0xBF00F950, "sock_table": 0xBF00F780,
    "reasm_buf": 0xBF010430, "reasm_len": 0xBF010A34, "reasm_sock": 0xBF010A38,
    "session_flag": 0xBF011150, "session_addr": 0xBF0182C4, "session_idle": 0xBF011160,
    "login_error": 0xBF011162, "cookie_next": 0xBF001414, "cookie_want": 0xBF001478,
    "uptime": 0xBF002AC0, "ticks": 0xBF002AC4, "handler_ptr": 0xBF011144,
    "upgrade_state": 0xBF011164, "reboot_flag": 0xBF0013E0,
}
CONN_SIZE, CONN_COUNT = 0x2B8, 4


def phys(va):
    return va & 0x1FFFFFFF


class Stop(Exception):
    pass


class Emu:
    def __init__(self, image, insn_limit=40_000_000):
        self.img = tpfw.Image(image)
        self.insn_limit = insn_limit
        self.uc = uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
        # One flash, visible at two addresses.
        self.flash = (ctypes.c_ubyte * FLASH_SIZE)(*([0xFF] * FLASH_SIZE))
        ctypes.memmove(ctypes.addressof(self.flash) + IMAGE_OFF, bytes(image), len(image))
        uc.mem_map_ptr(phys(FLASH_VA), FLASH_SIZE, UC_PROT_ALL, self.flash)
        uc.mem_map_ptr(phys(FLASH_VA2), FLASH_SIZE, UC_PROT_ALL, self.flash)
        uc.mem_map(phys(SRAM_VA), SRAM_SIZE)
        uc.mem_map(phys(SCRATCH_VA), SCRATCH_SIZE)
        # Hardware registers: memory that reads back what was written, plus
        # the two rules in _mmio_read below.
        for base, size in MMIO:
            uc.mem_map(phys(base), size)
            uc.hook_add(UC_HOOK_MEM_READ, self._mmio_read, begin=phys(base), end=phys(base) + size - 1)
            uc.hook_add(UC_HOOK_MEM_WRITE, self._mmio_write, begin=phys(base), end=phys(base) + size - 1)
        self.phy_id3 = 0xC983
        self.phy_regs = {}
        self._streak = (None, 0)
        self._restore = None
        self.polled = {}
        self.loop_sp = STACK_TOP - 0x100
        self.hooks = {}
        self.sent = {}            # socket -> bytearray
        self.closed = []
        self.console = []
        self.flash_ops = []
        self.trace_mem = None
        self.unmapped = []
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)
        self.hook_fn(A["tcp_send"], self._tcp_send)
        self.hook_fn(A["sock_close"], self._sock_close)
        self.hook_fn(A["console_printf"], self._console)
        self.hook_fn(A["flash_dev"], lambda e: 0)
        self.hook_fn(A["flash_erase"], self._flash_erase)
        self.hook_fn(A["flash_write"], self._flash_write)
        self.hook_fn(A["commit_reboot"], self._commit)
        self.hook_fn(A["udelay"], lambda e: 0)
        self.hook_fn(A["mdelay"], lambda e: 0)
        self.scratch = SCRATCH_VA
        self.tail_guard = None
        self.after_packet = None      # bytes to leave behind a packet and its slack in place of the zero byte
        self.min_sp = STACK_TOP

    # ---- registers and memory ---------------------------------------------
    def reg(self, name):
        return self.uc.reg_read(getattr(mc, "UC_MIPS_REG_" + name.upper()))

    def setreg(self, name, v):
        self.uc.reg_write(getattr(mc, "UC_MIPS_REG_" + name.upper()), v & 0xFFFFFFFF)

    def rd(self, va, n):
        return bytes(self.uc.mem_read(phys(va), n))

    def wr(self, va, data):
        self.uc.mem_write(phys(va), bytes(data))

    def r32(self, va):
        return struct.unpack(">I", self.rd(va, 4))[0]

    def w32(self, va, v):
        self.wr(va, struct.pack(">I", v & 0xFFFFFFFF))

    def r16(self, va):
        return struct.unpack(">H", self.rd(va, 2))[0]

    def r8(self, va):
        return self.rd(va, 1)[0]

    def cstr(self, va, limit=4096):
        out = bytearray()
        while len(out) < limit:
            b = self.r8(va + len(out))
            if not b:
                break
            out.append(b)
        return bytes(out)

    def arg(self, i):
        if i < 4:
            return self.reg("a%d" % i)
        return self.r32(self.reg("sp") + 4 * i)

    # ---- calling ------------------------------------------------------------
    def hook_fn(self, va, fn):
        """Replace a firmware function: fn(emu) -> return value or None."""
        if va not in self.hooks:
            self.uc.hook_add(UC_HOOK_CODE, self._code_hook, begin=va, end=va)
        self.hooks[va] = fn

    def unhook_fn(self, va):
        self.hooks[va] = None

    def _code_hook(self, uc, addr, size, user):
        fn = self.hooks.get(addr)
        if fn is None:
            return
        ret = fn(self)
        if ret is NotImplemented:
            return                  # observe only, let the function run
        self.setreg("v0", ret or 0)
        self.setreg("pc", self.reg("ra"))

    def _on_unmapped(self, uc, access, addr, size, value, user):
        self.unmapped.append((self.reg("pc"), addr, access))
        return False

    def call(self, va, *args):
        sp = self.loop_sp - 0x40
        self.setreg("sp", sp)
        for i, a in enumerate(args):
            if i < 4:
                self.setreg("a%d" % i, a)
            else:
                self.w32(sp + 4 * i, a)
        self.setreg("ra", RET_VA)
        try:
            self.uc.emu_start(va, RET_VA, count=self.insn_limit)
        except UcError as e:
            raise Stop("%s at pc=%#x (unmapped: %s)" % (
                e, self.reg("pc"), ["pc=%#x addr=%#x" % (p, a) for p, a, _ in self.unmapped[-2:]]))
        if self.reg("pc") != RET_VA:
            raise Stop("instruction limit reached at pc=%#x" % self.reg("pc"))
        return self.reg("v0")

    # ---- hardware model -------------------------------------------------------
    def _mmio_write(self, uc, access, addr, size, value, user):
        self._undo_flip(uc)
        self._streak = (None, 0)

    def _undo_flip(self, uc):
        if self._restore:
            uc.mem_write(*self._restore)
            self._restore = None

    def _mmio_read(self, uc, access, addr, size, value, user):
        self._undo_flip(uc)
        if addr == SMI_CTRL:
            # PHY access through the switch: the command finishes at once.
            ctrl = struct.unpack(">I", uc.mem_read(SMI_CTRL, 4))[0]
            if ctrl & 1:
                if not ctrl & 4:                    # a read
                    reg, page = (ctrl >> 20) & 0x1F, (ctrl >> 3) & 0xFFF
                    data = struct.unpack(">I", uc.mem_read(SMI_DATA, 4))[0]
                    v = self.phy_read((data >> 16) & 0x3F, page, reg)
                    uc.mem_write(SMI_DATA, struct.pack(">I", (data & 0xFFFF0000) | v))
                uc.mem_write(SMI_CTRL, struct.pack(">I", ctrl & ~1))
            self._streak = (None, 0)
            return
        # A register read again and again with nothing else happening is a
        # wait for the hardware: answer with the inverted value until the
        # code moves on.  The stored value comes back at the next access.
        last, n = self._streak
        n = n + 1 if last == addr else 1
        self._streak = (addr, n)
        if n > 64:
            self.polled[addr] = self.polled.get(addr, 0) + 1
            cur = bytes(uc.mem_read(addr, size))
            uc.mem_write(addr, bytes((~b) & 0xFF for b in cur))
            self._restore = (addr, cur)

    def phy_read(self, port, page, reg):
        """Just enough of a PHY for the probe at start to accept it."""
        if (page, reg) == (0x260, 0x12):
            return 0x00D0
        if (page, reg) == (0x327, 0x15):
            return 0x0080
        return {1: 0x7949, 2: 0x001C, 3: self.phy_id3}.get(reg, 0)

    # ---- start-up ---------------------------------------------------------------
    def boot(self, trace=None, limit=1_500_000_000):
        """Run the image from its first instruction to the main loop.

        trace: an object with update(bytes), fed the address of every basic
        block that runs.  The check of the device signature is answered
        with "valid": the image has no signature of a real unit.
        """
        self._undo_flip(self.uc)
        self.uc.mem_write(phys(SRAM_VA), b"\0" * SRAM_SIZE)
        self.hook_fn(A["sign_check"], lambda e: 1)
        handle = None
        if trace is not None:
            pack = struct.Struct(">I").pack

            def on_block(uc, addr, size, user):
                trace.update(pack(addr))
            handle = self.uc.hook_add(UC_HOOK_BLOCK, on_block)
        reached = []

        def at_loop(uc, addr, size, user):
            reached.append(addr)
            uc.emu_stop()
        stop = self.uc.hook_add(UC_HOOK_CODE, at_loop, begin=MAIN_LOOP_VA, end=MAIN_LOOP_VA)
        try:
            self.uc.emu_start(ENTRY_VA, RET_VA, count=limit)
        except UcError as e:
            raise Stop("start-up: %s at pc=%#x ra=%#x" % (e, self.reg("pc"), self.reg("ra")))
        finally:
            self.uc.hook_del(stop)
            if handle is not None:
                self.uc.hook_del(handle)
        if not reached:
            raise Stop("start-up did not reach the main loop (pc=%#x)" % self.reg("pc"))
        self._undo_flip(self.uc)
        self.loop_sp = self.reg("sp")
        self.unhook_fn(A["sign_check"])
        return self

    def save(self):
        st = {"sram": self.rd(SRAM_VA, SRAM_SIZE), "flash": bytes(self.flash), "loop_sp": self.loop_sp,
              "cpu": self.uc.context_save()}
        for base, size in MMIO:
            st["mmio%x" % base] = self.rd(base, size)
        return st

    def load(self, st):
        self.wr(SRAM_VA, st["sram"])
        ctypes.memmove(ctypes.addressof(self.flash), st["flash"], FLASH_SIZE)
        for base, size in MMIO:
            self.wr(base, st["mmio%x" % base])
        self.loop_sp = st["loop_sp"]
        self.uc.context_restore(st["cpu"])      # a run that stopped half-way leaves the CPU in any state
        self._streak, self._restore = (None, 0), None
        self.sent.clear()
        del self.closed[:], self.console[:], self.flash_ops[:], self.unmapped[:]
        self.scratch = SCRATCH_VA

    # ---- models of the surroundings ----------------------------------------
    def _tcp_send(self, e):
        sock, buf, n = self.arg(0), self.arg(1), self.arg(2)
        self.sent.setdefault(sock, bytearray()).extend(self.rd(buf, n) if n < 0x10000 else b"")
        return 0

    def _sock_close(self, e):
        self.closed.append(self.arg(0))
        return 0

    def _console(self, e):
        self.console.append(self.cstr(self.arg(0), 200))
        return 0

    def _flash_erase(self, e):
        first, last = self.arg(1), self.arg(2)
        self.flash_ops.append(("erase", first, last))
        for sec in range(first, last + 1):
            if 0 <= sec < FLASH_SIZE // 0x1000:
                ctypes.memset(ctypes.addressof(self.flash) + sec * 0x1000, 0xFF, 0x1000)
        return 0

    def _flash_write(self, e):
        src, dst, n = self.arg(0), self.arg(1), self.arg(2)
        self.flash_ops.append(("write", dst, n))
        off = dst - FLASH_VA2 if FLASH_VA2 <= dst < FLASH_VA2 + FLASH_SIZE else dst - FLASH_VA
        if not (0 <= off and off + n <= FLASH_SIZE) or n > 0x10000:
            self.flash_ops.append(("bad write", dst, n))
            return 0
        data = self.rd(src, n)
        for i, b in enumerate(data):               # flash can only clear bits
            self.flash[off + i] &= b
        return 0

    def _commit(self, e):
        self.flash_ops.append(("commit", 0, 0))
        return 0

    def flash_bytes(self, off, n):
        return bytes(self.flash[off:off + n])

    # ---- HTTP at the socket callback level -----------------------------------
    LISTEN = 0                 # the web server's listening socket after start-up

    def put_packet(self, data, slack=64):
        """Store received bytes; the bytes after them are a fixed pattern so
        that reads past the end show up, and then one zero byte.  The vendor
        code takes the request for a C string in one place (the pattern
        filter in front of the device description handler) and reads on to
        the next zero; without one its answer would depend on what earlier
        packets left behind, differently in each emulator.

        With tail_guard set (a function of the data that returns a number
        of bytes) the packet is placed so that only that many bytes after
        it are mapped: a read further out stops the emulation."""
        if self.tail_guard is not None:
            slack = self.tail_guard(data)
            va = SCRATCH_VA + SCRATCH_SIZE - len(data) - slack
            self.wr(va, bytes(data) + b"\xA5" * slack)
            return va
        need = (len(data) + slack + 0x40) & ~0xF
        if self.scratch + need > SCRATCH_VA + SCRATCH_SIZE - 0x1000:
            self.scratch = SCRATCH_VA
        va = self.scratch
        self.scratch += need
        self.wr(va, bytes(data) + b"\xA5" * slack + (self.after_packet if self.after_packet is not None else b"\0"))
        return va

    def accept(self, sock, addr=b"\x0a\x00\x00\x02", port=50000):
        """A client connected: what the TCP layer does for the web server."""
        self.call(A["sock_accepted"], self.LISTEN, sock, struct.unpack(">I", addr)[0], port)
        return self.r32(A["sock_table"] + sock * 0x24 + 0x20)     # connection context

    def _finish_close(self, sock):
        self.call(A["sock_closed"], sock)

    def recv(self, sock, data):
        va = self.put_packet(data)
        self.last_packet = (va, len(data))
        n_closed = len(self.closed)
        self.call(A["http_recv"], sock, va, len(data))
        closed = sock in self.closed[n_closed:]
        if closed:
            self._finish_close(sock)
        return closed

    def request(self, data, addr=b"\x0a\x00\x00\x02", sock=1, segments=None):
        """One connection: accept, deliver the bytes (optionally cut at the
        given offsets), return (response bytes, closed by the switch?)."""
        self.sent.pop(sock, None)
        self.accept(sock, addr)
        cuts = [0] + list(segments or []) + [len(data)]
        closed = False
        for a, b in zip(cuts, cuts[1:]):
            if b > a:
                closed = self.recv(sock, data[a:b])
                if closed:
                    break
        if not closed:                              # the client goes away
            self._finish_close(sock)
        return bytes(self.sent.get(sock, b"")), closed


_boot_cache = {}


def booted(image):
    """An emulator that has started the image twice (the first start writes
    the factory settings to the empty flash, the second finds them), and
    the state to return to with Emu.load()."""
    key = bytes(image)
    if key not in _boot_cache:
        e = Emu(image)
        e.boot()
        first_console = list(e.console)
        del e.console[:]
        e.boot()
        e.boot_console = (first_console, list(e.console))
        _boot_cache[key] = (e, e.save())
    e, st = _boot_cache[key]
    e.load(st)
    return e, st


def load(path):
    with open(path, "rb") as f:
        return f.read()
