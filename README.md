# TL-SG1016DE hardened

A security review of the firmware of the TP-Link **TL-SG1016DE v7** (16-port
gigabit "Easy Smart" switch) and a hardened build of that firmware.

The vendor firmware 1.0.1 Build 20240628 is a single program without an
operating system. One malformed request from any host on the network makes
its management code jump to address 0, it answers two UDP protocols that
need no password, and it protects the administrator's session with little
more than the client address. The hardened image `h1` is the same firmware with those
doors closed: 19 vendor instructions are redirected to about 10 KiB of new C
code that is placed in unused space of the image.

| | |
|---|---|
| Device | TP-Link TL-SG1016DE, hardware version 7.0 (`TL-SG1016DE(UN) 7.0`) |
| Chip | Realtek RTL8382L, MIPS32 big-endian, 2 MiB flash, 128 KiB RAM |
| Base firmware | 1.0.1 Build 20240628 Rel.34903 |
| Hardened image | `sg1016de-v7-h1.bin` in [Releases](https://github.com/woffko/TL-SG1016DE-hardened/releases), 1 013 324 bytes |
| SHA-256 | `f0b826ef712195ccb1929ba84ab16fe3455751b98e1155acd7d78d51a76cd132` |
| Shown on System Info | `1.0.1 Build 20240628 Rel.34903 h1` |

> **Tested on one switch.** The image was installed on a single TL-SG1016DE
> v7 and works there. It has not run on any other unit, and it is for
> hardware version 7.0 only: other hardware versions of the TL-SG1016DE have
> their own firmware files. An image that does not start cannot be undone
> without a flash programmer. This is not a TP-Link product and TP-Link has
> nothing to do with it. You install it at your own risk.

## What the review found

Sixteen findings, V1 to V16, in [docs/findings.md](docs/findings.md). The
ones that matter most:

- **Before log-in, from any host that can reach the switch:** a multipart
  request without `boundary=`, or a POST without `Content-Type`, makes the
  switch jump to address 0 (V3). The `Cookie` header and the parameter list
  are copied without a length check (V4).
- **Two UDP protocols without a password:** UDP 1040 (a factory protocol:
  restart, change of the MAC address) and UDP 29808 (the Easy Smart utility
  protocol: settings readable, fixed RC4 key, RSA private key in the image)
  (V1, V2).
- **The session:** a global flag plus the client address. The cookie comes
  from a generator without entropy, is not asked for when a firmware image
  is uploaded, and is sent to anyone after a failed log-in (V5 to V7).
  `/Logout.htm` from any address ends the administrator's session (V8).
- **The administrator's browser:** settings change by plain GET, nothing
  looks at `Origin` or `Referer`, and the 802.1Q VLAN name is printed into
  the page script unfiltered, so a stored `'+alert(1)+'` runs as script
  (V10, V11).

As of 2026-12-19 these findings have not been sent to the vendor from this
project.

## What the hardened image does

The full list is in [docs/hardened-image.md](docs/hardened-image.md).

- UDP 1040 and UDP 29808 are switched off.
- Every HTTP request is checked before the vendor parser sees it (method,
  line ends, lengths, parameter count, headers, `Content-Length`, multipart
  boundary). What does not pass is dropped.
- Everything except the log-in itself needs the session flag, the session
  address and the session cookie; the cookie is 128 bits from ChaCha20 and
  carries `HttpOnly` and `SameSite=Strict`.
- Requests that can change something must carry an `Origin` or `Referer`
  that names the switch; `Host` must be an IP address.
- Five wrong passwords lock the log-in for 30 seconds.
- `/Logout.htm` works only for the session's owner.
- Quotes, angle brackets and backslashes are refused in the device
  description, the user name and VLAN names.
- `X-Frame-Options`, `X-Content-Type-Options` and `Referrer-Policy` on every
  answer.

No instruction that runs during start-up is changed.

**Not fixed, because this firmware cannot do it:** management is plain HTTP.
Whoever can read the traffic between you and the switch reads the password.
Keep the management address in a network you trust. The other open points
are listed in [docs/hardened-image.md](docs/hardened-image.md#what-is-not-changed).

## What changes for you

- Open the switch by its IP address, not by a DNS name.
- The browser must send `Referer` or `Origin`, as browsers do by default.
  An extension that removes them makes every change fail with 403.
- The Easy Smart Configuration Utility no longer finds or configures the
  switch. The web interface is the only way in.
- Five wrong passwords lock the log-in for 30 seconds, for everybody.
- Settings, user name and password stay as they were.

## How it was checked

**In an emulator.** Both images run from the first instruction under
Unicorn, side by side: 455 checks, none failed. Start-up is identical
instruction for instruction; a logged-in browser gets the same answers on
240 requests including 35 real setting changes; firmware upload works in
both directions; each change is shown next to the vendor behaviour; 4000
mutated requests leave the hardened image standing.
See [docs/testing.md](docs/testing.md) and
[release/h1/test-output.txt](release/h1/test-output.txt).

**By an independent verifier.** `tools/verify_image.py` shares no code with
the builder. It accounts for every byte that differs from the vendor image
and decodes every changed instruction.

**On one real switch.** See [docs/on-hardware.md](docs/on-hardware.md).

| Seen on the switch | How |
|---|---|
| The vendor update page accepts the image, the boot loader installs it, the switch starts | owner's report |
| Settings and password survive the update; log-in works; System Info shows `h1` | owner's report, picture of the page |
| Eleven requests without log-in are answered exactly as the emulator predicts for the hardened image, byte for byte: the added headers, the fixed cookie for strangers, 403 for a `Host` that is a name and for a missing or foreign `Referer` | `tools/livecheck.py` |
| UDP 1040 does not answer the one packet the vendor firmware answers | `tools/udpprobe.ps1`, with a control |

Known from the emulator only: the silence of UDP 29808, the log-in lock,
the name filter, the behaviour under broken requests, a firmware upload to
the hardened image, and the way back to the vendor image.

## Installing

Take `sg1016de-v7-h1.bin` from [Releases](https://github.com/woffko/TL-SG1016DE-hardened/releases) and compare its
SHA-256 with the value above.

The update replaces the only copy of the running firmware. If an image does
not start there is no second copy to fall back to and no recovery mode is
known; the way back is then a flash programmer on the SPI flash chip.

Reasons to expect that the image starts: start-up executes exactly the same
instructions as the vendor image, the changed code is reached only when a
management packet arrives, and it did start on the one unit it was
installed on.

1. Check that the switch is a TL-SG1016DE with hardware version 7.0 and
   runs 1.0.1 Build 20240628 Rel.34903 (System -> System Info).
2. Save the settings (System Tools -> Backup).
3. If a flash programmer is at hand, read the flash first. It is the only
   real insurance; no dump of this model is public.
4. Use a wired connection and a browser without extensions that touch
   `Referer`. Do not interrupt power during the update.
5. Upload the file through System Tools -> Firmware Upgrade.

Afterwards System Info shows the version with `h1`; log in with the same
user name and password as before. The firmware keeps both as plain text in
its settings sector from the update until the first log-in (vendor
behaviour, finding V16), so log in once right away.

The way back is the vendor image, uploaded through the same page of the
hardened image. This works in the emulator; nobody has done it on a switch.

## Building it yourself

The image is reproducible: the same vendor file, the same sources and
clang 18.1.3 give the same bytes.

```
python3 -I tools/mkpatched.py fw/sg1016de_v7_1.0.1.bin build/h1/sg1016de-v7-h1.bin
python3 -I tools/verify_image.py fw/sg1016de_v7_1.0.1.bin build/h1/sg1016de-v7-h1.bin build/h1/sg1016de-v7-h1.json
sha256sum build/h1/sg1016de-v7-h1.bin
```

The vendor image is not part of this repository. It is the public download
`SG1016DE(UN) 7.0_1.0.1 Build 20240628 Rel.34903_up.bin` (SHA-256
`8510ca8e089dbf1418e4a8c52e0cd38da40da1ae0180a829f175d10b04281091`); the
builder refuses any other file. Requirements and the test commands are in
[docs/hardened-image.md](docs/hardened-image.md#building-and-checking).

## Files

```
src/harden.c, src/vendor.h     the added code and the vendor addresses it uses
tools/mkpatched.py             builds the image and its manifest
tools/minild.py                compiles and places src/harden.c (no MIPS linker needed)
tools/verify_image.py          independent check of an image against its manifest
tools/sitecheck.py             checks the addresses in src/vendor.h against the vendor image
tools/deadram.py               finds RAM that only never-started code refers to
tools/tpfw.py                  image helper (layout, CRC, disassembly, references)
tools/tp_checks.py, tp_rsa.py  numeric checks of the review (CRC, cookie generator, RSA key)
tools/tp_layout.py, mkelf_mips.py, disrange.py, showfn.py, callers.sh, ghidra/
                               review helpers: load address, ELF wrapper for Ghidra, disassembly, pseudocode dump
tools/livecheck.py             read-only check of a switch that runs the image
tools/udpprobe.ps1             the UDP 1040 probe for a Windows host next to the switch
tests/emu.py                   the emulator
tests/web.py, tests/corpus.py  a browser model and the list of pages, handlers and forms
tests/test_image.py            the tests
tests/live_dryrun.py           runs the requests of livecheck.py in the emulator first
release/h1/                    manifest (every changed byte), checksums and test output of the published image
docs/                          findings, the hardened image, testing, results on hardware
```

## Legal

The firmware is TP-Link's. The image in Releases is their firmware with the
changes described here; everything else in this repository is the work of
this project. Nothing here comes from TP-Link or is supported by them.
There is no warranty of any kind.
