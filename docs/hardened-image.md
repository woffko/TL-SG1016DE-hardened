# The hardened image h1

`sg1016de-v7-h1.bin`, 1 013 324 bytes, SHA-256
`f0b826ef712195ccb1929ba84ab16fe3455751b98e1155acd7d78d51a76cd132`. The
vendor image 1.0.1 Build 20240628 Rel.34903 with 9685 bytes changed: 19
instruction words, the version text, 9852 bytes of added code in space that
is erased in the vendor file, and the CRC in the header.

The findings V1 to V16 are in [findings.md](findings.md).

## What the image changes

All changes are in code that runs when a packet for the management
interface is handled. No instruction that runs during start-up is changed.

| # | Change | Against |
|---|---|---|
| 1 | The UDP 1040 handler returns at its first instruction | V1 |
| 2 | The UDP 29808 handler returns at its first instruction | V2 |
| 3 | Every request is checked before the vendor parser sees it: `GET` or `POST`, HTTP/1.0 or 1.1, line ends, path of at most 127 characters from a fixed set, at most 64 parameters (name up to 63, value up to 255 characters, valid `%XX`), each of the four headers the parser looks for (`Cookie`, `Content-Type`, `Content-Length`, `If-Modified-Since`) at most once and only at the start of a line, cookie of at most 99 bytes, `Content-Length` of digits only and at most 0x110000, a POST with both `Content-Type` and `Content-Length` and a body of exactly that length, a GET with nothing after its empty line, a multipart boundary of 1 to 63 characters and a first part that begins as the parser expects. Anything else is dropped; the vendor parser is not called | V3, V4 |
| 4 | A file upload is accepted only from the reassembly buffer, which ends with a zero byte (the vendor parser searches the text of an upload as a C string). Uploads from a browser always come that way | V3 |
| 5 | Every request needs the session flag, the session address **and** the session cookie, compared in constant time; the only exception is `/logon.cgi` with `logon=Login`. This covers the firmware upload, the settings restore and the forced password change | V5 |
| 6 | The session cookie is 128 bits from a ChaCha20 block. The key is a pool into which the CPU cycle counter and the tick counter are mixed at every request; the pool is replaced from the same block. A client without a session gets the fixed value `H_P_SSID=tplink_0` | V6, V7 |
| 7 | `Set-Cookie` gets `HttpOnly` and `SameSite=Strict` | V10 |
| 8 | `/Logout.htm` ends the session only for its owner | V8 |
| 9 | After five wrong passwords log-in is refused for 30 seconds (answer "The user is not allowed to login"); a client with a valid session is not affected | V9 |
| 10 | A `POST`, a request with parameters and every `.cgi` must carry an `Origin` or `Referer` that names the same host as `Host`; otherwise 403 | V10, V11 |
| 11 | `Host` must be an IPv4 address (with an optional port) or absent; otherwise 403. This stops DNS rebinding | V10 |
| 12 | Every answer with headers gets `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin` | V10 |
| 13 | Device description, user name and VLAN name: quotes, angle brackets, backslash, backquote, control characters and bytes above 0x7E are refused with 403 | V11, V12 |
| 14 | The filter of V12 is replaced by one with the same patterns that looks only at the request | V12 |
| 15 | Settings restore: the 802.1Q mode is kept in static memory between the two calls | V13 |
| 16 | The System Info page shows `1.0.1 Build 20240628 Rel.34903 h1` | — |

The vendor code already checks the CRC of an uploaded image over its whole
length before it commits; nothing was added there.

The added code is `src/harden.c` (C, 9852 bytes compiled). It keeps 52
bytes of state in a buffer of the telnet server, which the firmware never
starts. `tools/mkpatched.py` redirects fifteen vendor instructions to it
and changes four more for the two UDP handlers; the manifest
(`release/h1/sg1016de-v7-h1.json`) lists every changed byte.

## What changes for the person who uses the switch

- Open the switch by its IP address (`http://192.0.2.1/`), not by a DNS
  name.
- The browser must send `Referer` or `Origin`, as browsers do by default.
  An extension that removes them makes every change fail with 403, and a
  `.cgi` address typed into the address bar no longer works.
- Five wrong passwords lock the log-in for 30 seconds, for everybody.
- The Easy Smart Configuration Utility no longer finds or configures the
  switch. The web interface is the only way in.
- A quote, an angle bracket or a backslash in the device description, the
  user name or a VLAN name is refused. The VLAN page of the vendor allows
  them in its own check; they are what V11 is made of.
- After an update the switch asks for the same user name and password as
  before. This is the vendor's behaviour and was checked in the emulator.
- The way back is the vendor image, uploaded through System Tools ->
  Firmware Upgrade of the hardened image.

## What is not changed

- Plain HTTP. Whoever can read the traffic between the administrator and
  the switch reads the password and the cookie. Nothing in an image of this
  size can change that; keep the management port in a network you trust.
- No restriction of management to a port or VLAN. It would have to be a
  value fixed in the image, and a wrong value locks the administrator out.
- One client can hold the single reassembly buffer with an unfinished
  request; other requests that need it (uploads, a POST split over several
  segments) are closed until that connection ends. Vendor behaviour.
- The log-in lock can be used against the administrator: five wrong
  attempts every 30 seconds keep everybody out. A session that is already
  open goes on working.
- Handlers that misbehave without their parameters (V14) are as they were.
  They now need the session cookie and a request from the switch's own
  pages.
- The content of a settings file is trusted as before. It is accepted only
  from a logged-in administrator, but a prepared file can still carry a
  name with a quote in it.
- The vendor's completeness check reads up to 16 bytes behind a segment,
  and its parser a few bytes behind a POST with an empty body. Both only
  read; the second is why the added code cuts the parameter count back to
  what it counted itself.
- TCP/IP stack, DHCP client, loop prevention, IGMP snooping: not changed
  and reviewed only where the HTTP server touches them.
- The plain-text window of V16.
- The boot loader was not available and was not examined.

## Building and checking

Needs Python 3, `clang` with the MIPS target (18.1.3 was used; no MIPS
linker or C library is needed), and for the tests Unicorn 2.1 and Capstone 5:

```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

The vendor image is not in this repository. Download
`SG1016DE(UN) 7.0_1.0.1 Build 20240628 Rel.34903_up.bin` from the vendor's
support page for the TL-SG1016DE v7 and store it as
`fw/sg1016de_v7_1.0.1.bin` (SHA-256 `8510ca8e…1091`, see the README). The
directories `fw/`, `build/` and `work/` are not tracked.

```
python3 -I tools/sitecheck.py fw/sg1016de_v7_1.0.1.bin src/vendor.h work/decomp.c
python3 -I tools/mkpatched.py fw/sg1016de_v7_1.0.1.bin build/h1/sg1016de-v7-h1.bin
python3 -I tools/verify_image.py fw/sg1016de_v7_1.0.1.bin build/h1/sg1016de-v7-h1.bin build/h1/sg1016de-v7-h1.json
.venv/bin/python -I tests/test_image.py fw/sg1016de_v7_1.0.1.bin build/h1/sg1016de-v7-h1.bin build/h1/sg1016de-v7-h1.json --fuzz 4000
```

- `sitecheck.py` needs `work/decomp.c`, a pseudocode dump of the vendor
  image: wrap the image with `tools/mkelf_mips.py`, load it into Ghidra and
  run `tools/ghidra/DumpMips.java` headless. The dump is vendor code and is
  not published; the other three commands do not need it.
- `sitecheck.py` finds every vendor address that `src/vendor.h` lists again
  from properties of the image (which strings a function loads, the order
  of its calls, what it reads and writes), and checks that the RAM given to
  the added code is referenced only by the telnet server.
- `mkpatched.py` refuses any other vendor image (SHA-256), checks the old
  value of every instruction before it replaces it, compiles `src/harden.c`
  with its own small linker (`tools/minild.py`) and fixes the CRC. The
  build gives the same bytes every time with the same compiler (clang
  18.1.3 here).
- `verify_image.py` shares no code with the builder. It accounts for every
  differing byte, decodes each changed instruction, and checks that the
  added code has no jump out of its block, no privileged instruction other
  than reads of the cycle counter, and calls only the vendor functions the
  manifest names.
- `test_image.py` runs both images in the emulator side by side.
