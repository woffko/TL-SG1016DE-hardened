# Findings in the vendor firmware

TP-Link TL-SG1016DE(UN) 7.0, firmware 1.0.1 Build 20240628 Rel.34903
(file `SG1016DE(UN) 7.0_1.0.1 Build 20240628 Rel.34903_up.bin`, SHA-256
`8510ca8e089dbf1418e4a8c52e0cd38da40da1ae0180a829f175d10b04281091`).
Static review with Ghidra and the scripts in `tools/`, then confirmation in
the emulator of `tests/`.

## The firmware

- Realtek RTL8382L switch SoC, MIPS32 big-endian, no operating system: one
  program with its own TCP/IP stack, HTTP server and two UDP management
  protocols.
- File: 16-byte header (CRC-32 of the next 0xF6FF0 bytes, size, flags, magic
  `0x16444507`), then code and data. The CRC is the only protection of the
  file; there is no signature.
- The image lies in the 2 MiB flash at offset 0x8000 and runs in place at
  `0xBFC08000`. Start-up code copies the vectors, the initialised data and
  about 21 KiB of code to the 128 KiB of RAM at `0xBF000000`. The stack has
  about 6.3 KiB.
- An upload through the web page is written to a staging area at flash
  offset 0x100000, checked (CRC), and then the header of the running image
  is erased; after the restart the boot loader puts the staged image in
  place. The boot loader is not part of the firmware file.
- The file has 149 416 erased bytes (0xFF) at offset 0xD2860, inside the
  CRC range. The added code lives there.

## Findings

"Shown" means reproduced in the emulator by `tests/test_image.py` (the vendor
image and the hardened image run side by side there); "read" means found by
reading the code only. Nothing in this list was tried against a real switch.

| # | Finding | Who can use it | Basis |
|---|---|---|---|
| V1 | UDP 1040 (TDDP, a factory protocol) answers without any log-in: restart, change of the MAC address, overwrite of the device signature | any host that can send a frame to the switch | read |
| V2 | UDP 29808 (Easy Smart utility protocol): settings readable without the password; RC4 with a fixed key; the RSA private key of the key exchange is in the image | same | read; key recovered by `tools/tp_rsa.py` |
| V3 | HTTP parser, before log-in: a multipart request without `boundary=`, and a POST without `Content-Type`, make the switch jump to address 0 | same | shown |
| V4 | HTTP parser, before log-in: the `Cookie` header is copied into a 100-byte field without a length; parameters are counted without a limit, entries past the 80th overwrite the fields behind the table, among them the client address that the session check compares | same | shown (memory is overwritten) |
| V5 | A session is one global flag plus the client's IP address. The cookie is compared late: the firmware upload and `/logon.cgi` come first. A firmware image posted from the administrator's address during a session is accepted without the cookie (pages and settings do ask for it) | a second program or user behind the administrator's address | shown |
| V6 | The session cookie comes from a generator without entropy (address, counters) | whoever sees one cookie | read; `tools/tp_checks.py` |
| V7 | A failed log-in is answered with the log-in page, and that page carries the current session cookie in `Set-Cookie`, whoever asked | any host, while the administrator is logged in | shown |
| V8 | `/Logout.htm` from any address ends the administrator's session | any host | shown |
| V9 | No limit on log-in attempts | any host | shown |
| V10 | No protection against requests from other sites: most settings are changed by a plain GET, the cookie has no `SameSite` attribute, and neither `Origin` nor `Referer` is looked at | a web page in the administrator's browser | read |
| V11 | The 802.1Q VLAN name is stored unfiltered and printed into the page script: `'+alert(1)+'` runs as script in the administrator's browser. With V10 another site can plant it | the administrator; through V10 a web page | shown (stored and printed) |
| V12 | The filter in front of the device description handler takes the request for a C string and reads past its end; its verdict depends on what earlier packets left in memory. A backslash at the end of the description, or a line break in it, passes and breaks the page script | the administrator | shown |
| V13 | Settings restore keeps the 802.1Q mode in a local variable across two calls of the handler; the value applied at the end is whatever the stack holds then | the administrator restoring a file | shown |
| V14 | Several handlers use uninitialised stack or stop when called without parameters (`/port_trunk_set.cgi`, `/system_name_set.cgi`) | the administrator | shown |
| V15 | Plain HTTP only; no access restriction by port or VLAN | whoever can read the traffic | read |
| V16 | During a firmware update the user name and password are written to the settings sector as plain text and stay so until the first log-in | whoever reads the flash in that window | shown |

## How to look at them yourself

```
python3 -I tools/tp_checks.py VENDOR.bin      # CRC-only header, cookie generator without entropy (V6)
python3 -I tools/tp_rsa.py VENDOR.bin         # the RSA key of the UDP 29808 key exchange is in the image (V2); prints only whether it works
.venv/bin/python -I tests/test_image.py VENDOR.bin HARDENED.bin MANIFEST.json --only security
```

The `security` section prints the vendor behaviour next to each check of
the hardened image; `release/h1/test-output.txt` is the output of the run
on the published image.

What each finding costs an attacker and what the hardened image does about
it is in [hardened-image.md](hardened-image.md).
