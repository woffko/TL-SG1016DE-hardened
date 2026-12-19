# Tests in the emulator

`tests/emu.py` runs the firmware under Unicorn from its first instruction:
CPU, RAM, flash and enough of the switch chip (a small PHY model) for the
start-up code to reach the main loop. Requests are delivered at the socket
callbacks of the firmware's HTTP server. `tests/test_image.py` drives the
vendor image and the hardened image side by side and compares answers and
state; `tests/web.py` is a browser model and `tests/corpus.py` the list of
pages, handlers and forms taken from the image.

```
.venv/bin/python -I tests/test_image.py VENDOR.bin HARDENED.bin MANIFEST.json --fuzz 4000
.venv/bin/python -I tests/test_image.py VENDOR.bin HARDENED.bin MANIFEST.json --only security
```

A full run takes six to ten minutes.

## Results

Image `f0b826ef712195ccb1929ba84ab16fe3455751b98e1155acd7d78d51a76cd132`, run of 2026-12-19: **455 checks passed, 0
failed** (`release/h1/test-output.txt`).

| Section | What it shows |
|---|---|
| `boot` | Both images run from the first instruction to the main loop with the same sequence of basic blocks, the same console output and the same flash operations. No changed instruction runs and no byte of the added code is read during start-up; RAM differs afterwards only in the changed instructions that are copied there |
| `same` | A browser that logs in, opens every page and file, submits every form as shown and then makes 35 real changes (ports, VLANs, QoS, mirroring, trunks, IP settings, password) gets the same answers and leaves the same state (settings, switch registers, flash operations, console) on both images: 240 request pairs. The exceptions are the added headers, the cookie value, the `h1` label and one refused name |
| `noauth` | A client that is not logged in gets the same answer from both images for all 148 known paths, with and without an administrator logged in; the exceptions are `/logon.cgi` without parameters (vendor: no answer) and `/Logout.htm` (vendor: ends the session) |
| `upload` | Firmware upload in four segmentations, vendor to hardened, hardened to vendor, hardened to hardened; damaged files refused alike; settings backup and restore identical. The whole upgrade including the vendor commit step, the next start and the first log-in, in three directions |
| `security` | Each change of the table above, with the vendor behaviour next to it |
| `fuzz` | 4000 mutated requests without a valid cookie: none stops the emulation, none changes settings, flash or the session, memory changes only where a request is expected to leave traces, and the structure of the connection table stays intact. The packet lies at the end of mapped memory, so a read past it stops the run |

Stack: the deepest path found is the first log-in after an update (the
vendor code rewrites the settings sector with a 2.5 KiB frame). The
hardened image goes 112 bytes deeper there than the vendor image and
leaves 2736 of 6336 bytes. In ordinary use it goes 80 bytes deeper and
leaves 5128.

Notes from the same run: 112 pages and files requested, 79 served; of the
4000 mutated requests 863 were answered (631 with the log-in page, 87 with
a refusal), 2052 closed without an answer, 1085 left waiting for more data,
and 961 passed the check and reached the vendor parser.

## Limits

- The emulator models the CPU, RAM, flash and just enough of the switch
  chip for the firmware to start. Requests enter at the socket callbacks of
  the HTTP server; the vendor's TCP/IP stack, the Ethernet driver, timers
  and interrupts do not run. Timing is not modelled.
- The cycle counter reads 0 in the emulator. The tests show that the cookie
  logic is right, not how unpredictable the counter is on the device. The
  vendor code uses the same counter for its delays, so it exists and runs.
- The device signature check at start-up is answered with "valid": the
  signature of a real unit is not in the firmware file.
- The boot loader is not in the firmware file. That it accepts the image
  rests on two facts: the header is built by the rule the vendor image
  follows (the vendor update code accepts the hardened image in the
  emulator), and the bytes after the CRC range are unchanged.
- No test of this suite ran on hardware. What was seen on a real switch
  is in [on-hardware.md](on-hardware.md).
