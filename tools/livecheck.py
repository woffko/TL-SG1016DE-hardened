#!/usr/bin/env python3
"""Read-only check of a switch that runs the hardened image.

    livecheck.py ADDRESS [--expect FILE] [--save FILE]
    livecheck.py ADDRESS --tddp

Sends a handful of well-formed GET requests without logging in and prints
what comes back.  Nothing here logs in, sends a password, changes a
setting or sends a request that the vendor firmware mishandles.

--tddp sends one datagram to UDP 1040 instead and waits for an answer.
It is the one packet the vendor image answers in the state it starts in
(12 bytes back, to port 61000 of the sender, from port 1040); the
hardened image must stay silent.  On a switch that runs the VENDOR image
this packet opens its TDDP service until the next restart, so do not use
it there.  The sender must be able to receive on its port 61000 as the
switch sees it: directly connected, or behind address translation that
keeps the port.

The other protocol the hardened image switches off (UDP 29808) answers
with a broadcast to port 29809 and is not probed here: only a host on the
same Ethernet segment whose firewall lets that broadcast in could tell an
answer from silence.

Each request is one that the vendor image and the hardened image answer
differently, or one whose answer can be compared byte for byte with the
answer of the same image in the emulator (tests/live_dryrun.py writes that
answer to a file; pass it with --expect).

The address is taken from the command line and is not written anywhere.
In saved results it is replaced by the word ADDRESS.
"""
import hashlib
import json
import socket
import sys
import time

FOREIGN = b"switch.example"
STRANGER_COOKIE = "tplink_0"       # what the hardened image gives to everybody but the session owner


def probes(host):
    """(name, request bytes, what the hardened image should do).  host is
    the address as text, in bytes."""
    own = b"Referer: http://" + host + b"/\r\n"
    alien = b"Referer: http://" + FOREIGN + b"/\r\n"
    h = b"Host: " + host + b"\r\n"

    def get(path, *lines):
        return b"GET " + path + b" HTTP/1.1\r\n" + b"".join(lines) + b"\r\n"
    return [
        ("log-in page", get(b"/", h), "200, log-in page, the two added headers"),
        ("no Host header", get(b"/"), "200, log-in page"),
        ("page that needs a session", get(b"/SystemInfoRpm.htm", h, own), "200, log-in page, no device data"),
        ("style sheet", get(b"/main.css", h), "200, same bytes as in the emulator"),
        ("Host is a name", get(b"/", b"Host: " + FOREIGN + b"\r\n"), "403"),
        ("unknown .cgi without Referer", get(b"/nosuch.cgi", h), "403"),
        ("settings backup without Referer", get(b"/config_back.cgi", h), "403"),
        ("parameter with a foreign Referer", get(b"/?x=1", h, alien), "403"),
        ("parameter without Referer", get(b"/?x=1", h), "403"),
        ("parameter with the switch's own Referer", get(b"/?x=1", h, own), "200, log-in page"),
        ("settings backup with own Referer, no session", get(b"/config_back.cgi", h, own),
         "200, log-in page, no settings"),
    ]


def digest(raw, host):
    """What is compared: status line, header lines (cookie values taken
    out), length and hash of the body.  The address is replaced so that
    results from different addresses compare."""
    raw = raw.replace(host, b"ADDRESS")
    head, sep, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n") if raw else []
    headers = []
    for line in lines[1:]:
        k, _, v = line.partition(":")
        v = v.strip()
        if k.lower() == "set-cookie":
            name, _, rest = v.partition("=")
            value, _, attrs = rest.partition(";")
            if value != STRANGER_COOKIE:        # never print or store a session cookie
                value = "<%d chars>" % len(value)
            v = "%s=%s;%s" % (name, value, attrs)
        headers.append("%s: %s" % (k.strip(), v))
    return {"status": lines[0] if lines else "", "headers": headers,
            "body_len": len(body), "body_sha256": hashlib.sha256(body).hexdigest() if sep else "",
            "body_start": body[:60].decode("latin-1")}


def fetch(address, request, timeout=5.0):
    """One connection, one request.  Returns (bytes, how it ended)."""
    out = bytearray()
    try:
        s = socket.create_connection((address, 80), timeout=timeout)
    except OSError as e:
        return b"", "connect failed: %s" % e
    try:
        s.sendall(request)
        s.settimeout(3.0)
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                return bytes(out), "no more data for 3 s"
            except OSError as e:
                return bytes(out), "error: %s" % e
            if not chunk:
                return bytes(out), "closed by the switch"
            out.extend(chunk)
    finally:
        s.close()


TDDP_KNOCK = bytes([1, 0x0C, 1, 0, 0, 0, 0, 0, 0x12, 0x34, 0, 0])
TDDP_ANSWER = bytes([1, 0x04, 1, 0, 0, 0, 0, 0, 0x12, 0x34, 0, 0])     # what the vendor image sends back


def udp_once(address, port, local_port, payload, wait=3.0):
    """Send one datagram from a fixed local port and collect what comes
    back to that port within the time given.  Returns (answers, note)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    answers, note = [], "nothing came back in %.0f s" % wait
    try:
        s.bind(("0.0.0.0", local_port))
        s.connect((address, port))          # an ICMP error then shows as an exception
        s.send(payload)
        end = time.time() + wait
        while True:
            left = end - time.time()
            if left <= 0:
                break
            s.settimeout(left)
            try:
                answers.append(s.recv(2048))
                note = "%d datagram(s) came back" % len(answers)
            except socket.timeout:
                break
            except OSError as e:
                note = "the switch refused the datagram (%s)" % e
                break
    finally:
        s.close()
    return answers, note


def tddp(address):
    answers, note = udp_once(address, 1040, 61000, TDDP_KNOCK)
    print("UDP 1040, the packet the vendor image answers: %s" % note)
    for a in answers:
        print("    %s%s" % (a.hex(), "  <- the vendor image's answer" if a == TDDP_ANSWER else ""))
    return 1 if answers else 0


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[1] == "--tddp":
        return tddp(args[0])
    expect = save = None
    while len(args) > 1:
        if args[-2] == "--expect":
            expect = json.load(open(args[-1]))
        elif args[-2] == "--save":
            save = args[-1]
        else:
            break
        args = args[:-2]
    if len(args) != 1:
        sys.exit(__doc__)
    address = args[0]
    host = address.encode()
    results, bad = [], 0
    for name, request, want in probes(host):
        raw, end = fetch(address, request)
        d = digest(raw, host)
        d["name"], d["end"] = name, end
        results.append(d)
        print("%s\n    expected: %s\n    answer:   %s, %d body bytes, %s" % (
            name, want, d["status"] or "(nothing)", d["body_len"], end))
        for line in d["headers"]:
            print("              " + line)
        if expect is not None:
            hits = []
            for state, items in expect["hardened"].items():
                e = [i for i in items if i["name"] == name][0]
                if all(e[k] == d[k] for k in ("status", "headers", "body_len", "body_sha256")):
                    hits.append(state)
            v = [i for i in expect["vendor"]["nobody logged in"] if i["name"] == name][0]
            like_vendor = all(v[k] == d[k] for k in ("status", "headers", "body_len", "body_sha256"))
            if hits:
                print("    same as the hardened image in the emulator (%s)%s" % (
                    "; ".join(hits), "; the vendor image answers the same" if like_vendor else ""))
            else:
                bad += 1
                print("    DIFFERENT from the hardened image in the emulator%s" % (
                    " - same as the VENDOR image" if like_vendor else ""))
                print("    body starts: %r" % d["body_start"])
        time.sleep(0.3)
    if save:
        json.dump(results, open(save, "w"), indent=1)
    if expect is not None:
        print("\n%d of %d answers equal the emulator's" % (len(results) - bad, len(results)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
