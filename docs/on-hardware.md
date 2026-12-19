# On hardware

One unit: a TL-SG1016DE, hardware version 7.0, that ran the vendor firmware
1.0.1 Build 20240628 Rel.34903. No other unit and no other hardware version
has run the image.

## Installation

2026-12-19, by the unit's owner through the update page of the vendor
firmware; known from the owner's report and a picture of the System Info
page.

What the report shows:

- The vendor firmware accepted the file through its update page and the
  boot loader put it in place: the header rule is right for the boot
  loader too.
- The image starts on the real chip.
- The settings survived (address, mask, gateway and description as before
  the update).
- Log-in with the old user name and password works. That log-in is the
  first one after an update, the path with the deepest stack.
- A real browser gets through the request check, the `Origin` and
  `Referer` rules and the cookie check: the System Info page is served
  only inside a session. The cookie generator reads the cycle counter on
  that path, so the instruction works on this processor.
- The page shows `1.0.1 Build 20240628 Rel.34903 h1`: the changed format
  string is in use.

## Read-only check over the network

2026-12-19, with the owner's go. `tools/livecheck.py` sent eleven
well-formed GET requests without logging in. The same requests were first
run in the emulator against both images in six session situations
(`tests/live_dryrun.py`), to see that they disturb nothing and to have the
expected answers. All eleven answers of the switch are equal, byte for
byte, to the answers of the hardened image in the emulator for the
situation "an administrator with an own password is logged in":

- the log-in page comes with `X-Frame-Options`, `X-Content-Type-Options`
  and `Referrer-Policy`;
- while the administrator's session is open, a client without the cookie
  is given `H_P_SSID=tplink_0;Max-Age=600;HttpOnly;SameSite=Strict`: the
  fixed value and the two attributes of the added code. The vendor image
  sends a 45-character value without attributes there;
- a `Host` header that holds a name, a `.cgi` path without `Referer`, and
  a parameter with a foreign or a missing `Referer` are answered 403 with
  the texts of the added code. The vendor image answers each of them with
  the log-in page;
- a page that needs a session, and the settings backup asked for with the
  switch's own `Referer`, give the log-in page and no device data to a
  client without a session;
- the administrator's session was still open after the first pass of the
  eleven requests.

## UDP 1040

In the state it starts in, the vendor image answers exactly one packet on
UDP 1040: 12 bytes back, from port 1040 to port 61000 of the sender (the
packet opens the factory protocol of finding V1). The hardened image must
stay silent.

2026-12-19, with the owner's go: that packet was sent once from a host on
the switch's own subnet with `tools/udpprobe.ps1`, listening on port 61000.
Nothing came back in three seconds. Twenty seconds earlier the same script
had heard the 12 bytes from a stand-in on a test machine that answers the
way the vendor image does, and ten seconds after the probe the switch
served its log-in page, so it was reachable.

A first attempt from a machine behind address translation was given up
before anything was sent to the switch: the translation changed the source
port, and the stand-in's answer did not arrive there. `livecheck.py ADDRESS
--tddp` is the same probe for a sender that is connected directly.

## What has not been seen on hardware

- UDP 29808. The vendor image answers it with a broadcast to port 29809,
  which only a host on the same Ethernet segment whose firewall lets that
  broadcast in could tell from silence. Not probed. The argument for its
  silence is indirect: its handler is changed in the same image, which the
  vendor update code accepts only as a whole (CRC over the file), and the
  answers above show that this image runs.
- The log-in lock, the refusal of quotes and brackets in names, the
  behaviour under broken requests, a firmware upload or a settings restore
  on the hardened image, and the way back to the vendor image. These are
  known from the emulator only.

After the update the flash of that unit holds no vendor image: the running
copy and the staged copy are both `h1` (by the author's reading of the
update code; nobody has read the flash).
