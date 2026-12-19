"""A browser-like client for the emulated switch (see emu.py).

Requests carry the headers a current desktop browser sends over plain HTTP,
so that the sizes and the header set are realistic; the header set can be
changed per request to build the cases a browser would never send.
"""
import re

UA = (b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      b"Chrome/143.0.0.0 Safari/537.36")
ACCEPT = (b"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,"
          b"*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")


class Response:
    def __init__(self, raw, closed):
        self.raw = raw
        self.closed = closed
        head, sep, self.body = raw.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n") if raw else []
        self.status_line = lines[0] if lines else ""
        m = re.match(r"HTTP/1\.[01] (\d+)", self.status_line)
        self.status = int(m.group(1)) if m else None
        self.headers = []
        for line in lines[1:]:
            k, _, v = line.partition(":")
            self.headers.append((k.strip(), v.strip()))

    def header(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def text(self):
        return self.body.decode("latin-1")

    def js_var(self, name):
        """Text of `var name = ...;` in the page (the pages carry their data
        this way)."""
        m = re.search(r"var\s+%s\s*=\s*(.*?);\s*(?:var|</script>|\n\s*\n)" % re.escape(name), self.text, re.S)
        return re.sub(r"\s+", "", m.group(1)) if m else None

    def __repr__(self):
        return "<Response %s %d bytes closed=%s>" % (self.status, len(self.body), self.closed)


class Browser:
    def __init__(self, emu, host=b"10.0.0.1", addr=b"\x0a\x00\x00\x02", sock=1):
        self.emu = emu
        self.host = host
        self.addr = addr
        self.sock = sock
        self.cookie = None            # bytes "name=value"

    # ---- building requests ---------------------------------------------------
    def headers(self, method, path, referer=b"/", origin=None, cookie=True, host=True,
                ctype=None, clen=None, extra=()):
        """Header lines in the order Chrome sends them."""
        h = []
        if host:
            h.append(b"Host: " + (self.host if host is True else host))
        h.append(b"Connection: keep-alive")
        if clen is not None:
            h.append(b"Content-Length: %d" % clen)
        if method == b"POST":
            h.append(b"Cache-Control: max-age=0")
        h.append(b"Upgrade-Insecure-Requests: 1")
        if origin is None:
            origin = method == b"POST"
        if origin:
            h.append(b"Origin: " + (b"http://" + self.host if origin is True else origin))
        if ctype is not None:
            h.append(b"Content-Type: " + ctype)
        h.append(b"User-Agent: " + UA)
        h.append(b"Accept: " + ACCEPT)
        if referer:
            h.append(b"Referer: " + (b"http://" + self.host + referer if referer.startswith(b"/") else referer))
        h.append(b"Accept-Encoding: gzip, deflate")
        h.append(b"Accept-Language: ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
        if cookie is True:
            cookie = self.cookie
        if cookie:
            h.append(b"Cookie: " + cookie)
        h.extend(extra)
        return h

    def build(self, method, path, body=b"", **kw):
        if method == b"POST":
            kw.setdefault("ctype", b"application/x-www-form-urlencoded")
            kw.setdefault("clen", len(body))
        lines = [method + b" " + path + b" HTTP/1.1"] + self.headers(method, path, **kw)
        return b"\r\n".join(lines) + b"\r\n\r\n" + body

    # ---- sending ------------------------------------------------------------------
    def send(self, raw, segments=None, keep_cookie=False):
        out, closed = self.emu.request(raw, addr=self.addr, sock=self.sock, segments=segments)
        r = Response(out, closed)
        if not keep_cookie:
            for v in r.header("Set-Cookie"):
                self.cookie = v.split(";")[0].encode("latin-1")
        return r

    def get(self, path, segments=None, **kw):
        return self.send(self.build(b"GET", path, **kw), segments)

    def post(self, path, body=b"", segments=None, **kw):
        if segments == "split":           # headers and body in separate segments
            raw = self.build(b"POST", path, body, **kw)
            return self.send(raw, [len(raw) - len(body)])
        return self.send(self.build(b"POST", path, body, **kw), segments)

    def multipart(self, field, filename, data, boundary=b"----WebKitFormBoundaryx7Qf3mB2cL9pTz4K",
                  part_type=b"application/octet-stream"):
        body = (b"--" + boundary + b"\r\nContent-Disposition: form-data; name=\"" + field +
                b"\"; filename=\"" + filename + b"\"\r\nContent-Type: " + part_type + b"\r\n\r\n" +
                data + b"\r\n--" + boundary + b"--\r\n")
        return body, b"multipart/form-data; boundary=" + boundary

    def upload(self, path, field, filename, data, mss=1460, head_alone=True, head_len=None, **kw):
        """A file upload the way a browser's TCP stack delivers it: the
        headers in one segment, the body in segments of one MSS.

        head_len pads the headers to a fixed size with one more header, so
        that two clients with cookies of different length cut the data at
        the same places."""
        body, ctype = self.multipart(field, filename, data)
        raw = self.build(b"POST", path, body, ctype=ctype, **kw)
        if head_len is not None:
            fill = head_len - (len(raw) - len(body)) - len(b"X-Pad: \r\n")
            if fill < 0:
                raise ValueError("headers longer than head_len")
            raw = self.build(b"POST", path, body, ctype=ctype, extra=(b"X-Pad: " + b"p" * fill,), **kw)
        head = len(raw) - len(body)
        cuts = list(range(head, len(raw), mss)) if head_alone else list(range(mss, len(raw), mss))
        return self.send(raw, cuts)

    # ---- the flows a person goes through ----------------------------------------
    def login(self, user=b"admin", password=b"admin"):
        self.get(b"/", referer=None)
        return self.post(b"/logon.cgi", b"username=" + user + b"&password=" + password +
                         b"&cpassword=&logon=Login")

    def set_password(self, user, new):
        return self.post(b"/logon.cgi", b"username=" + user + b"&password=" + new +
                         b"&cpassword=" + new + b"&logon=Confirm")
