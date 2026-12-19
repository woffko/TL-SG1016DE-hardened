"""The requests a person's browser makes, taken from the switch's own pages.

    python3 -I corpus.py IMAGE          # list pages, files and forms

The list of names comes from the image; the forms come from the pages as the
emulated switch serves them to a logged-in browser.
"""
import os
import re
import sys
from html.parser import HTMLParser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

NAME = re.compile(rb"/[A-Za-z0-9_]+\.(?:htm|cgi|js|css|gif|png|jpg|ico)\b")
PASSWORD = b"Passw0rd1"


BARE = re.compile(rb"(?<![A-Za-z0-9_/.])[A-Za-z0-9_]+\.(?:htm|cgi|js|css|gif|png|jpg|ico)\b")


def names(image):
    """Every path name in the image, sorted: pages, handlers, other files.

    Names stored without a leading slash are tried at the root, the help
    pages also under /help/ (where the help frame loads them from); the two
    scripts the frame page loads with a random parameter are listed in
    that form too."""
    found = set(m.group(0) for m in NAME.finditer(image))
    for m in BARE.finditer(image):
        n = m.group(0)
        found.add(b"/" + n)
        if n.endswith(b"HelpRpm.htm"):
            found.add(b"/help/" + n)
    found = sorted(found)
    # /Logout.htm ends the session, so it goes last.
    pages = [n for n in found if n.endswith(b".htm") and n != b"/Logout.htm"] + [b"/Logout.htm"]
    cgis = [n for n in found if n.endswith(b".cgi")]
    files = [n for n in found if not n.endswith((b".htm", b".cgi"))]
    files += [b"/str_menu.js?r=0.8444218515250481", b"/menuList.js?r=0.7579544029403025", b"/menuList.js?r=5.5e-7"]
    return pages, cgis, files


class Forms(HTMLParser):
    """Forms of a page with the fields a browser would submit untouched."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.cur = None
        self.select = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.cur = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                        "enctype": a.get("enctype", ""), "fields": [], "submits": []}
            self.forms.append(self.cur)
        elif self.cur is None:
            return
        elif tag == "input":
            t = (a.get("type") or "text").lower()
            name = a.get("name")
            if not name:
                return
            if t in ("submit", "button"):
                if t == "submit":
                    self.cur["submits"].append((name, a.get("value", "")))
            elif t in ("checkbox", "radio"):
                if "checked" in a:
                    self.cur["fields"].append((name, a.get("value", "on")))
            elif t == "file":
                self.cur["fields"].append((name, None))
            else:
                self.cur["fields"].append((name, a.get("value", "")))
        elif tag == "select":
            self.select = [a.get("name"), None]
        elif tag == "option" and self.select is not None:
            if self.select[1] is None or "selected" in a:
                self.select[1] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "select" and self.select is not None:
            if self.cur is not None and self.select[0]:
                self.cur["fields"].append((self.select[0], self.select[1] or ""))
            self.select = None
        elif tag == "form":
            self.cur = None


def forms_of(html):
    p = Forms()
    p.feed(html)
    return p.forms


def session(e):
    """A logged-in browser on a freshly started switch: first log-in with
    the factory account, the forced change of password, log-in again."""
    import web
    b = web.Browser(e)
    b.login()
    b.set_password(b"admin", PASSWORD)
    r = b.login(b"admin", PASSWORD)
    assert b.cookie and r.status == 200, "log-in failed"
    return b


def main():
    import emu
    image = emu.load(sys.argv[1])
    pages, cgis, files = names(image)
    e, st = emu.booted(image)
    b = session(e)
    print("%d pages, %d handlers, %d files" % (len(pages), len(cgis), len(files)))
    for p in pages:
        r = b.get(p)
        if not forms_of(r.text):
            print("%-28s %s %d bytes, no form" % (p.decode(), r.status, len(r.body)))
        for f in forms_of(r.text):
            fields = ["%s=%s" % (k, "<file>" if v is None else v) for k, v in f["fields"]]
            print("%-28s %-4s %-26s %s | submit %s" % (
                p.decode(), f["method"], f["action"], "&".join(fields)[:150], f["submits"][:3]))


if __name__ == "__main__":
    main()
