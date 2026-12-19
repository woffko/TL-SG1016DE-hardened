/*
 * Added code for the hardened TL-SG1016DE v7 image.
 *
 * It runs in place from flash, in the unused part of the vendor image, and
 * is entered only from the HTTP server: tools/mkpatched.py redirects a few
 * vendor call instructions to the hp_* functions below.  Nothing here runs
 * before the first HTTP request arrives.
 *
 * Rules for this file: no writable globals (flash), no division, a small
 * stack (the whole system has about 6 KiB), no library.
 */
#include "vendor.h"

#define MAX_HEAD        0x600      /* the vendor reassembly buffer            */
#define MAX_PARAMS      64         /* query + body; the vendor table has 80   */
#define MAX_NAME        63
#define MAX_VALUE       255
#define MAX_PATH        127
#define MAX_COOKIE      99         /* field of 100 bytes                      */
#define MAX_BOUNDARY    63         /* field of 64 bytes                       */
#define MAX_CLEN        0x110000   /* largest image plus the form around it   */
#define LOGIN_TRIES     5
#define LOGIN_LOCK_SEC  30

/* Constants the patched vendor instructions point at (tools/mkpatched.py). */
const char hs_marker[] = "SG1016DE-HARDENED h1 base 1.0.1 Build 20240628 Rel.34903";
const char hs_cookie_fmt[] = "%s%s;Max-Age=%d;HttpOnly;SameSite=Strict";
const char hs_conn_headers[] =
    "Connection: close\r\n"
    "X-Frame-Options: SAMEORIGIN\r\n"
    "X-Content-Type-Options: nosniff\r\n"
    "Referrer-Policy: same-origin\r\n";
const char hs_fw_fmt[] = "\"%s h1\"";

struct hstate {
    u32 pool[8];
    u32 nstir;
    u32 ctr;
    u32 lock_until;
    u32 fails;
    u32 vlan_mode;
};

LAYOUT(hstate, sizeof(struct hstate) <= H_STATE_SIZE);

#define ST ((struct hstate *)H_STATE)
#define VFN(type, addr) ((type)(addr))

typedef int (*fn_parse)(struct req *, char *, int);
typedef int (*fn_req)(struct req *);
typedef int (*fn_req_int)(struct req *, int);
typedef int (*fn_req_str)(struct req *, const char *);
typedef int (*fn_req_buf)(struct req *, const char *, int);
typedef int (*fn_u32p)(u32 *);
typedef int (*fn_u32)(u32);
typedef int (*fn_str)(const char *);

/* The compiler may call these for struct copies. */
void *memcpy(void *d, const void *s, u32 n)
{
    u8 *a = d;
    const u8 *b = s;
    while (n--)
        *a++ = *b++;
    return d;
}

void *memset(void *d, int c, u32 n)
{
    u8 *a = d;
    while (n--)
        *a++ = (u8)c;
    return d;
}

static u32 slen(const char *s)
{
    u32 n = 0;
    while (s[n])
        n++;
    return n;
}

static int streq(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

/* Does [p, end) begin with the string s? */
static int starts(const char *p, const char *end, const char *s)
{
    while (*s) {
        if (p >= end || *p != *s)
            return 0;
        p++;
        s++;
    }
    return 1;
}

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int is_hex(char c)
{
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int is_alnum(char c)
{
    return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* ------------------------------------------------------------------------
 * Entropy for the session cookie.
 *
 * The only clock that is not public is the CPU cycle counter.  It is read
 * each time a request is handled and folded into a 256-bit pool; a cookie
 * is one ChaCha20 block keyed with the pool, and the pool is replaced from
 * the same block.  Only a successful log-in gets generator output.
 * ------------------------------------------------------------------------ */
static u32 cycle_count(void)
{
    u32 v;
    __asm__ volatile("mfc0 %0, $9" : "=r"(v));
    return v;
}

static u32 rotl(u32 v, int n)
{
    return (v << n) | (v >> (32 - n));
}

static void stir(u32 extra)
{
    struct hstate *s = ST;
    u32 i = s->nstir++;
    u32 c = cycle_count();
    u32 *p = &s->pool[i & 7];
    *p = rotl(*p, 7) ^ c;
    p = &s->pool[(i + 3) & 7];
    *p = rotl(*p, 13) + (extra ^ *(volatile u32 *)V_TICKS);
}

/* Clear words on the stack so that later code cannot find them there. */
static void wipe(u32 *p, int n)
{
    volatile u32 *v = p;
    while (n--)
        *v++ = 0;
}

#define QR(a, b, c, d)            \
    do {                          \
        a += b; d ^= a; d = rotl(d, 16); \
        c += d; b ^= c; b = rotl(b, 12); \
        a += b; d ^= a; d = rotl(d, 8);  \
        c += d; b ^= c; b = rotl(b, 7);  \
    } while (0)

static void chacha_block(const u32 in[16], u32 out[16])
{
    u32 x[16];
    int i;
    for (i = 0; i < 16; i++)
        x[i] = in[i];
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++)
        out[i] = x[i] + in[i];
    wipe(x, 16);
}

static const char cookie_name[] = "H_P_SSID=tplink_";

/* Replaces the vendor generator at the log-in site: a new session cookie. */
int hp_cookie_login(int sock)
{
    struct hstate *s = ST;
    u32 in[16], out[16];
    char *dst = (char *)V_COOKIE_NEXT;
    int i, j;

    stir((u32)sock);
    in[0] = 0x61707865;
    in[1] = 0x3320646e;
    in[2] = 0x79622d32;
    in[3] = 0x6b206574;
    for (i = 0; i < 8; i++)
        in[4 + i] = s->pool[i];
    in[12] = s->ctr++;
    in[13] = cycle_count();
    in[14] = *(volatile u32 *)V_TICKS;
    in[15] = *(volatile u32 *)V_UPTIME_SEC;
    chacha_block(in, out);
    for (i = 0; i < 8; i++)
        s->pool[i] = out[8 + i];

    for (i = 0; cookie_name[i]; i++)
        *dst++ = cookie_name[i];
    for (i = 0; i < 4; i++) {
        u32 w = out[i];
        for (j = 0; j < 8; j++) {
            u32 nib = w >> 28;
            *dst++ = (char)(nib < 10 ? '0' + nib : 'a' + nib - 10);
            w <<= 4;
        }
    }
    *dst = 0;
    wipe(in, 16);
    wipe(out, 16);
    return 0;
}

/*
 * Replaces the vendor generator on the page a client without a session
 * gets.  The vendor code sends the "next" cookie with that page, so it must
 * not stay equal to the administrator's cookie; a fixed value is enough and
 * gives a stranger no generator output.
 */
int hp_cookie_stranger(int sock)
{
    static const char dummy[] = "H_P_SSID=tplink_0";
    char *dst = (char *)V_COOKIE_NEXT;
    int i;
    (void)sock;
    for (i = 0; i < (int)sizeof(dummy); i++)
        dst[i] = dummy[i];
    return 0;
}

/* ------------------------------------------------------------------------
 * Request check in front of the vendor parser.
 *
 * The vendor parser trusts the request text: it scans for terminators
 * without an end, copies the cookie and the multipart boundary without a
 * length, and counts parameters without a limit.  check_request() accepts
 * only text on which every one of those steps stays inside its buffer.
 * ------------------------------------------------------------------------ */

/* name=value pairs separated by '&'; ends at 'end'.  Returns the number of
 * pairs or -1. */
static int check_pairs(const char *p, const char *end)
{
    int n = 0;
    if (p == end)
        return 0;
    for (;;) {
        const char *q = p;
        while (q < end && (is_alnum(*q) || *q == '_' || *q == '.' || *q == '-' || *q == '[' || *q == ']'))
            q++;
        if (q == p || q - p > MAX_NAME || q >= end || *q != '=')
            return -1;
        p = ++q;
        while (q < end && *q != '&') {
            char c = *q;
            if (c <= ' ' || c > '~' || c == '#')
                return -1;
            if (c == '%') {
                if (end - q < 3 || !is_hex(q[1]) || !is_hex(q[2]))
                    return -1;
                q += 2;
            }
            q++;
        }
        if (q - p > MAX_VALUE)
            return -1;
        if (++n > MAX_PARAMS)
            return -1;
        if (q == end)
            return n;
        p = q + 1;              /* skip '&' */
        if (p == end)
            return -1;          /* no pair after the last '&' */
    }
}

/* Position of the first occurrence of s in [p, end), or 0. */
static const char *find(const char *p, const char *end, const char *s)
{
    u32 n = slen(s);
    if ((u32)(end - p) < n)
        return 0;
    end -= n;
    for (; p <= end; p++) {
        u32 i = 0;
        while (i < n && p[i] == s[i])
            i++;
        if (i == n)
            return p;
    }
    return 0;
}

/*
 * One of the four header names the vendor parser looks for.  It matches
 * them at any position, so each may occur at most once in the header area
 * and only at the start of a line.  *at gets the position of the value.
 * Returns -1 on a violation, 0 when absent, 1 when present.
 */
static int magic(const char *hdr, const char *hend, const char *name, const char **at)
{
    const char *p = find(hdr, hend, name);
    *at = 0;
    if (!p)
        return 0;
    if (p[-1] != '\n')
        return -1;
    p += slen(name);
    if (find(p, hend, name))
        return -1;
    *at = p;
    return 1;
}

/* Returns the number of parameters the vendor parser will record, or -1.
 * *multipart tells whether the request is a file upload. */
static int check_request(const char *buf, int len, int *multipart)
{
    const char *end, *hend, *p, *q, *line_end, *hdr;
    const char *cookie, *ctype, *clen_at, *ims;
    int post, nq = 0, nb = 0, r, have_ctype, have_clen;
    u32 clen = 0;

    *multipart = 0;
    if (len < 16 || len > MAX_HEAD)
        return -1;
    end = buf + len;

    hend = find(buf, end, "\r\n\r\n");
    if (!hend)
        return -1;
    hend += 4;                   /* first byte of the body */

    /* Line discipline for the whole head. */
    for (p = buf; p < hend; p++) {
        u8 c = (u8)*p;
        if (c == '\r') {
            if (p[1] != '\n')    /* p + 1 < hend: the head ends with LF */
                return -1;
        } else if (c == '\n') {
            if (p == buf || p[-1] != '\r')
                return -1;
        } else if ((c < 0x20 && c != '\t') || c == 0x7f) {
            return -1;
        }
    }

    /* Request line. */
    if (starts(buf, hend, "GET ")) {
        post = 0;
        p = buf + 4;
    } else if (starts(buf, hend, "POST ")) {
        post = 1;
        p = buf + 5;
    } else {
        return -1;
    }
    line_end = find(buf, hend, "\r\n");
    if (*p != '/')
        return -1;
    q = p;
    while (q < line_end && (is_alnum(*q) || *q == '/' || *q == '.' || *q == '_' || *q == '-'))
        q++;
    if (q - p > MAX_PATH)
        return -1;
    if (q < line_end && *q == '?') {
        p = ++q;
        while (q < line_end && *q != ' ')
            q++;
        nq = check_pairs(p, q);
        if (nq < 0)
            return -1;
    }
    if (!(starts(q, line_end, " HTTP/1.1") || starts(q, line_end, " HTTP/1.0")) || q + 9 != line_end)
        return -1;

    /* Headers.  hdr points at the LF that ends the request line. */
    hdr = line_end + 1;
    for (p = hdr + 1; p < hend - 2;) {
        q = find(p, hend, "\r\n");
        if (q == p)              /* an empty line before the end of the head */
            return -1;
        p = q + 2;
    }

    r = magic(hdr, hend, "Cookie: ", &cookie);
    if (r < 0)
        return -1;
    if (r) {
        q = find(cookie, hend, "\r\n");
        if (q - cookie > MAX_COOKIE)
            return -1;
    }
    if (magic(hdr, hend, "If-Modified-Since: ", &ims) < 0)
        return -1;
    have_ctype = magic(hdr, hend, "Content-Type: ", &ctype);
    have_clen = magic(hdr, hend, "Content-Length: ", &clen_at);
    if (have_ctype < 0 || have_clen < 0)
        return -1;
    if (have_clen) {
        int digits = 0;
        for (p = clen_at; is_digit(*p); p++) {
            clen = clen * 10 + (u32)(*p - '0');
            if (++digits > 7)
                return -1;
        }
        if (!digits || *p != '\r' || clen > MAX_CLEN)
            return -1;
    }
    if (post && !(have_ctype && have_clen))
        return -1;               /* the vendor parser reads the type of every POST */

    if (have_ctype && starts(ctype, hend, "multipart")) {
        const char *b, *part;
        u32 blen, i;
        line_end = find(ctype, hend, "\r\n");
        b = find(ctype, line_end, "boundary=");
        if (!b)
            return -1;
        b += 9;
        blen = (u32)(line_end - b);
        if (blen < 1 || blen > MAX_BOUNDARY)
            return -1;
        for (i = 0; i < blen; i++)
            if (b[i] <= ' ' || b[i] > '~' || b[i] == ';' || b[i] == '"')
                return -1;
        if (!post || !have_clen)
            return -1;
        /* The body starts with the delimiter line and the part headers. */
        if ((u32)(end - hend) < blen + 4 || hend[0] != '-' || hend[1] != '-')
            return -1;
        for (i = 0; i < blen; i++)
            if (hend[2 + i] != b[i])
                return -1;
        if (hend[2 + blen] != '\r' || hend[3 + blen] != '\n')
            return -1;
        part = find(hend, end, "\r\n\r\n");
        if (!part)
            return -1;
        part += 4;
        if (clen < (u32)(part - hend) || (u32)(end - hend) > clen)
            return -1;
        *multipart = 1;
        return nq;               /* the vendor parser records no body parameters here */
    }

    if (post) {
        if ((u32)(end - hend) != clen)
            return -1;
        nb = check_pairs(hend, end);
        if (nb < 0 || nq + nb > MAX_PARAMS)
            return -1;
    } else if (end != hend) {
        return -1;               /* a GET ends with its empty line */
    }
    return nq + nb;
}

int hp_parse(struct req *r, char *buf, int len)
{
    int n, ret, multipart;

    stir((u32)len);
    if (!r || !buf)
        return -1;
    n = check_request(buf, len, &multipart);
    if (n < 0)
        return -1;
    /*
     * For an upload the vendor parser searches the text as a C string, to
     * its terminator.  Only the reassembly buffer has one.  A browser's
     * upload always comes through that buffer (the file never fits into
     * the first segment together with the headers); refuse the rest.
     */
    if (multipart && buf != (char *)V_REASM_BUF)
        return -1;
    ret = VFN(fn_parse, V_HTTP_PARSE)(r, buf, len);
    /*
     * With an empty POST body the vendor parser looks at the bytes after
     * the request and may record them as one more parameter.  Drop
     * anything past the parameters that are really there.
     */
    if (ret == 0 && r->nparam > n)
        r->nparam = (s16)n;
    return ret;
}

/* ------------------------------------------------------------------------
 * Checks in front of the vendor dispatcher.
 * ------------------------------------------------------------------------ */

/* Value of a header in the current request, or 0.  The name comes with its
 * colon; the match ignores case, and blanks after the colon are skipped. */
static const char *header(const struct req *r, const char *name, const char **vend)
{
    const char *p = r->hdr + 1;
    const char *hend = r->body;

    while (p < hend - 2) {
        const char *e = find(p, hend, "\r\n");
        const char *n = name, *q = p;
        if (!e)
            break;
        while (*n && q < e && lower(*q) == lower(*n)) {
            q++;
            n++;
        }
        if (!*n) {
            while (q < e && (*q == ' ' || *q == '\t'))
                q++;
            *vend = e;
            return q;
        }
        p = e + 2;
    }
    return 0;
}

/* a.b.c.d with an optional :port, nothing else. */
static int ipv4_literal(const char *p, const char *e)
{
    int part, digits;
    for (part = 0; part < 4; part++) {
        for (digits = 0; p < e && is_digit(*p); p++)
            digits++;
        if (digits < 1 || digits > 3)
            return 0;
        if (part < 3) {
            if (p >= e || *p != '.')
                return 0;
            p++;
        }
    }
    if (p == e)
        return 1;
    if (*p++ != ':')
        return 0;
    for (digits = 0; p < e && is_digit(*p); p++)
        digits++;
    return p == e && digits >= 1 && digits <= 5;
}

static int session_owner(const struct req *r)
{
    const u8 *a = (const u8 *)V_SESSION_ADDR;
    return *(volatile u32 *)V_SESSION_FLAG == 1 &&
           r->addr[0] == a[0] && r->addr[1] == a[1] && r->addr[2] == a[2] && r->addr[3] == a[3];
}

static int cookie_ok(const struct req *r)
{
    const char *want = (const char *)V_COOKIE_WANT;
    const char *got = find(r->cookie, r->cookie + slen(r->cookie), cookie_name);
    u32 diff = 0;
    int i;

    if (!got)
        return 0;
    for (i = 0; i < MAX_COOKIE && want[i]; i++) {
        if (!got[i])
            return 0;
        diff |= (u32)(got[i] ^ want[i]);
    }
    if (i < 32)                  /* no session cookie was ever issued */
        return 0;
    if (got[i] != 0 && got[i] != ';')
        return 0;
    return diff == 0;
}

static int ends_with(const char *s, const char *tail)
{
    u32 a = slen(s), b = slen(tail);
    return a >= b && streq(s + a - b, tail);
}

static int is_multipart(const struct req *r)
{
    return r->ctype && starts(r->ctype, r->body, "multipart");
}

/* Value of a request parameter equals the given text? */
static int param_is(const struct req *r, const char *name, const char *value)
{
    u32 nl = slen(name), vl = slen(value);
    int i;
    for (i = 0; i < r->nparam && i < PARAM_SLOTS; i++) {
        const char *n = r->buf + r->param[i].off;
        u32 j;
        if ((u32)r->param[i].nlen != nl + 1 || r->param[i].vlen != vl)
            continue;
        for (j = 0; j < nl && n[j] == name[j]; j++)
            ;
        if (j != nl)
            continue;
        n += nl + 1;
        for (j = 0; j < vl && n[j] == value[j]; j++)
            ;
        if (j == vl)
            return 1;
    }
    return 0;
}

/* Does parameter i have this name? */
static int pname_is(const struct req *r, int i, const char *name)
{
    const char *n = r->buf + r->param[i].off;
    u32 nl = slen(name), j;
    if ((u32)r->param[i].nlen != nl + 1)
        return 0;
    for (j = 0; j < nl && n[j] == name[j]; j++)
        ;
    return j == nl;
}

static u32 hexval(char c)
{
    return is_digit(c) ? (u32)(c - '0') : (u32)(lower(c) - 'a' + 10);
}

/*
 * Names the pages print back: the device description, the user name and
 * the 802.1Q VLAN name.  They are written into a script as quoted strings,
 * the VLAN name also into the page text.  The vendor code filters them
 * unevenly - the VLAN name not at all - so a quote stored there becomes
 * script that runs in the administrator's browser.  Refuse the characters
 * that can end a string or start a tag, and everything outside printable
 * ASCII.
 */
static int names_ok(const struct req *r)
{
    int i;
    for (i = 0; i < r->nparam && i < PARAM_SLOTS; i++) {
        const char *v, *e;
        if (!pname_is(r, i, "sysName") && !pname_is(r, i, "vname") && !pname_is(r, i, "txt_username"))
            continue;
        v = r->buf + r->param[i].off + r->param[i].nlen;
        e = v + r->param[i].vlen;
        while (v < e) {
            u32 c = (u8)*v++;
            if (c == '%') {
                if (e - v < 2 || !is_hex(v[0]) || !is_hex(v[1]))
                    return 0;
                c = (hexval(v[0]) << 4) | hexval(v[1]);
                v += 2;
            }
            if (c < 0x20 || c >= 0x7f || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\' || c == '`')
                return 0;
        }
    }
    return 1;
}

/* Is [v, ve) "http://" + host, followed by nothing (exact) or by a path? */
static int same_host(const char *v, const char *ve, const char *host, u32 hl, int exact)
{
    u32 i;
    if (!starts(v, ve, "http://") || (u32)(ve - v) < 7 + hl)
        return 0;
    v += 7;
    for (i = 0; i < hl; i++)
        if (v[i] != host[i])
            return 0;
    v += hl;
    if (v == ve)
        return 1;
    return !exact && *v == '/';
}

static int deny(struct req *r, const char *why)
{
    static const char head[] = "<html><body><h3>403 Forbidden</h3><p>Request refused: ";
    static const char tail[] = "</p><p>Open the switch by its IP address and use the pages it serves.</p></body></html>\n";

    if (is_multipart(r)) {
        /* An upload arrives in pieces: end it without an answer. */
        r->part = 0;
        r->part_len = 0;
        r->part_total = 0;
        return 0;
    }
    VFN(fn_req, V_RESP_BEGIN)(r);
    VFN(fn_req_int, V_RESP_STATUS)(r, 403);
    VFN(fn_req_str, V_RESP_HEADER)(r, "Content-Type: text/html");
    VFN(fn_req_buf, V_RESP_WRITE)(r, head, sizeof(head) - 1);
    VFN(fn_req_buf, V_RESP_WRITE)(r, why, (int)slen(why));
    VFN(fn_req_buf, V_RESP_WRITE)(r, tail, sizeof(tail) - 1);
    VFN(fn_req, V_RESP_END)(r);
    return 0;
}

int hp_dispatch(struct req *r, const char *key)
{
    const char *host, *host_end = 0, *v, *ve = 0;
    int full, changing;

    stir((u32)r->sock);

    /* Host: an IPv4 literal or absent.  A name there is how DNS rebinding
     * reaches a device on the local network. */
    host = header(r, "Host:", &host_end);
    if (host && !ipv4_literal(host, host_end))
        return deny(r, "Host header is not an IP address.");

    /* Requests that can change something must come from the switch's own
     * pages: Origin or Referer has to name the same host. */
    changing = r->method == 2 || r->nparam > 0 || ends_with(r->path, ".cgi");
    if (changing) {
        int ok = 0;
        if (host) {
            u32 hl = (u32)(host_end - host);
            v = header(r, "Origin:", &ve);
            if (v) {
                ok = same_host(v, ve, host, hl, 1);
            } else {
                v = header(r, "Referer:", &ve);
                ok = v && same_host(v, ve, host, hl, 0);
            }
        }
        if (!ok)
            return deny(r, "Origin or Referer does not name this switch.");
    }

    /* The vendor gate knows a session by a flag and the client address
     * alone, and its cookie comparison comes after the firmware upload and
     * the log-in handler.  Ask for the cookie here, for everything. */
    full = session_owner(r) && cookie_ok(r);
    /*
     * While a session exists the vendor log-in page sends the "next" cookie
     * to whoever gets that page - after a failed log-in that is still the
     * administrator's cookie.  Decide here what it may send: the session
     * cookie to its owner, a fixed value to everybody else.  A successful
     * log-in replaces it afterwards.
     */
    if (full) {
        const char *want = (const char *)V_COOKIE_WANT;
        char *next = (char *)V_COOKIE_NEXT;
        int i;
        for (i = 0; i < MAX_COOKIE && want[i]; i++)
            next[i] = want[i];
        next[i] = 0;
    } else {
        hp_cookie_stranger(0);
    }
    if (!full) {
        if (is_multipart(r))
            return deny(r, "");
        if (!(streq(r->path, "/logon.cgi") && param_is(r, "logon", "Login")))
            key = "Unauth";
        /* The log-in page ends the session when the path says so,
         * whoever asks.  Only the owner of the session may. */
        if (*(volatile u32 *)V_SESSION_FLAG == 1 && streq(r->path, "/Logout.htm"))
            r->path[1] = 0;
    }
    if (full && !names_ok(r))
        return deny(r, "A name contains a character that is not allowed (quotes, angle brackets, backslash).");
    return VFN(fn_req_str, V_DISPATCH)(r, key);
}

/* ------------------------------------------------------------------------
 * The vendor filter in front of the device description handler.
 *
 * It looks for 21 patterns ("<", "%3C", a quote ...) in the request, which
 * it takes for a C string: it reads on past the end of the request until it
 * meets a zero byte, so what it decides depends on what earlier packets
 * left in memory.  Same patterns, same console messages, same result, but
 * only inside the request.  The call is redirected here with the request
 * structure in place of the text pointer.
 * ------------------------------------------------------------------------ */
int hp_xss_scan(struct req *r)
{
    const char *const *pat = (const char *const *)V_XSS_PATTERNS;
    const char *end = r->body;
    int i;

    /* The body of a form sent with POST belongs to the request text; its
     * length was checked against Content-Length before the parser ran. */
    if (r->method == 2 && !is_multipart(r) && r->clen > 0 && r->clen <= MAX_HEAD)
        end += r->clen;
    if (end < r->buf || end - r->buf > MAX_HEAD)
        end = r->body;
    for (i = 0; i < XSS_PATTERNS; i++) {
        if (find(r->buf, end, pat[i])) {
            VFN(fn_str, V_CONSOLE_PRINTF)((const char *)V_XSS_FOUND_MSG);
            return 0;
        }
    }
    VFN(fn_str, V_CONSOLE_PRINTF)((const char *)V_XSS_NONE_MSG);
    return 1;
}

/* ------------------------------------------------------------------------
 * /logon.cgi: slow down password guessing.
 * ------------------------------------------------------------------------ */
int hp_login(struct req *r)
{
    struct hstate *s = ST;
    volatile u8 *err = (volatile u8 *)V_LOGIN_ERROR;
    u32 now = *(volatile u32 *)V_UPTIME_SEC;
    int ret;

    if (s->fails >= LOGIN_TRIES && (int)(s->lock_until - now) > 0 &&
        !(session_owner(r) && cookie_ok(r))) {
        *err = 2;                /* "The user is not allowed to login." */
        return VFN(fn_req, V_LOGIN_PAGE)(r);
    }
    ret = VFN(fn_req, V_LOGIN)(r);
    if (*err == 1) {
        if (s->fails < 1000)
            s->fails++;
        if (s->fails >= LOGIN_TRIES)
            s->lock_until = now + LOGIN_LOCK_SEC;
    } else if (*err == 0 && session_owner(r)) {
        s->fails = 0;
    }
    return ret;
}

/* ------------------------------------------------------------------------
 * Settings restore.
 *
 * The file arrives in several pieces, one call of the vendor handler each.
 * At the first piece the handler reads the stored 802.1Q mode into a local
 * variable; when the last piece has been written it applies "that"
 * variable again - in another call, where the variable holds whatever the
 * stack holds.  The two calls are redirected here and the value is kept in
 * static memory in between.
 * ------------------------------------------------------------------------ */
int hp_vlan_mode_save(u32 *mode)
{
    int ret = VFN(fn_u32p, V_VLAN_MODE_GET)(mode);
    if (mode)
        ST->vlan_mode = *mode;
    return ret;
}

int hp_vlan_mode_apply(u32 from_stack)
{
    (void)from_stack;
    return VFN(fn_u32, V_VLAN_MODE_SET)(ST->vlan_mode);
}
