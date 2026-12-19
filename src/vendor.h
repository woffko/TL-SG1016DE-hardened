/*
 * Addresses inside TL-SG1016DE(UN) 7.0 firmware 1.0.1 Build 20240628
 * Rel.34903 that the added code uses.  tools/mkpatched.py refuses any other
 * image (SHA-256 check), and tools/sitecheck.py finds every address listed
 * here again from properties of the image.
 */
#ifndef VENDOR_H
#define VENDOR_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef signed short s16;

/* ---- vendor functions --------------------------------------------------- */
#define V_HTTP_PARSE     0xbf01c514u /* int (req, buf, len): 0 ok, -1 reject      */
#define V_DISPATCH       0xbfc3b384u /* int (req, key)                            */
#define V_LOGIN          0xbfc3f3e0u /* int (req): /logon.cgi                     */
#define V_LOGIN_PAGE     0xbfc3df80u /* int (req): sends the log-in page          */
#define V_RESP_BEGIN     0xbfc3adb8u /* int (req)                                 */
#define V_RESP_STATUS    0xbf01c1f0u /* int (req, code)                           */
#define V_RESP_HEADER    0xbf01c114u /* int (req, line)                           */
#define V_RESP_WRITE     0xbf01bf78u /* int (req, data, len)                      */
#define V_RESP_END       0xbfc3ae10u /* int (req)                                 */
#define V_RESP_PRINTF    0xbf01c0b0u /* int (req, fmt, ...)                       */
#define V_VLAN_MODE_GET  0xbfc54390u  /* int (u32 *mode): the stored 802.1Q mode   */
#define V_VLAN_MODE_SET  0xbfc543b0u  /* int (u32 mode): apply it to switch and settings */
#define V_CONSOLE_PRINTF 0xbfc11684u /* int (fmt, ...): text on the serial console        */

/* ---- vendor variables and constants --------------------------------------- */
#define V_SESSION_FLAG   0xbf011150u /* u32: 1 while an administrator is logged in */
#define V_SESSION_ADDR   0xbf0182c4u /* u8[4]: address of that client              */
#define V_LOGIN_ERROR    0xbf011162u /* u8: result code shown by the log-in page   */
#define V_COOKIE_NEXT    0xbf001414u /* char[100]: cookie sent with Set-Cookie     */
#define V_COOKIE_WANT    0xbf001478u /* char[100]: cookie a request must carry     */
#define V_REASM_BUF      0xbf010430u  /* 0x600 bytes + NUL: a request that came in pieces */
#define V_XSS_PATTERNS   0xbfc95030u /* const char *[21]: what the vendor filter looks for */
#define V_XSS_FOUND_MSG  0xbfcd7da0u /* "detect XSS pattern \n"                           */
#define V_XSS_NONE_MSG   0xbfcd7db8u /* "No detect XSS pattern \n"                        */
#define V_UPTIME_SEC     0xbf002ac0u /* u32: +1 every 20 timer ticks               */
#define V_TICKS          0xbf002ac4u /* u32: timer ticks                           */

/*
 * RAM for the added code: 64 bytes inside a 512-byte buffer of the telnet
 * server (0xbf00ea04).  Nothing starts that server (tools/deadram.py), so
 * the buffer is never touched; the start-up code clears it with the rest
 * of BSS.
 */
#define H_STATE          0xbf00eb40u
#define H_STATE_SIZE     64

/* ---- the request structure the vendor handlers get ----------------------- */
struct req {
    int sock;                /* 0x000 */
    int method;              /* 0x004  1 GET, 2 POST */
    char path[0x80];         /* 0x008 */
    char *buf;               /* 0x088  start of the request text */
    char *uri;               /* 0x08c */
    char *after_uri;         /* 0x090 */
    char *hdr;               /* 0x094  the LF that ends the request line */
    char *body;              /* 0x098  first byte after the empty line */
    char *cookie_ptr;        /* 0x09c */
    char *ctype;             /* 0x0a0 */
    char boundary[0x40];     /* 0x0a4 */
    int clen;                /* 0x0e4 */
    char *ims;               /* 0x0e8 */
    char cookie[100];        /* 0x0ec */
    s16 nparam;              /* 0x150 */
    s16 iter;                /* 0x152 */
    struct { s16 off; u8 nlen; u8 vlen; } param[80];   /* 0x154 */
    char *want_name;         /* 0x294 */
    u8 addr[4];              /* 0x298  client address, set at accept */
    char *part;              /* 0x29c  file data in this segment */
    int part_len;            /* 0x2a0 */
    int part_off;            /* 0x2a4 */
    int part_total;          /* 0x2a8 */
};

#define PARAM_SLOTS 80
#define XSS_PATTERNS 21

/* The layout above is the vendor's; a compiler that lays it out otherwise
 * must not build this code. */
#define LAYOUT(name, cond) typedef char layout_##name[(cond) ? 1 : -1]
LAYOUT(path, __builtin_offsetof(struct req, path) == 0x008);
LAYOUT(hdr, __builtin_offsetof(struct req, hdr) == 0x094);
LAYOUT(body, __builtin_offsetof(struct req, body) == 0x098);
LAYOUT(ctype, __builtin_offsetof(struct req, ctype) == 0x0a0);
LAYOUT(clen, __builtin_offsetof(struct req, clen) == 0x0e4);
LAYOUT(cookie, __builtin_offsetof(struct req, cookie) == 0x0ec);
LAYOUT(nparam, __builtin_offsetof(struct req, nparam) == 0x150);
LAYOUT(param, __builtin_offsetof(struct req, param) == 0x154);
LAYOUT(addr, __builtin_offsetof(struct req, addr) == 0x298);
LAYOUT(part, __builtin_offsetof(struct req, part) == 0x29c);
LAYOUT(size, sizeof(struct req) == 0x2ac);

#endif
