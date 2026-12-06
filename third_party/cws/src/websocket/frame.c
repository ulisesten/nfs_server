#include "ws_internal.h"

#include <string.h>

size_t cws_ws_frame_header(uint8_t hdr[10], int opcode, int fin, size_t len) {
    hdr[0] = (uint8_t)((fin ? 0x80 : 0x00) | (opcode & 0x0F));
    if (len < 126) {
        hdr[1] = (uint8_t)len;
        return 2;
    }
    if (len <= 0xFFFFu) {
        hdr[1] = 126;
        hdr[2] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[3] = (uint8_t)(len & 0xFFu);
        return 4;
    }
    hdr[1] = 127;
    for (int i = 0; i < 8; i++) {
        hdr[2 + i] = (uint8_t)((len >> (56 - 8 * i)) & 0xFFu);
    }
    return 10;
}

int cws_ws_frame_parse(uint8_t* buf, size_t len, size_t max_frame,
                       size_t* consumed, int* opcode, int* fin,
                       uint8_t** payload, size_t* payload_len) {
    if (len < 2) return CWS_WS_FRAME_NEED_MORE;

    uint8_t b0 = buf[0];
    uint8_t b1 = buf[1];

    if ((b0 & 0x70u) != 0) return CWS_WS_FRAME_ERR_PROTO; /* RSV must be 0 */

    int op = (int)(b0 & 0x0Fu);
    int f  = (b0 & 0x80u) ? 1 : 0;
    int masked = (b1 & 0x80u) ? 1 : 0;
    size_t len7 = (size_t)(b1 & 0x7Fu);

    size_t hlen;
    uint64_t plen;
    if (len7 < 126) {
        hlen = 2;
        plen = len7;
    } else if (len7 == 126) {
        if (len < 4) return CWS_WS_FRAME_NEED_MORE;
        hlen = 4;
        plen = ((uint64_t)buf[2] << 8) | (uint64_t)buf[3];
    } else {
        if (len < 10) return CWS_WS_FRAME_NEED_MORE;
        hlen = 10;
        if (buf[2] & 0x80u) return CWS_WS_FRAME_ERR_PROTO; /* 64-bit MSB set */
        plen = 0;
        for (int i = 0; i < 8; i++) {
            plen = (plen << 8) | (uint64_t)buf[2 + i];
        }
    }

    /* Client -> server frames must be masked. */
    if (!masked) return CWS_WS_FRAME_ERR_PROTO;

    int is_control = (op >= 0x8);
    if (is_control) {
        if (!f) return CWS_WS_FRAME_ERR_PROTO;          /* not fragmentable */
        if (plen > 125) return CWS_WS_FRAME_ERR_PROTO;  /* control <= 125  */
        if (op != CWS_WS_OP_CLOSE && op != CWS_WS_OP_PING &&
            op != CWS_WS_OP_PONG) {
            return CWS_WS_FRAME_ERR_PROTO;              /* unknown control */
        }
    } else if (op != CWS_WS_OP_CONT && op != CWS_WS_OP_TEXT &&
               op != CWS_WS_OP_BIN) {
        return CWS_WS_FRAME_ERR_PROTO;                  /* unknown data op */
    }

    if (plen > max_frame) return CWS_WS_FRAME_ERR_SIZE;

    size_t need = hlen + 4 + (size_t)plen;
    if (len < need) return CWS_WS_FRAME_NEED_MORE;

    uint8_t* p = buf + hlen + 4;
    const uint8_t* mask = buf + hlen;
    for (size_t i = 0; i < (size_t)plen; i++) {
        p[i] ^= mask[i & 3u];
    }

    *consumed    = need;
    *opcode      = op;
    *fin         = f;
    *payload     = p;
    *payload_len = (size_t)plen;
    return CWS_WS_FRAME_COMPLETE;
}

int cws_ws_utf8_valid(const uint8_t* s, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t c = s[i];
        if (c < 0x80u) { i++; continue; }

        size_t extra;
        uint32_t cp;
        if ((c & 0xE0u) == 0xC0u) { extra = 1; cp = (uint32_t)(c & 0x1Fu); }
        else if ((c & 0xF0u) == 0xE0u) { extra = 2; cp = (uint32_t)(c & 0x0Fu); }
        else if ((c & 0xF8u) == 0xF0u) { extra = 3; cp = (uint32_t)(c & 0x07u); }
        else return 0;

        if (i + extra >= len) return 0;
        for (size_t k = 1; k <= extra; k++) {
            uint8_t cc = s[i + k];
            if ((cc & 0xC0u) != 0x80u) return 0;
            cp = (cp << 6) | (uint32_t)(cc & 0x3Fu);
        }

        /* Overlong, surrogate and out-of-range checks. */
        if (extra == 1 && cp < 0x80u) return 0;
        if (extra == 2 && cp < 0x800u) return 0;
        if (extra == 3 && cp < 0x10000u) return 0;
        if (cp > 0x10FFFFu) return 0;
        if (cp >= 0xD800u && cp <= 0xDFFFu) return 0;

        i += extra + 1;
    }
    return 1;
}
