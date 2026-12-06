#ifndef CWS_UTIL_BASE64_H
#define CWS_UTIL_BASE64_H

#include <stddef.h>
#include <stdint.h>

/*
 * Minimal Base64 (RFC 4648, with padding). Used for the RFC 6455
 * Sec-WebSocket-Accept value. Returns the number of characters written
 * (excluding the NUL terminator) or 0 if the output buffer is too small.
 */
size_t cws_base64_encode(const uint8_t* in, size_t len, char* out, size_t outsz);

#endif
