#ifndef CWS_UTIL_GOST_HASH_H
#define CWS_UTIL_GOST_HASH_H

#include <stddef.h>
#include <stdint.h>

/*
 * Streebog — GOST R 34.11-2012 — digest, vendored and namespaced for cws.
 *
 * Used by the WebSocket handshake in place of SHA-1: this project's client
 * libraries implement the matching GOST handshake. The implementation is
 * self-contained (no external crypto dependency) and its symbols carry the
 * cws_ prefix so linking against another GOST library is safe.
 */

#define CWS_GOST_HASH_MAX_DIGEST 64

typedef enum cws_gost_hash_width {
    CWS_GOST_HASH_256 = 256, /**< 256-bit digest (32 bytes). */
    CWS_GOST_HASH_512 = 512  /**< 512-bit digest (64 bytes). */
} cws_gost_hash_width_t;

typedef struct cws_gost_hash_ctx {
    uint64_t h[8];
    uint64_t n[8];
    uint64_t sigma[8];
    uint8_t  buffer[64];
    size_t   buffer_len;
    unsigned digest_size;
} cws_gost_hash_ctx_t;

void cws_gost_hash_init(cws_gost_hash_ctx_t* ctx, cws_gost_hash_width_t width);
void cws_gost_hash_update(cws_gost_hash_ctx_t* ctx, const uint8_t* data,
                          size_t len);
void cws_gost_hash_final(cws_gost_hash_ctx_t* ctx, uint8_t* out);

/**
 * \brief One-shot GOST R 34.11-2012 digest.
 * \param[out] out receives 32 or 64 bytes depending on \p width.
 * \return 0 on success, -3 on invalid width.
 */
int cws_gost_hash(const uint8_t* data, size_t len, cws_gost_hash_width_t width,
                  uint8_t* out);

/** \brief One-shot Streebog-256 convenience (the WS handshake digest). */
void cws_gost_hash256(const void* data, size_t len, uint8_t out[32]);

#endif
