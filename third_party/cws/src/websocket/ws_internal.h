#ifndef CWS_WS_INTERNAL_H
#define CWS_WS_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "cws/websocket.h"
#include "cws/metrics.h"
#include "cws/config.h"

/* RFC 6455 opcodes. */
#define CWS_WS_OP_CONT  0x0
#define CWS_WS_OP_TEXT  0x1
#define CWS_WS_OP_BIN   0x2
#define CWS_WS_OP_CLOSE 0x8
#define CWS_WS_OP_PING  0x9
#define CWS_WS_OP_PONG  0xA

/* Close codes. */
#define CWS_WS_CLOSE_NORMAL     1000
#define CWS_WS_CLOSE_GOING_AWAY 1001
#define CWS_WS_CLOSE_PROTOCOL   1002
#define CWS_WS_CLOSE_UNSUPPORTED 1003
#define CWS_WS_CLOSE_INVALID_UTF8 1007
#define CWS_WS_CLOSE_POLICY     1008
#define CWS_WS_CLOSE_TOO_BIG    1009
#define CWS_WS_CLOSE_ABNORMAL   1006

/* ------------------------------------------------------------------------- */
/* Frame codec (RFC 6455)                                                     */
/* ------------------------------------------------------------------------- */

/** Write an unmasked server frame header. Returns header length (2/4/10). */
size_t cws_ws_frame_header(uint8_t hdr[10], int opcode, int fin, size_t len);

#define CWS_WS_FRAME_NEED_MORE  0
#define CWS_WS_FRAME_COMPLETE   1
#define CWS_WS_FRAME_ERR_PROTO (-1)
#define CWS_WS_FRAME_ERR_SIZE  (-2)

/*
 * Parse one frame from buf. Unmasks the payload in place. On success, *payload
 * points inside buf. Returns COMPLETE / NEED_MORE / ERR_PROTO / ERR_SIZE.
 * Client->server frames MUST be masked (ERR_PROTO otherwise).
 */
int cws_ws_frame_parse(uint8_t* buf, size_t len, size_t max_frame,
                       size_t* consumed, int* opcode, int* fin,
                       uint8_t** payload, size_t* payload_len);

/** Validate a UTF-8 byte sequence (strict, no overlongs/surrogates). */
int cws_ws_utf8_valid(const uint8_t* s, size_t len);

/* ------------------------------------------------------------------------- */
/* Worker integration                                                         */
/* ------------------------------------------------------------------------- */

/* Current worker index, set by each worker thread (-1 elsewhere). */
extern _Thread_local int cws_ws__worker_idx;

int  cws_ws_attach_workers(cws_ws_t* ws, int n_workers);
int  cws_ws_worker_event_fd(const cws_ws_t* ws, int worker_idx);
void cws_ws_worker_drain(cws_ws_t* ws, int worker_idx);
void cws_ws_worker_tick(cws_ws_t* ws, int worker_idx, uint64_t now_ms);

typedef void (*cws_ws_rearm_fn)(void* ctx, int worker_idx, int fd,
                                int want_write);
void cws_ws_set_rearm_hook(cws_ws_t* ws, cws_ws_rearm_fn fn, void* ctx);
void cws_ws_set_metrics(cws_ws_t* ws, cws_metrics_t* m);

/* Apply ws_* limits from the server config. */
void cws_ws_apply_config(cws_ws_t* ws, const cws_config_t* cfg);

/* Flush outbound bytes and, if a close is in progress and fully flushed,
 * finish the teardown. Server calls this after feeding bytes / EPOLLOUT. */
void cws_ws_socket_pump(cws_ws_socket_t* s);

/* ------------------------------------------------------------------------- */
/* Socket lifecycle used by server.c                                          */
/* ------------------------------------------------------------------------- */

cws_ws_socket_t* cws_ws_socket_alloc(cws_ws_t* ws, int fd, int worker_idx);
void             cws_ws_socket_release(cws_ws_socket_t* s);

int  cws_ws_socket_register(cws_ws_t* ws, cws_ws_socket_t* s);

int  cws_ws_socket_feed(cws_ws_socket_t* s, const void* data, size_t len);
void cws_ws_socket_flush(cws_ws_socket_t* s);
int  cws_ws_socket_wants_write(const cws_ws_socket_t* s);
int  cws_ws_socket_is_done(const cws_ws_socket_t* s);
int  cws_ws_socket_is_closing(const cws_ws_socket_t* s);
void cws_ws_socket_detach(cws_ws_socket_t* s, int code, const char* reason);

int  cws_ws_handle_upgrade(cws_ws_t* ws, cws_ws_upgrade_fn on_upgrade,
                           cws_ws_open_fn on_open, void* ud,
                           cws_request_t* req, cws_response_t* res);

void cws_ws_shutdown(cws_ws_t* ws);

#endif
