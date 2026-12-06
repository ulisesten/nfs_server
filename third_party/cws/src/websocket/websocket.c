#define _GNU_SOURCE

#include "ws_private.h"

#include "cws/errors.h"
#include "cws/log.h"
#include "cws/route.h"

#include "utils/base64.h"
#include "utils/gost_hash.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#ifdef __linux__
#include <sys/random.h>
#include <sys/eventfd.h>
#endif

/* Set by each worker thread; -1 for foreign threads. */
_Thread_local int cws_ws__worker_idx = -1;

#define CWS_WS_MAX_MOUNTS 16

/* ------------------------------------------------------------------------- */
/* Small helpers                                                              */
/* ------------------------------------------------------------------------- */

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int write_all_fd(int fd, const void* buf, size_t len) {
    const uint8_t* p = (const uint8_t*)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else return CWS_ERR_IO;
    }
    return CWS_OK;
}

static int find_header(const cws_request_t* req, const char* name,
                       const char** val, size_t* vlen) {
    size_t nl = strlen(name);
    for (size_t i = 0; i < req->headers_count; i++) {
        const cws_header_t* h = &req->headers[i];
        if (h->name_len == nl && strncasecmp(h->name, name, nl) == 0) {
            *val = h->value;
            *vlen = h->value_len;
            return 1;
        }
    }
    return 0;
}

static int ci_contains(const char* hay, size_t hlen, const char* needle) {
    size_t nl = strlen(needle);
    if (nl == 0 || nl > hlen) return 0;
    for (size_t i = 0; i + nl <= hlen; i++) {
        if (strncasecmp(hay + i, needle, nl) == 0) return 1;
    }
    return 0;
}

static void gen_id(cws_ws_t* ws, char out[CWS_WS_ID_MAX]) {
    uint8_t r[12];
    int ok = 0;
#ifdef __linux__
    if (getrandom(r, sizeof(r), 0) == (ssize_t)sizeof(r)) ok = 1;
#endif
    if (!ok) {
        uint64_t c = atomic_fetch_add(&ws->id_counter, 1);
        uint64_t t = now_ms();
        for (unsigned i = 0; i < sizeof(r); i++) {
            r[i] = (uint8_t)((t >> ((i % 8) * 8)) ^ (c >> ((i % 8) * 8)));
        }
    }
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < sizeof(r); i++) {
        out[i * 2]     = hex[r[i] >> 4];
        out[i * 2 + 1] = hex[r[i] & 0x0F];
    }
    out[24] = '\0';
}

static int compute_accept(const char* key, size_t klen, char out[64]) {
    static const char GUID[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    if (klen == 0 || klen > 80) return CWS_ERR_INVALID;
    char buf[128];
    memcpy(buf, key, klen);
    memcpy(buf + klen, GUID, sizeof(GUID) - 1);
    uint8_t digest[32];
    cws_gost_hash256(buf, klen + (sizeof(GUID) - 1), digest);
    if (cws_base64_encode(digest, sizeof(digest), out, 64) == 0) {
        return CWS_ERR_OVERFLOW;
    }
    return CWS_OK;
}

/* ------------------------------------------------------------------------- */
/* Refcount                                                                   */
/* ------------------------------------------------------------------------- */

void ws_socket_ref(cws_ws_socket_t* s) {
    atomic_fetch_add_explicit(&s->refcnt, 1, memory_order_relaxed);
}

static void ws_socket_free(cws_ws_socket_t* s) {
    for (size_t i = 0; i < s->n_rooms; i++) free(s->rooms[i]);
    free(s->rooms);
    for (int i = 0; i < s->n_events; i++) free(s->events[i].name);
    free(s->in);
    free(s->msg);
    free(s->out);
    free(s);
}

void ws_socket_unref(cws_ws_socket_t* s) {
    if (atomic_fetch_sub_explicit(&s->refcnt, 1, memory_order_acq_rel) == 1) {
        ws_socket_free(s);
    }
}

void cws_ws_socket_release(cws_ws_socket_t* s) {
    if (s) ws_socket_unref(s);
}

/* ------------------------------------------------------------------------- */
/* Outbound buffers                                                           */
/* ------------------------------------------------------------------------- */

static int ws_out_reserve(cws_ws_socket_t* s, size_t extra) {
    if (s->out_off > 0) {
        size_t live = s->out_len - s->out_off;
        if (live) memmove(s->out, s->out + s->out_off, live);
        s->out_len = live;
        s->out_off = 0;
    }
    size_t need = s->out_len + extra;
    if (need <= s->out_cap) return CWS_OK;
    size_t limit = s->hub->cfg.max_buffered_bytes
                       ? s->hub->cfg.max_buffered_bytes : SIZE_MAX;
    if (need > limit) return CWS_ERR_OVERFLOW;
    size_t ncap = s->out_cap ? s->out_cap : 4096;
    while (ncap < need) ncap *= 2;
    if (ncap > limit) ncap = limit;
    if (ncap < need) return CWS_ERR_OVERFLOW;
    uint8_t* q = (uint8_t*)realloc(s->out, ncap);
    if (!q) return CWS_ERR_NOMEM;
    s->out = q;
    s->out_cap = ncap;
    return CWS_OK;
}

static int ws_out_append_raw(cws_ws_socket_t* s, const void* data, size_t len) {
    int rc = ws_out_reserve(s, len);
    if (rc != CWS_OK) return rc;
    if (len) memcpy(s->out + s->out_len, data, len);
    s->out_len += len;
    return CWS_OK;
}

static int ws_out_append_frame(cws_ws_socket_t* s, int opcode,
                               const void* data, size_t len) {
    uint8_t hdr[10];
    size_t hlen = cws_ws_frame_header(hdr, opcode, 1, len);
    int rc = ws_out_reserve(s, hlen + len);
    if (rc != CWS_OK) return rc;
    memcpy(s->out + s->out_len, hdr, hlen);
    s->out_len += hlen;
    if (len) memcpy(s->out + s->out_len, data, len);
    s->out_len += len;
    return CWS_OK;
}

int cws_ws_socket_wants_write(const cws_ws_socket_t* s) {
    return s && s->out_len > s->out_off;
}

int cws_ws_socket_is_done(const cws_ws_socket_t* s) {
    return s && s->detached;
}

int cws_ws_socket_is_closing(const cws_ws_socket_t* s) {
    return s && s->closing;
}

/* ------------------------------------------------------------------------- */
/* Worker queues / eventfd                                                    */
/* ------------------------------------------------------------------------- */

static void ws_worker_enqueue(cws_ws_t* ws, cws_ws_socket_t* s,
                              uint8_t* data, size_t len, int is_close) {
    if (s->worker_idx < 0 || s->worker_idx >= ws->n_workers || !ws->workers) {
        free(data);
        return;
    }
    cws_ws_worker_t* w = &ws->workers[s->worker_idx];
    cws_ws_qentry_t* e = (cws_ws_qentry_t*)malloc(sizeof(*e));
    if (!e) { free(data); return; }
    ws_socket_ref(s);
    e->s = s;
    e->data = data;
    e->len = len;
    e->is_close = is_close;
    e->next = NULL;

    pthread_mutex_lock(&w->lock);
    if (w->qtail) w->qtail->next = e;
    else          w->qhead = e;
    w->qtail = e;
    pthread_mutex_unlock(&w->lock);

    if (w->event_fd >= 0) {
        uint64_t one = 1;
        ssize_t r = write(w->event_fd, &one, sizeof(one));
        (void)r;
    }
}

int cws_ws_attach_workers(cws_ws_t* ws, int n_workers) {
    if (!ws || n_workers < 1) return CWS_ERR_INVALID;
    if (ws->workers && ws->n_workers == n_workers) return CWS_OK;

    free(ws->workers);
    ws->workers = (cws_ws_worker_t*)calloc((size_t)n_workers, sizeof(*ws->workers));
    if (!ws->workers) { ws->n_workers = 0; return CWS_ERR_NOMEM; }
    ws->n_workers = n_workers;
    for (int i = 0; i < n_workers; i++) {
        pthread_mutex_init(&ws->workers[i].lock, NULL);
        ws->workers[i].event_fd = -1;
#ifdef __linux__
        int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        ws->workers[i].event_fd = efd;
#endif
    }
    return CWS_OK;
}

int cws_ws_worker_event_fd(const cws_ws_t* ws, int worker_idx) {
    if (!ws || !ws->workers || worker_idx < 0 || worker_idx >= ws->n_workers) {
        return -1;
    }
    return ws->workers[worker_idx].event_fd;
}

static void ws_deliver_close_body(cws_ws_socket_t* s, const uint8_t* body,
                                  size_t blen) {
    if (s->detached || s->close_sent) return;
    int code = 1000;
    if (blen >= 2) code = ((int)body[0] << 8) | (int)body[1];
    if (ws_out_append_frame(s, CWS_WS_OP_CLOSE, body, blen) != CWS_OK) {
        cws_ws_socket_detach(s, code, NULL);
        return;
    }
    s->close_sent = 1;
    s->closing = 1;
    s->close_code = code;
    s->close_deadline_ms = now_ms() + 5000;
    cws_ws_socket_flush(s);
    if (s->detached) return;
    if (!cws_ws_socket_wants_write(s)) {
        cws_ws_socket_detach(s, code, NULL);
    } else if (s->hub->rearm) {
        s->hub->rearm(s->hub->rearm_ctx, s->worker_idx, s->fd, 1);
    }
}

void cws_ws_worker_drain(cws_ws_t* ws, int worker_idx) {
    if (!ws || !ws->workers || worker_idx < 0 || worker_idx >= ws->n_workers) {
        return;
    }
    cws_ws_worker_t* w = &ws->workers[worker_idx];
    pthread_mutex_lock(&w->lock);
    cws_ws_qentry_t* q = w->qhead;
    w->qhead = w->qtail = NULL;
    pthread_mutex_unlock(&w->lock);

    while (q) {
        cws_ws_qentry_t* e = q;
        q = q->next;
        cws_ws_socket_t* s = e->s;
        if (!s->detached && !atomic_load(&s->closed)) {
            if (e->is_close) {
                ws_deliver_close_body(s, e->data, e->len);
            } else if (!s->closing) {
                if (ws_out_append_raw(s, e->data, e->len) != CWS_OK) {
                    cws_ws_socket_detach(s, CWS_WS_CLOSE_TOO_BIG, NULL);
                } else {
                    cws_ws_socket_flush(s);
                    if (s->hub->rearm && cws_ws_socket_wants_write(s)) {
                        s->hub->rearm(s->hub->rearm_ctx, s->worker_idx, s->fd, 1);
                    }
                }
            }
        }
        ws_socket_unref(s);
        free(e->data);
        free(e);
    }
}

void cws_ws_worker_tick(cws_ws_t* ws, int worker_idx, uint64_t now) {
    if (!ws || !ws->workers || worker_idx < 0 || worker_idx >= ws->n_workers) {
        return;
    }
    cws_ws_worker_t* w = &ws->workers[worker_idx];
    cws_ws_socket_t** pp = &w->sockets;
    while (*pp) {
        cws_ws_socket_t* s = *pp;
        ws_socket_ref(s);
        cws_ws_socket_t* next = s->next_worker;

        if (s->closing && now > s->close_deadline_ms) {
            cws_ws_socket_detach(s, s->close_code, NULL);
        } else if (ws->cfg.ping_interval_ms > 0 && !s->closing) {
            if (s->awaiting_pong) {
                if (now - s->ping_sent_ms > ws->cfg.ping_timeout_ms) {
                    cws_ws_socket_detach(s, CWS_WS_CLOSE_GOING_AWAY,
                                         "ping timeout");
                }
            } else if (now - s->last_activity_ms > ws->cfg.ping_interval_ms) {
                if (ws_out_append_frame(s, CWS_WS_OP_PING, NULL, 0) == CWS_OK) {
                    s->awaiting_pong = 1;
                    s->ping_sent_ms = now;
                    cws_ws_socket_flush(s);
                    if (!s->detached && s->hub->rearm &&
                        cws_ws_socket_wants_write(s)) {
                        s->hub->rearm(s->hub->rearm_ctx, s->worker_idx,
                                      s->fd, 1);
                    }
                }
            }
        }

        ws_socket_unref(s);
        *pp = next;
    }
}

/* ------------------------------------------------------------------------- */
/* Socket flush / pump                                                        */
/* ------------------------------------------------------------------------- */

void cws_ws_socket_flush(cws_ws_socket_t* s) {
    if (!s || s->detached) return;
    cws_ws_t* ws = s->hub;
    int had_pending = cws_ws_socket_wants_write(s);
    while (s->out_off < s->out_len) {
        ssize_t w = send(s->fd, s->out + s->out_off,
                         s->out_len - s->out_off, MSG_NOSIGNAL);
        if (w > 0) {
            s->out_off += (size_t)w;
            atomic_fetch_add(&ws->st_bytes_out, (uint64_t)w);
            if (ws->metrics) cws_metrics_add_ws_bytes_out(ws->metrics, (size_t)w);
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            cws_ws_socket_detach(s, CWS_WS_CLOSE_ABNORMAL, NULL);
            return;
        }
    }
    if (s->out_off >= s->out_len) {
        s->out_off = 0;
        s->out_len = 0;
        if (had_pending && s->on_drain && !s->detached) {
            s->on_drain(s, s->on_drain_ud);
        }
    }
}

static void ws_socket_pump_impl(cws_ws_socket_t* s) {
    if (!s || s->detached) return;
    cws_ws_socket_flush(s);
    if (s->detached) return;
    if (s->closing && !cws_ws_socket_wants_write(s)) {
        cws_ws_socket_detach(s, s->close_code, NULL);
        return;
    }
    if (s->hub->rearm) {
        s->hub->rearm(s->hub->rearm_ctx, s->worker_idx, s->fd,
                      cws_ws_socket_wants_write(s));
    }
}

void cws_ws_socket_pump(cws_ws_socket_t* s) {
    if (!s) return;
    ws_socket_ref(s);
    ws_socket_pump_impl(s);
    ws_socket_unref(s);
}

/* ------------------------------------------------------------------------- */
/* Close                                                                      */
/* ------------------------------------------------------------------------- */

void ws_socket_start_close(cws_ws_socket_t* s, int code, const char* reason) {
    if (!s || s->detached || s->close_sent) return;
    ws_socket_ref(s);
    size_t rlen = reason ? strlen(reason) : 0;
    if (rlen > 123) rlen = 123;
    uint8_t body[125];
    body[0] = (uint8_t)((code >> 8) & 0xFF);
    body[1] = (uint8_t)(code & 0xFF);
    if (rlen) memcpy(body + 2, reason, rlen);
    ws_deliver_close_body(s, body, 2 + rlen);
    ws_socket_unref(s);
}

int cws_ws_socket_close(cws_ws_socket_t* s, int code, const char* reason) {
    if (!s) return CWS_ERR_INVALID;
    if (s->detached || s->close_sent) return CWS_OK;
    cws_ws_t* ws = s->hub;
    if (s->worker_idx == cws_ws__worker_idx || !ws->workers ||
        ws->n_workers <= 0) {
        ws_socket_start_close(s, code, reason);
        return CWS_OK;
    }
    size_t rlen = reason ? strlen(reason) : 0;
    if (rlen > 123) rlen = 123;
    uint8_t* body = (uint8_t*)malloc(2 + rlen);
    if (!body) return CWS_ERR_NOMEM;
    body[0] = (uint8_t)((code >> 8) & 0xFF);
    body[1] = (uint8_t)(code & 0xFF);
    if (rlen) memcpy(body + 2, reason, rlen);
    ws_worker_enqueue(ws, s, body, 2 + rlen, 1);
    return CWS_OK;
}

/* ------------------------------------------------------------------------- */
/* Teardown                                                                   */
/* ------------------------------------------------------------------------- */

void cws_ws_socket_detach(cws_ws_socket_t* s, int code, const char* reason) {
    if (!s || s->detached) return;
    s->detached = 1;

    cws_ws_t* ws = s->hub;
    int wi = s->worker_idx;
    int fd = s->fd;
    int final_code = code ? code
                          : (s->close_code ? s->close_code
                                           : CWS_WS_CLOSE_ABNORMAL);
    size_t rlen = reason ? strlen(reason) : 0;

    pthread_mutex_lock(&ws->lock);
    atomic_store(&s->closed, 1);
    for (size_t i = 0; i < ws->n_sockets; i++) {
        if (ws->sockets[i] == s) {
            ws->sockets[i] = ws->sockets[ws->n_sockets - 1];
            ws->n_sockets--;
            break;
        }
    }
    ws_room_leave_all_locked(ws, s);
    cws_ws_close_fn on_close = ws->on_close;
    void* on_close_ud = ws->on_close_ud;
    pthread_mutex_unlock(&ws->lock);

    if (wi >= 0 && wi < ws->n_workers && ws->workers) {
        cws_ws_socket_t** pp = &ws->workers[wi].sockets;
        while (*pp) {
            if (*pp == s) { *pp = s->next_worker; break; }
            pp = &(*pp)->next_worker;
        }
    }

    if (on_close) on_close(s, final_code, reason, rlen, on_close_ud);

    atomic_fetch_add(&ws->st_closes, 1);
    if (ws->metrics) {
        cws_metrics_inc_ws_close(ws->metrics);
        cws_metrics_dec_ws_conn(ws->metrics);
    }

    ws_socket_unref(s); /* drop the hub reference */

    if (ws->rearm) ws->rearm(ws->rearm_ctx, wi, fd, 0);
}

/* ------------------------------------------------------------------------- */
/* Socket allocation / registration                                           */
/* ------------------------------------------------------------------------- */

cws_ws_socket_t* cws_ws_socket_alloc(cws_ws_t* ws, int fd, int worker_idx) {
    if (!ws) return NULL;
    cws_ws_socket_t* s = (cws_ws_socket_t*)calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->hub = ws;
    s->fd = fd;
    s->worker_idx = worker_idx;
    atomic_init(&s->refcnt, 1);
    atomic_init(&s->closed, 0);
    gen_id(ws, s->id);
    s->last_activity_ms = now_ms();
    return s;
}

int cws_ws_socket_register(cws_ws_t* ws, cws_ws_socket_t* s) {
    if (!ws || !s) return CWS_ERR_INVALID;
    pthread_mutex_lock(&ws->lock);
    if (ws->n_sockets == ws->cap_sockets) {
        size_t ncap = ws->cap_sockets ? ws->cap_sockets * 2 : 32;
        cws_ws_socket_t** arr = (cws_ws_socket_t**)realloc(
            ws->sockets, ncap * sizeof(*arr));
        if (!arr) {
            pthread_mutex_unlock(&ws->lock);
            return CWS_ERR_NOMEM;
        }
        ws->sockets = arr;
        ws->cap_sockets = ncap;
    }
    ws->sockets[ws->n_sockets++] = s;
    ws_socket_ref(s); /* hub reference */
    pthread_mutex_unlock(&ws->lock);

    if (s->worker_idx >= 0 && s->worker_idx < ws->n_workers && ws->workers) {
        s->next_worker = ws->workers[s->worker_idx].sockets;
        ws->workers[s->worker_idx].sockets = s;
    }
    atomic_fetch_add(&ws->total_conns, 1);
    if (ws->metrics) cws_metrics_inc_ws_conn(ws->metrics);
    return CWS_OK;
}

/* ------------------------------------------------------------------------- */
/* Inbound frames                                                             */
/* ------------------------------------------------------------------------- */

static int ws_msg_append(cws_ws_socket_t* s, const uint8_t* p, size_t n) {
    cws_ws_t* ws = s->hub;
    if (ws->cfg.max_message_size &&
        s->msg_len + n > ws->cfg.max_message_size) {
        return CWS_ERR_OVERFLOW;
    }
    size_t need = s->msg_len + n;
    if (need > s->msg_cap) {
        size_t ncap = s->msg_cap ? s->msg_cap : 4096;
        while (ncap < need) ncap *= 2;
        uint8_t* q = (uint8_t*)realloc(s->msg, ncap);
        if (!q) return CWS_ERR_NOMEM;
        s->msg = q;
        s->msg_cap = ncap;
    }
    if (n) memcpy(s->msg + s->msg_len, p, n);
    s->msg_len += n;
    return CWS_OK;
}

static void ws_dispatch(cws_ws_socket_t* s, int opcode,
                        const uint8_t* data, size_t len) {
    cws_ws_t* ws = s->hub;
    int is_binary = (opcode == CWS_WS_OP_BIN);

    if (!is_binary && !cws_ws_utf8_valid(data, len)) {
        cws_ws_socket_close(s, CWS_WS_CLOSE_INVALID_UTF8, "invalid utf-8");
        return;
    }

    atomic_fetch_add(&ws->st_msg_in, 1);
    if (ws->metrics) cws_metrics_inc_ws_msg_in(ws->metrics);

    char ev[128];
    const uint8_t* payload = NULL;
    size_t plen = 0;
    ev[0] = '\0';

    if (len > 0) {
        const uint8_t* nl = (const uint8_t*)memchr(data, '\n', len);
        size_t elen = nl ? (size_t)(nl - data) : len;
        if (elen >= sizeof(ev)) elen = sizeof(ev) - 1;
        memcpy(ev, data, elen);
        ev[elen] = '\0';
        if (nl) {
            payload = nl + 1;
            plen = len - (size_t)(nl - data) - 1;
        }
    }

    int matched = 0;
    if (ev[0]) {
        for (int i = 0; i < s->n_events; i++) {
            if (strcmp(s->events[i].name, ev) == 0) {
                s->events[i].cb(s, ev, payload, plen, s->events[i].ud);
                matched = 1;
            }
        }
        for (int i = 0; i < ws->n_events; i++) {
            if (strcmp(ws->events[i].name, ev) == 0) {
                ws->events[i].cb(s, ev, payload, plen, ws->events[i].ud);
                matched = 1;
            }
        }
    }
    if (!matched && ws->on_message) {
        ws->on_message(s, data, len, is_binary, ws->on_message_ud);
    }
}

static void ws_handle_frame(cws_ws_socket_t* s, int opcode, int fin,
                            const uint8_t* p, size_t n) {
    switch (opcode) {
        case CWS_WS_OP_PING:
            ws_socket_enqueue_frame(s, CWS_WS_OP_PONG, p, n);
            break;
        case CWS_WS_OP_PONG:
            s->awaiting_pong = 0;
            s->last_activity_ms = now_ms();
            break;
        case CWS_WS_OP_CLOSE: {
            int code = 1000;
            if (n >= 2) code = ((int)p[0] << 8) | (int)p[1];
            s->close_code = code;
            if (!s->close_sent) {
                uint8_t body[125];
                size_t blen = n < 125 ? n : 125;
                if (blen < 2) { body[0] = 0x03; body[1] = 0xE8; blen = 2; }
                else { memcpy(body, p, blen); }
                ws_deliver_close_body(s, body, blen);
            }
            break;
        }
        case CWS_WS_OP_CONT:
            if (s->msg_opcode == 0) {
                cws_ws_socket_close(s, CWS_WS_CLOSE_PROTOCOL,
                                    "unexpected continuation");
                return;
            }
            if (ws_msg_append(s, p, n) != CWS_OK) {
                cws_ws_socket_close(s, CWS_WS_CLOSE_TOO_BIG, "message too big");
                return;
            }
            if (fin) {
                int op = s->msg_opcode;
                s->msg_opcode = 0;
                ws_dispatch(s, op, s->msg, s->msg_len);
                s->msg_len = 0;
            }
            break;
        case CWS_WS_OP_TEXT:
        case CWS_WS_OP_BIN:
            if (s->msg_opcode != 0) {
                cws_ws_socket_close(s, CWS_WS_CLOSE_PROTOCOL,
                                    "fragment in progress");
                return;
            }
            if (fin) {
                ws_dispatch(s, opcode, p, n);
            } else {
                s->msg_opcode = opcode;
                s->msg_len = 0;
                if (ws_msg_append(s, p, n) != CWS_OK) {
                    cws_ws_socket_close(s, CWS_WS_CLOSE_TOO_BIG,
                                        "message too big");
                }
            }
            break;
        default:
            cws_ws_socket_close(s, CWS_WS_CLOSE_PROTOCOL, "bad opcode");
            break;
    }
}

static int ws_socket_feed_impl(cws_ws_socket_t* s, const void* data,
                               size_t len) {
    if (!s || s->detached || s->closing) return CWS_OK;
    if (!data || len == 0) return CWS_OK;
    cws_ws_t* ws = s->hub;

    size_t limit = ws->cfg.max_frame_size + 14;
    if (s->in_len + len > limit) {
        cws_ws_socket_close(s, CWS_WS_CLOSE_TOO_BIG, "frame too big");
        return CWS_OK;
    }
    if (s->in_len + len > s->in_cap) {
        size_t ncap = s->in_cap ? s->in_cap : 8192;
        while (ncap < s->in_len + len) ncap *= 2;
        uint8_t* q = (uint8_t*)realloc(s->in, ncap);
        if (!q) return CWS_ERR_NOMEM;
        s->in = q;
        s->in_cap = ncap;
    }
    memcpy(s->in + s->in_len, data, len);
    s->in_len += len;
    s->last_activity_ms = now_ms();

    atomic_fetch_add(&ws->st_bytes_in, (uint64_t)len);
    if (ws->metrics) cws_metrics_add_ws_bytes_in(ws->metrics, len);

    size_t off = 0;
    while (off < s->in_len) {
        size_t consumed = 0;
        int opcode = 0, fin = 0;
        uint8_t* payload = NULL;
        size_t plen = 0;
        int r = cws_ws_frame_parse(s->in + off, s->in_len - off,
                                   ws->cfg.max_frame_size, &consumed,
                                   &opcode, &fin, &payload, &plen);
        if (r == CWS_WS_FRAME_NEED_MORE) break;
        if (r == CWS_WS_FRAME_ERR_PROTO) {
            cws_ws_socket_close(s, CWS_WS_CLOSE_PROTOCOL, "protocol error");
            return CWS_OK;
        }
        if (r == CWS_WS_FRAME_ERR_SIZE) {
            cws_ws_socket_close(s, CWS_WS_CLOSE_TOO_BIG, "frame too big");
            return CWS_OK;
        }
        off += consumed;
        ws_handle_frame(s, opcode, fin, payload, plen);
        if (s->detached || s->closing) break;
    }

    if (off > 0) {
        memmove(s->in, s->in + off, s->in_len - off);
        s->in_len -= off;
    }
    return CWS_OK;
}

int cws_ws_socket_feed(cws_ws_socket_t* s, const void* data, size_t len) {
    if (!s) return CWS_OK;
    /* The feed path may trigger a detach (protocol error / close), which can
     * drop the hub and server references; hold our own until we are done. */
    ws_socket_ref(s);
    int rc = ws_socket_feed_impl(s, data, len);
    ws_socket_unref(s);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Frame building / send                                                      */
/* ------------------------------------------------------------------------- */

int ws_build_frame(int opcode, const void* data, size_t len,
                   uint8_t** out, size_t* out_len) {
    uint8_t hdr[10];
    size_t hlen = cws_ws_frame_header(hdr, opcode, 1, len);
    uint8_t* buf = (uint8_t*)malloc(hlen + len);
    if (!buf) return CWS_ERR_NOMEM;
    memcpy(buf, hdr, hlen);
    if (len) memcpy(buf + hlen, data, len);
    *out = buf;
    *out_len = hlen + len;
    return CWS_OK;
}

int ws_build_envelope(const char* event, const void* data, size_t len,
                      uint8_t** out, size_t* out_len) {
    if (!event) return CWS_ERR_INVALID;
    size_t el = strlen(event);
    size_t total = el + 1 + len;
    uint8_t* pl = (uint8_t*)malloc(total ? total : 1);
    if (!pl) return CWS_ERR_NOMEM;
    memcpy(pl, event, el);
    pl[el] = '\n';
    if (len) memcpy(pl + el + 1, data, len);
    int rc = ws_build_frame(CWS_WS_OP_TEXT, pl, total, out, out_len);
    free(pl);
    return rc;
}

/* Forward decls for path-independent sending helpers. */
static void ws_socket_send_frame_owned(cws_ws_socket_t* s, uint8_t* frame,
                                       size_t flen);

void ws_socket_enqueue_frame(cws_ws_socket_t* s, int opcode,
                             const void* data, size_t len) {
    if (!s || s->detached || atomic_load(&s->closed)) return;
    uint8_t* frame = NULL;
    size_t flen = 0;
    if (ws_build_frame(opcode, data, len, &frame, &flen) != CWS_OK) return;
    ws_socket_send_frame_owned(s, frame, flen);
}

static void ws_socket_send_frame_owned(cws_ws_socket_t* s, uint8_t* frame,
                                       size_t flen) {
    if (!s || s->detached || atomic_load(&s->closed)) { free(frame); return; }
    ws_socket_ref(s);
    cws_ws_t* ws = s->hub;
    if (s->worker_idx == cws_ws__worker_idx || !ws->workers ||
        ws->n_workers <= 0) {
        if (ws_out_append_raw(s, frame, flen) != CWS_OK) {
            free(frame);
            cws_ws_socket_close(s, CWS_WS_CLOSE_TOO_BIG, "buffer full");
            ws_socket_unref(s);
            return;
        }
        free(frame);
        cws_ws_socket_flush(s);
        if (!s->detached && ws->rearm && cws_ws_socket_wants_write(s)) {
            ws->rearm(ws->rearm_ctx, s->worker_idx, s->fd, 1);
        }
    } else {
        /* ownership transferred to the worker queue */
        ws_worker_enqueue(ws, s, frame, flen, 0);
    }
    ws_socket_unref(s);
}

void ws_socket_send_event(cws_ws_socket_t* s, const char* event,
                          const void* data, size_t len) {
    if (!s || s->detached || atomic_load(&s->closed)) return;
    uint8_t* frame = NULL;
    size_t flen = 0;
    if (ws_build_envelope(event, data, len, &frame, &flen) != CWS_OK) return;
    atomic_fetch_add(&s->hub->st_msg_out, 1);
    if (s->hub->metrics) cws_metrics_inc_ws_msg_out(s->hub->metrics);
    ws_socket_send_frame_owned(s, frame, flen);
}

void ws_local_broadcast(cws_ws_t* ws, const char* room, const uint8_t* frame,
                        size_t len, cws_ws_socket_t* exclude) {
    if (!ws || !room || !frame) return;
    cws_ws_socket_t** members = NULL;
    size_t n = 0;
    if (ws_room_snapshot(ws, room, &members, &n) != CWS_OK) return;
    for (size_t i = 0; i < n; i++) {
        cws_ws_socket_t* s = members[i];
        if (s != exclude && !s->detached && !atomic_load(&s->closed)) {
            uint8_t* copy = (uint8_t*)malloc(len ? len : 1);
            if (copy) {
                if (len) memcpy(copy, frame, len);
                ws_socket_send_frame_owned(s, copy, len);
            }
        }
        ws_socket_unref(s);
    }
    free(members);
}

void ws_local_broadcast_all(cws_ws_t* ws, const uint8_t* frame, size_t len) {
    if (!ws || !frame) return;
    pthread_mutex_lock(&ws->lock);
    size_t n = ws->n_sockets;
    cws_ws_socket_t** arr = (cws_ws_socket_t**)malloc(n * sizeof(*arr));
    if (arr) {
        for (size_t i = 0; i < n; i++) {
            arr[i] = ws->sockets[i];
            ws_socket_ref(arr[i]);
        }
    }
    pthread_mutex_unlock(&ws->lock);
    if (!arr) return;
    for (size_t i = 0; i < n; i++) {
        cws_ws_socket_t* s = arr[i];
        if (!s->detached && !atomic_load(&s->closed)) {
            uint8_t* copy = (uint8_t*)malloc(len ? len : 1);
            if (copy) {
                if (len) memcpy(copy, frame, len);
                ws_socket_send_frame_owned(s, copy, len);
            }
        }
        ws_socket_unref(s);
    }
    free(arr);
}

/* ------------------------------------------------------------------------- */
/* Upgrade + mount                                                            */
/* ------------------------------------------------------------------------- */

int cws_ws_handle_upgrade(cws_ws_t* ws, cws_ws_upgrade_fn on_upgrade,
                          cws_ws_open_fn on_open, void* ud,
                          cws_request_t* req, cws_response_t* res) {
    if (!ws || !req || !res) return CWS_ERR_INVALID;

    const char *up = NULL, *conn = NULL, *ver = NULL, *key = NULL;
    size_t upl = 0, cl = 0, vl = 0, kl = 0;

    if (!find_header(req, "upgrade", &up, &upl) ||
        !ci_contains(up, upl, "websocket")) {
        cws_response_send_error(res, 426);
        return CWS_ERR_PROTOCOL;
    }
    if (!find_header(req, "connection", &conn, &cl) ||
        !ci_contains(conn, cl, "upgrade")) {
        cws_response_send_error(res, 426);
        return CWS_ERR_PROTOCOL;
    }
    if (!find_header(req, "sec-websocket-version", &ver, &vl) ||
        vl != 2 || memcmp(ver, "13", 2) != 0) {
        cws_response_header(res, "Sec-WebSocket-Version", "13");
        cws_response_send_error(res, 426);
        return CWS_ERR_PROTOCOL;
    }
    if (!find_header(req, "sec-websocket-key", &key, &kl) || kl == 0 ||
        kl > 80) {
        cws_response_send_error(res, 400);
        return CWS_ERR_INVALID;
    }

    pthread_mutex_lock(&ws->lock);
    size_t active = ws->n_sockets;
    pthread_mutex_unlock(&ws->lock);
    if (ws->cfg.max_connections > 0 && (int)active >= ws->cfg.max_connections) {
        cws_response_send_error(res, 503);
        return CWS_ERR_OVERFLOW;
    }

    char accept[64];
    if (compute_accept(key, kl, accept) != CWS_OK) {
        cws_response_send_error(res, 500);
        return CWS_ERR_GENERIC;
    }

    cws_ws_socket_t* s = cws_ws_socket_alloc(ws, res->client_fd,
                                             cws_ws__worker_idx);
    if (!s) {
        cws_response_send_error(res, 500);
        return CWS_ERR_NOMEM;
    }

    if (on_upgrade) {
        int rc = on_upgrade(s, req, res, ud);
        if (rc != CWS_OK) {
            if (!res->sent) cws_response_send_error(res, 401);
            cws_ws_socket_release(s);
            return rc;
        }
    }

    char resp[256];
    int rn = snprintf(resp, sizeof(resp),
                      "HTTP/1.1 101 Switching Protocols\r\n"
                      "Upgrade: websocket\r\n"
                      "Connection: Upgrade\r\n"
                      "Sec-WebSocket-Accept: %s\r\n\r\n",
                      accept);
    if (rn < 0 || (size_t)rn >= sizeof(resp) ||
        write_all_fd(res->client_fd, resp, (size_t)rn) != CWS_OK) {
        cws_ws_socket_release(s);
        return CWS_ERR_IO;
    }

    if (cws_ws_socket_register(ws, s) != CWS_OK) {
        cws_ws_socket_release(s);
        return CWS_ERR_OVERFLOW;
    }

    res->upgraded = 1;
    res->ws_socket = s;
    res->status = 101;

    if (on_open) on_open(s, ud);
    if (ws->on_open) ws->on_open(s, ws->on_open_ud);
    return CWS_OK;
}

typedef struct ws_mount {
    char*             path;
    size_t            path_len;
    cws_ws_t*         ws;
    cws_ws_upgrade_fn on_upgrade;
    cws_ws_open_fn    on_open;
    void*             ud;
} ws_mount_t;

static ws_mount_t g_mounts[CWS_WS_MAX_MOUNTS];
static size_t     g_mount_count = 0;

static void ws_mount_handler(cws_request_t* req, cws_response_t* res) {
    for (size_t i = 0; i < g_mount_count; i++) {
        ws_mount_t* m = &g_mounts[i];
        if (m->path_len == req->path_len &&
            memcmp(m->path, req->path, req->path_len) == 0) {
            cws_ws_handle_upgrade(m->ws, m->on_upgrade, m->on_open, m->ud,
                                  req, res);
            return;
        }
    }
    cws_response_send_error(res, 404);
}

int cws_ws_mount(cws_ws_t* ws, cws_router_t* router, const char* path,
                 cws_ws_upgrade_fn on_upgrade, cws_ws_open_fn on_open,
                 void* ud) {
    if (!ws || !router || !path) return CWS_ERR_INVALID;
    if (g_mount_count >= CWS_WS_MAX_MOUNTS) return CWS_ERR_OVERFLOW;
    ws_mount_t* m = &g_mounts[g_mount_count];
    m->path = strdup(path);
    if (!m->path) return CWS_ERR_NOMEM;
    m->path_len = strlen(path);
    m->ws = ws;
    m->on_upgrade = on_upgrade;
    m->on_open = on_open;
    m->ud = ud;
    g_mount_count++;
    return cws_router_add(router, CWS_M_GET, path, ws_mount_handler);
}

/* ------------------------------------------------------------------------- */
/* Public emit / rooms                                                        */
/* ------------------------------------------------------------------------- */

int cws_ws_emit(cws_ws_socket_t* s, const char* event,
                const void* data, size_t len) {
    if (!s || !event) return CWS_ERR_INVALID;
    ws_socket_send_event(s, event, data, len);
    return CWS_OK;
}

int cws_ws_emit_raw(cws_ws_socket_t* s, const void* data, size_t len,
                    int is_binary) {
    if (!s) return CWS_ERR_INVALID;
    ws_socket_enqueue_frame(s, is_binary ? CWS_WS_OP_BIN : CWS_WS_OP_TEXT,
                            data, len);
    return CWS_OK;
}

int cws_ws_emit_all(cws_ws_t* ws, const char* event,
                    const void* data, size_t len) {
    if (!ws || !event) return CWS_ERR_INVALID;
    uint8_t* frame = NULL;
    size_t flen = 0;
    if (ws_build_envelope(event, data, len, &frame, &flen) != CWS_OK) {
        return CWS_ERR_NOMEM;
    }
    atomic_fetch_add(&ws->st_msg_out, 1);
    if (ws->metrics) cws_metrics_inc_ws_msg_out(ws->metrics);
    ws_local_broadcast_all(ws, frame, flen);
    free(frame);
    return CWS_OK;
}

int cws_ws_join(cws_ws_socket_t* s, const char* room) {
    if (!s || !room || !*room) return CWS_ERR_INVALID;
    cws_ws_t* ws = s->hub;
    pthread_mutex_lock(&ws->lock);
    int rc = ws_room_add_locked(ws, s, room);
    pthread_mutex_unlock(&ws->lock);
    if (rc == CWS_OK && ws->has_adapter && ws->adapter.join) {
        (void)ws->adapter.join(ws->adapter_ctx, room, s->id);
    }
    return rc;
}

int cws_ws_leave(cws_ws_socket_t* s, const char* room) {
    if (!s || !room) return CWS_ERR_INVALID;
    cws_ws_t* ws = s->hub;
    pthread_mutex_lock(&ws->lock);
    int rc = ws_room_remove_locked(ws, s, room);
    pthread_mutex_unlock(&ws->lock);
    if (rc == CWS_OK && ws->has_adapter && ws->adapter.leave) {
        (void)ws->adapter.leave(ws->adapter_ctx, room, s->id);
    }
    return rc;
}

size_t cws_ws_socket_rooms(cws_ws_socket_t* s, const char* const** out) {
    if (!s) { if (out) *out = NULL; return 0; }
    if (out) *out = (const char* const*)s->rooms;
    return s->n_rooms;
}

int cws_ws_socket_to(cws_ws_socket_t* s, const char* room,
                     const char* event, const void* data, size_t len) {
    if (!s || !room || !event) return CWS_ERR_INVALID;
    ws_adapter_broadcast(s->hub, room, event, data, len, s);
    return CWS_OK;
}

int cws_ws_to(cws_ws_t* ws, const char* room,
              const char* event, const void* data, size_t len) {
    if (!ws || !room || !event) return CWS_ERR_INVALID;
    ws_adapter_broadcast(ws, room, event, data, len, NULL);
    return CWS_OK;
}

cws_ws_socket_t* cws_ws_socket_by_id(cws_ws_t* ws, const char* id) {
    if (!ws || !id) return NULL;
    pthread_mutex_lock(&ws->lock);
    cws_ws_socket_t* found = NULL;
    for (size_t i = 0; i < ws->n_sockets; i++) {
        if (strcmp(ws->sockets[i]->id, id) == 0) {
            found = ws->sockets[i];
            break;
        }
    }
    pthread_mutex_unlock(&ws->lock);
    return found;
}

size_t cws_ws_count(cws_ws_t* ws) {
    if (!ws) return 0;
    pthread_mutex_lock(&ws->lock);
    size_t n = ws->n_sockets;
    pthread_mutex_unlock(&ws->lock);
    return n;
}

size_t cws_ws_room_size(cws_ws_t* ws, const char* room) {
    if (!ws || !room) return 0;
    return ws_room_count(ws, room);
}

int cws_ws_socket_fd(const cws_ws_socket_t* s) {
    return s ? s->fd : -1;
}

const char* cws_ws_socket_id(const cws_ws_socket_t* s) {
    return s ? s->id : NULL;
}

void* cws_ws_socket_data(const cws_ws_socket_t* s) {
    return s ? s->user : NULL;
}

void cws_ws_socket_set_data(cws_ws_socket_t* s, void* data) {
    if (s) s->user = data;
}

/* ------------------------------------------------------------------------- */
/* Handlers                                                                   */
/* ------------------------------------------------------------------------- */

static int add_handler(cws_ws_event_handler_t* arr, int* count,
                       const char* event, cws_ws_event_fn cb, void* ud) {
    if (!event || !cb || *count >= CWS_WS_MAX_EVENTS) return CWS_ERR_OVERFLOW;
    /* Replace an existing registration with the same name. */
    for (int i = 0; i < *count; i++) {
        if (strcmp(arr[i].name, event) == 0) {
            arr[i].cb = cb;
            arr[i].ud = ud;
            return CWS_OK;
        }
    }
    char* name = strdup(event);
    if (!name) return CWS_ERR_NOMEM;
    arr[*count].name = name;
    arr[*count].cb = cb;
    arr[*count].ud = ud;
    (*count)++;
    return CWS_OK;
}

int cws_ws_on(cws_ws_t* ws, const char* event, cws_ws_event_fn cb, void* ud) {
    if (!ws) return CWS_ERR_INVALID;
    pthread_mutex_lock(&ws->lock);
    int rc = add_handler(ws->events, &ws->n_events, event, cb, ud);
    pthread_mutex_unlock(&ws->lock);
    return rc;
}

int cws_ws_socket_on(cws_ws_socket_t* s, const char* event,
                     cws_ws_event_fn cb, void* ud) {
    if (!s) return CWS_ERR_INVALID;
    return add_handler(s->events, &s->n_events, event, cb, ud);
}

int cws_ws_socket_on_drain(cws_ws_socket_t* s, cws_ws_drain_fn cb, void* ud) {
    if (!s) return CWS_ERR_INVALID;
    s->on_drain = cb;
    s->on_drain_ud = ud;
    return CWS_OK;
}

int cws_ws_on_open(cws_ws_t* ws, cws_ws_open_fn cb, void* ud) {
    if (!ws) return CWS_ERR_INVALID;
    ws->on_open = cb; ws->on_open_ud = ud; return CWS_OK;
}
int cws_ws_on_close(cws_ws_t* ws, cws_ws_close_fn cb, void* ud) {
    if (!ws) return CWS_ERR_INVALID;
    ws->on_close = cb; ws->on_close_ud = ud; return CWS_OK;
}
int cws_ws_on_error(cws_ws_t* ws, cws_ws_error_fn cb, void* ud) {
    if (!ws) return CWS_ERR_INVALID;
    ws->on_error = cb; ws->on_error_ud = ud; return CWS_OK;
}
int cws_ws_on_message(cws_ws_t* ws, cws_ws_message_fn cb, void* ud) {
    if (!ws) return CWS_ERR_INVALID;
    ws->on_message = cb; ws->on_message_ud = ud; return CWS_OK;
}

/* ------------------------------------------------------------------------- */
/* Hub lifecycle                                                              */
/* ------------------------------------------------------------------------- */

cws_ws_config_t cws_ws_config_default(void) {
    cws_ws_config_t c;
    memset(&c, 0, sizeof(c));
    c.max_frame_size = 1024 * 1024;
    c.max_message_size = 4 * 1024 * 1024;
    c.max_buffered_bytes = 4 * 1024 * 1024;
    c.ping_interval_ms = 30000;
    c.ping_timeout_ms = 10000;
    c.max_rooms_per_socket = 64;
    c.max_connections = 65536;
    return c;
}

cws_ws_t* cws_ws_new(const cws_ws_config_t* cfg) {
    cws_ws_t* ws = (cws_ws_t*)calloc(1, sizeof(*ws));
    if (!ws) return NULL;
    ws->cfg = cfg ? *cfg : cws_ws_config_default();
    pthread_mutex_init(&ws->lock, NULL);
    atomic_init(&ws->id_counter, 0);
    atomic_init(&ws->total_conns, 0);
    atomic_init(&ws->st_msg_in, 0);
    atomic_init(&ws->st_msg_out, 0);
    atomic_init(&ws->st_bytes_in, 0);
    atomic_init(&ws->st_bytes_out, 0);
    atomic_init(&ws->st_closes, 0);
    return ws;
}

void cws_ws_free(cws_ws_t* ws) {
    if (!ws) return;
    /* Best effort: detach whatever is still registered. */
    for (;;) {
        pthread_mutex_lock(&ws->lock);
        cws_ws_socket_t* s = ws->n_sockets ? ws->sockets[0] : NULL;
        if (s) ws_socket_ref(s);
        pthread_mutex_unlock(&ws->lock);
        if (!s) break;
        if (!s->detached) {
            cws_ws_socket_detach(s, CWS_WS_CLOSE_GOING_AWAY, "server shutdown");
        }
        ws_socket_unref(s);
    }
    for (size_t i = 0; i < ws->n_rooms; i++) free(ws->rooms[i].name);
    for (size_t i = 0; i < ws->n_rooms; i++) free(ws->rooms[i].members);
    free(ws->rooms);
    for (int i = 0; i < ws->n_events; i++) free(ws->events[i].name);
    if (ws->workers) {
        for (int i = 0; i < ws->n_workers; i++) {
            if (ws->workers[i].event_fd >= 0) close(ws->workers[i].event_fd);
            pthread_mutex_destroy(&ws->workers[i].lock);
        }
        free(ws->workers);
    }
    pthread_mutex_destroy(&ws->lock);
    free(ws->sockets);
    free(ws);
}

void cws_ws_set_rearm_hook(cws_ws_t* ws, cws_ws_rearm_fn fn, void* ctx) {
    if (!ws) return;
    ws->rearm = fn;
    ws->rearm_ctx = ctx;
}

void cws_ws_set_metrics(cws_ws_t* ws, cws_metrics_t* m) {
    if (ws) ws->metrics = m;
}

void cws_ws_apply_config(cws_ws_t* ws, const cws_config_t* cfg) {
    if (!ws || !cfg) return;
    ws->cfg.max_frame_size       = cfg->ws_max_frame_size;
    ws->cfg.max_message_size     = cfg->ws_max_message_size;
    ws->cfg.max_buffered_bytes   = cfg->ws_max_buffered_bytes;
    ws->cfg.ping_interval_ms     = cfg->ws_ping_interval_ms;
    ws->cfg.ping_timeout_ms      = cfg->ws_ping_timeout_ms;
    ws->cfg.max_rooms_per_socket = cfg->ws_max_rooms_per_socket;
    ws->cfg.max_connections      = cfg->ws_max_connections;
}

void cws_ws_shutdown(cws_ws_t* ws) {
    if (!ws) return;
    for (;;) {
        pthread_mutex_lock(&ws->lock);
        cws_ws_socket_t* s = ws->n_sockets ? ws->sockets[0] : NULL;
        if (s) ws_socket_ref(s);
        pthread_mutex_unlock(&ws->lock);
        if (!s) break;
        cws_ws_socket_close(s, CWS_WS_CLOSE_GOING_AWAY, "server shutdown");
        /* Let the owner worker flush the close frame, then force teardown. */
        for (int i = 0; i < 64 && !s->detached; i++) {
            if (s->worker_idx >= 0 && s->worker_idx < ws->n_workers) {
                cws_ws_worker_drain(ws, s->worker_idx);
            }
            if (!s->detached) {
                cws_ws_worker_tick(ws, s->worker_idx, now_ms());
            }
        }
        if (!s->detached) {
            cws_ws_socket_detach(s, CWS_WS_CLOSE_GOING_AWAY, NULL);
        }
        ws_socket_unref(s);
    }
}

void cws_ws_stats(const cws_ws_t* ws, cws_ws_stats_t* out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ws) return;
    cws_ws_t* m = (cws_ws_t*)ws;
    pthread_mutex_lock(&m->lock);
    out->connections_active = (uint64_t)m->n_sockets;
    pthread_mutex_unlock(&m->lock);
    out->connections_total = atomic_load(&m->total_conns);
    out->messages_in = atomic_load(&m->st_msg_in);
    out->messages_out = atomic_load(&m->st_msg_out);
    out->bytes_in = atomic_load(&m->st_bytes_in);
    out->bytes_out = atomic_load(&m->st_bytes_out);
    out->closes_total = atomic_load(&m->st_closes);
}
