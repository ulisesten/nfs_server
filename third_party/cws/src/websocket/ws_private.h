#ifndef CWS_WS_PRIVATE_H
#define CWS_WS_PRIVATE_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <pthread.h>

#include "cws/websocket.h"
#include "ws_internal.h"

/* ------------------------------------------------------------------------- */
/* Internal data structures                                                   */
/* ------------------------------------------------------------------------- */

typedef struct cws_ws_event_handler {
    char*            name;
    cws_ws_event_fn  cb;
    void*            ud;
} cws_ws_event_handler_t;

typedef struct cws_ws_room {
    char*              name;
    cws_ws_socket_t**  members;
    size_t             count;
    size_t             cap;
} cws_ws_room_t;

typedef struct cws_ws_qentry {
    cws_ws_socket_t*      s;
    uint8_t*              data;
    size_t                len;
    int                   is_close;   /* payload is a close-frame body     */
    struct cws_ws_qentry* next;
} cws_ws_qentry_t;

typedef struct cws_ws_worker {
    pthread_mutex_t   lock;
    int               event_fd;
    cws_ws_qentry_t*  qhead;
    cws_ws_qentry_t*  qtail;
    cws_ws_socket_t*  sockets;        /* owner-thread intrusive list       */
} cws_ws_worker_t;

struct cws_ws_socket {
    char              id[CWS_WS_ID_MAX];
    int               fd;
    int               worker_idx;
    cws_ws_t*         hub;
    void*             user;

    _Atomic int       closed;         /* removed from registries           */
    _Atomic int       refcnt;
    int               detached;       /* WS teardown done                  */
    int               closing;        /* close frame queued/sent           */
    int               close_code;
    int               close_sent;
    uint64_t          close_deadline_ms;

    uint64_t          last_activity_ms;
    uint64_t          ping_sent_ms;
    int               awaiting_pong;

    /* inbound TCP accumulation */
    uint8_t*          in;
    size_t            in_len;
    size_t            in_cap;

    /* fragmented message reassembly */
    uint8_t*          msg;
    size_t            msg_len;
    size_t            msg_cap;
    int               msg_opcode;

    /* outbound */
    uint8_t*          out;
    size_t            out_len;
    size_t            out_off;
    size_t            out_cap;

    /* rooms this socket joined (owned names) */
    char**            rooms;
    size_t            n_rooms;
    size_t            cap_rooms;

    cws_ws_event_handler_t events[CWS_WS_MAX_EVENTS];
    int               n_events;

    cws_ws_drain_fn   on_drain;
    void*             on_drain_ud;

    struct cws_ws_socket* next_worker;
};

struct cws_ws {
    cws_ws_config_t   cfg;
    pthread_mutex_t   lock;

    cws_ws_socket_t** sockets;
    size_t            n_sockets;
    size_t            cap_sockets;

    cws_ws_room_t*    rooms;
    size_t            n_rooms;
    size_t            cap_rooms;

    cws_ws_event_handler_t events[CWS_WS_MAX_EVENTS];
    int               n_events;

    cws_ws_open_fn    on_open;   void* on_open_ud;
    cws_ws_close_fn   on_close;  void* on_close_ud;
    cws_ws_error_fn   on_error;  void* on_error_ud;
    cws_ws_message_fn on_message;void* on_message_ud;

    cws_ws_adapter_t  adapter;
    void*             adapter_ctx;
    int               has_adapter;

    cws_ws_worker_t*  workers;
    int               n_workers;

    cws_ws_rearm_fn   rearm;
    void*             rearm_ctx;
    cws_metrics_t*    metrics;

    _Atomic uint64_t  id_counter;
    _Atomic uint64_t  total_conns;
    _Atomic uint64_t  st_msg_in;
    _Atomic uint64_t  st_msg_out;
    _Atomic uint64_t  st_bytes_in;
    _Atomic uint64_t  st_bytes_out;
    _Atomic uint64_t  st_closes;
};

/* ------------------------------------------------------------------------- */
/* Refcount helpers (websocket.c)                                             */
/* ------------------------------------------------------------------------- */

void ws_socket_ref(cws_ws_socket_t* s);
void ws_socket_unref(cws_ws_socket_t* s);

/* ------------------------------------------------------------------------- */
/* Rooms (rooms.c) — *_locked variants assume hub->lock is held.              */
/* ------------------------------------------------------------------------- */

cws_ws_room_t* ws_room_find_locked(cws_ws_t* ws, const char* room);
int   ws_room_add_locked(cws_ws_t* ws, cws_ws_socket_t* s, const char* room);
int   ws_room_remove_locked(cws_ws_t* ws, cws_ws_socket_t* s,
                            const char* room);
void  ws_room_leave_all_locked(cws_ws_t* ws, cws_ws_socket_t* s);
int   ws_room_snapshot(cws_ws_t* ws, const char* room,
                       cws_ws_socket_t*** out, size_t* out_n);
size_t ws_room_count(cws_ws_t* ws, const char* room);

/* ------------------------------------------------------------------------- */
/* Adapter (adapter.c)                                                        */
/* ------------------------------------------------------------------------- */

void ws_adapter_broadcast(cws_ws_t* ws, const char* room, const char* event,
                          const void* data, size_t len,
                          cws_ws_socket_t* exclude);

/* ------------------------------------------------------------------------- */
/* Send path (websocket.c)                                                    */
/* ------------------------------------------------------------------------- */

void ws_socket_enqueue_frame(cws_ws_socket_t* s, int opcode,
                             const void* data, size_t len);
void ws_socket_send_event(cws_ws_socket_t* s, const char* event,
                          const void* data, size_t len);
void ws_socket_start_close(cws_ws_socket_t* s, int code, const char* reason);

/* Build a full (unmasked) frame into a heap buffer. Returns 0 on success. */
int  ws_build_frame(int opcode, const void* data, size_t len,
                    uint8_t** out, size_t* out_len);
/* Build an `event` + '\n' + payload text frame. */
int  ws_build_envelope(const char* event, const void* data, size_t len,
                       uint8_t** out, size_t* out_len);
void ws_local_broadcast(cws_ws_t* ws, const char* room, const uint8_t* frame,
                        size_t len, cws_ws_socket_t* exclude);
void ws_local_broadcast_all(cws_ws_t* ws, const uint8_t* frame, size_t len);

#endif
