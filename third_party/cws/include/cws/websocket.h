#ifndef CWS_WEBSOCKET_H
#define CWS_WEBSOCKET_H

#include <stddef.h>
#include <stdint.h>

#include "errors.h"
#include "request.h"
#include "response.h"

/*
 * Native WebSocket with a Socket.IO-inspired, decoupled API.
 *
 * Wire protocol
 * -------------
 * Framing is RFC 6455 (opcodes, masking, fragmentation, control frames,
 * close handshake, ping/pong). The handshake digest is NOT SHA-1: this
 * project uses GOST (Streebog, GOST R 34.11-2012, 256-bit) to build the
 * accepted key, because the deployment mandates GOST and ships its own
 * client libraries. So:
 *
 *   Sec-WebSocket-Accept = base64( Streebog256( key + GUID ) )
 *
 * where GUID is the RFC 6455 magic string. Clients must implement the same
 * digest; standard browsers will NOT complete the handshake.
 *
 * Design goals
 * ------------
 *  - The library knows nothing about auth, SQL or JSON. The application
 *    decides who may connect via the upgrade hook, and owns the payload
 *    format (bytes are opaque to this module).
 *  - No private threads/event loops: the module rides the existing cws
 *    epoll/worker pool. Heartbeats run off the worker tick.
 *  - Every fan-out goes through an *adapter* abstraction. The default
 *    `inproc` adapter delivers across all workers of the process. A future
 *    Redis/NATS adapter can be plugged in without touching app code.
 *
 * Named events
 * ------------
 * Named events travel inside a single WebSocket text/binary message using a
 * trivial envelope: `event-name` `'\n'` `payload-bytes`. If there is no
 * newline, the whole message is the event name with an empty payload. The
 * payload is opaque to this module.
 *
 *   ws.send("chat\n{\"text\":\"hi\"}");
 *
 * Message payloads are not required to be UTF-8 unless sent as text frames;
 * binary frames are delivered verbatim.
 */

typedef struct cws_ws        cws_ws_t;
typedef struct cws_ws_socket cws_ws_socket_t;
typedef struct cws_wss       cws_wss_t;  /* reserved for future use */

struct cws_router;  /* see route.h */

#define CWS_WS_ID_MAX       25   /**< socket id: 24 chars + NUL            */
#define CWS_WS_MAX_EVENTS   32   /**< per-hub or per-socket handlers       */

/* ------------------------------------------------------------------------- */
/* Configuration                                                              */
/* ------------------------------------------------------------------------- */

typedef struct cws_ws_config {
    size_t   max_frame_size;         /**< default 1 MiB                    */
    size_t   max_message_size;       /**< default 4 MiB (reassembled)      */
    size_t   max_buffered_bytes;     /**< default 4 MiB outbound per socket*/
    uint32_t ping_interval_ms;       /**< default 30000; 0 disables ping   */
    uint32_t ping_timeout_ms;        /**< default 10000                    */
    int      max_rooms_per_socket;   /**< default 64                       */
    int      max_connections;        /**< default 65536                    */
} cws_ws_config_t;

/** \brief Default WebSocket configuration. */
cws_ws_config_t cws_ws_config_default(void);

/* ------------------------------------------------------------------------- */
/* Callbacks                                                                  */
/* ------------------------------------------------------------------------- */

/**
 * \brief Authorization hook, run BEFORE the HTTP 101 is written.
 *
 * Inspect the request (headers, cookies, query, path params) and decide
 * whether to accept the upgrade. Returning CWS_OK accepts. Any other value
 * rejects: if the hook did not already send a response through \p res, the
 * library replies 401. The (not yet connected) socket is passed so the app
 * may stash context early via cws_ws_socket_set_data().
 */
typedef int  (*cws_ws_upgrade_fn)(cws_ws_socket_t* s, cws_request_t* req,
                                  cws_response_t* res, void* ud);

/** \brief Invoked once the connection is established. */
typedef void (*cws_ws_open_fn)(cws_ws_socket_t* s, void* ud);

/**
 * \brief Invoked once when the connection ends.
 * \param code   RFC 6455 close code (1006 if the transport dropped).
 * \param reason may be NULL; not NUL-terminated, use \p reason_len.
 */
typedef void (*cws_ws_close_fn)(cws_ws_socket_t* s, int code,
                                const char* reason, size_t reason_len, void* ud);

/** \brief Invoked on protocol/transport errors before close. */
typedef void (*cws_ws_error_fn)(cws_ws_socket_t* s, int err,
                                const char* msg, void* ud);

/**
 * \brief Named-event handler.
 * \param event NUL-terminated event name.
 * \param data  opaque payload (may be NULL); not NUL-terminated.
 */
typedef void (*cws_ws_event_fn)(cws_ws_socket_t* s, const char* event,
                                const void* data, size_t len, void* ud);

/** \brief Raw message handler (no envelope parsed). Useful for custom wire
 *         formats; called only when no named handler matched. */
typedef void (*cws_ws_message_fn)(cws_ws_socket_t* s, const void* data,
                                  size_t len, int is_binary, void* ud);

/**
 * \brief Backpressure drain callback.
 *
 * Invoked (on the owning worker thread) when a socket's outbound buffer
 * transitions from non-empty to fully flushed, so the application may resume
 * producing. If the buffer exceeds cws_ws_config.max_buffered_bytes the
 * socket is closed with 1009 instead.
 */
typedef void (*cws_ws_drain_fn)(cws_ws_socket_t* s, void* ud);

/* ------------------------------------------------------------------------- */
/* Hub lifecycle                                                              */
/* ------------------------------------------------------------------------- */

/** \brief Create a hub. \p cfg may be NULL to use defaults. */
cws_ws_t* cws_ws_new(const cws_ws_config_t* cfg);
void      cws_ws_free(cws_ws_t* ws);

/**
 * \brief Register the WebSocket endpoint on a router.
 *
 * Adds a GET route at \p path whose handler performs the RFC 6455 upgrade.
 * \p on_upgrade may be NULL (all upgrades accepted). After a successful
 * handshake, \p on_open (if any) runs. The hub must be attached to the server
 * (cws_app_ws does this automatically).
 */
int cws_ws_mount(cws_ws_t* ws, struct cws_router* router, const char* path,
                 cws_ws_upgrade_fn on_upgrade, cws_ws_open_fn on_open, void* ud);

/* Hub-wide callbacks (optional). */
int cws_ws_on_open (cws_ws_t* ws, cws_ws_open_fn  cb, void* ud);
int cws_ws_on_close(cws_ws_t* ws, cws_ws_close_fn cb, void* ud);
int cws_ws_on_error(cws_ws_t* ws, cws_ws_error_fn cb, void* ud);
int cws_ws_on_message(cws_ws_t* ws, cws_ws_message_fn cb, void* ud);

/* Named-event handlers at hub level (applied to every socket). */
int cws_ws_on(cws_ws_t* ws, const char* event, cws_ws_event_fn cb, void* ud);

/* ------------------------------------------------------------------------- */
/* Socket-level handlers and accessors                                        */
/* ------------------------------------------------------------------------- */

int cws_ws_socket_on(cws_ws_socket_t* s, const char* event,
                     cws_ws_event_fn cb, void* ud);

/* Register a drain (backpressure) callback for a socket. */
int cws_ws_socket_on_drain(cws_ws_socket_t* s, cws_ws_drain_fn cb, void* ud);

const char* cws_ws_socket_id(const cws_ws_socket_t* s);
void*       cws_ws_socket_data(const cws_ws_socket_t* s);
void        cws_ws_socket_set_data(cws_ws_socket_t* s, void* data);

/* ------------------------------------------------------------------------- */
/* Emit                                                                       */
/* ------------------------------------------------------------------------- */

/**
 * \brief Emit a named event to one socket. Non-blocking: the frame is queued
 *        on the socket's outbound buffer.
 */
int cws_ws_emit(cws_ws_socket_t* s, const char* event,
                const void* data, size_t len);

/** \brief Emit to every connected socket. */
int cws_ws_emit_all(cws_ws_t* ws, const char* event,
                    const void* data, size_t len);

/** \brief Emit raw bytes as a single (unfragmented) frame, bypassing the
 *         event envelope. Binary if \p is_binary, text otherwise. */
int cws_ws_emit_raw(cws_ws_socket_t* s, const void* data, size_t len,
                    int is_binary);

/* ------------------------------------------------------------------------- */
/* Rooms                                                                      */
/* ------------------------------------------------------------------------- */

int    cws_ws_join(cws_ws_socket_t* s, const char* room);
int    cws_ws_leave(cws_ws_socket_t* s, const char* room);
size_t cws_ws_socket_rooms(cws_ws_socket_t* s, const char* const** out);

/* socket.to(room).emit: delivers to the room EXCLUDING the sender. */
int cws_ws_socket_to(cws_ws_socket_t* s, const char* room,
                     const char* event, const void* data, size_t len);

/* io.to(room).emit: delivers to EVERY member of the room. */
int cws_ws_to(cws_ws_t* ws, const char* room,
              const char* event, const void* data, size_t len);

/* ------------------------------------------------------------------------- */
/* Queries / control                                                          */
/* ------------------------------------------------------------------------- */

cws_ws_socket_t* cws_ws_socket_by_id(cws_ws_t* ws, const char* id);
size_t           cws_ws_count(cws_ws_t* ws);
size_t           cws_ws_room_size(cws_ws_t* ws, const char* room);

/**
 * \brief Start the closing handshake: queues a close frame with \p code and
 *        an optional reason, then tears the transport down once flushed.
 */
int  cws_ws_socket_close(cws_ws_socket_t* s, int code, const char* reason);

/** \brief The underlying client file descriptor (advanced use). */
int  cws_ws_socket_fd(const cws_ws_socket_t* s);

/* ------------------------------------------------------------------------- */
/* Adapter (fan-out abstraction)                                              */
/* ------------------------------------------------------------------------- */

typedef int (*cws_ws_adapter_cb)(void* ctx, const char* room,
                                 const void* frame, size_t len);

typedef struct cws_ws_adapter {
    int (*publish)  (void* ctx, const char* room,
                     const void* frame, size_t len);
    int (*subscribe)(void* ctx, const char* room, cws_ws_adapter_cb cb);
    int (*join)     (void* ctx, const char* room, const char* socket_id);
    int (*leave)    (void* ctx, const char* room, const char* socket_id);
} cws_ws_adapter_t;

/** \brief Built-in single-process adapter (the default). */
const cws_ws_adapter_t* cws_ws_adapter_inproc(void);

/** \brief Install a custom adapter (e.g. Redis/NATS). */
int cws_ws_set_adapter(cws_ws_t* ws, const cws_ws_adapter_t* adapter, void* ctx);

/* ------------------------------------------------------------------------- */
/* Metrics                                                                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint64_t connections_active;
    uint64_t connections_total;
    uint64_t messages_in;
    uint64_t messages_out;
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint64_t closes_total;
} cws_ws_stats_t;

/** \brief Snapshot current hub counters. */
void cws_ws_stats(const cws_ws_t* ws, cws_ws_stats_t* out);

#endif
