#include "ws_private.h"

#include "cws/errors.h"

#include <stdlib.h>

/*
 * The default in-process adapter. Because the hub already delivers to its
 * local room members, `ws_adapter_broadcast` never invokes this publish path
 * for the inproc adapter (it detects the function pointer); it exists so the
 * adapter ABI is complete and so a custom adapter can delegate to it.
 */

static int inproc_publish(void* ctx, const char* room,
                          const void* frame, size_t len) {
    cws_ws_t* ws = (cws_ws_t*)ctx;
    if (!ws || !room || !frame) return CWS_ERR_INVALID;
    ws_local_broadcast(ws, room, (const uint8_t*)frame, len, NULL);
    return CWS_OK;
}

static int inproc_subscribe(void* ctx, const char* room,
                            cws_ws_adapter_cb cb) {
    (void)ctx; (void)room; (void)cb;
    return CWS_OK; /* local membership is tracked directly by the hub */
}

static int inproc_join(void* ctx, const char* room, const char* socket_id) {
    (void)ctx; (void)room; (void)socket_id;
    return CWS_OK;
}

static int inproc_leave(void* ctx, const char* room, const char* socket_id) {
    (void)ctx; (void)room; (void)socket_id;
    return CWS_OK;
}

static const cws_ws_adapter_t g_inproc = {
    .publish   = inproc_publish,
    .subscribe = inproc_subscribe,
    .join      = inproc_join,
    .leave     = inproc_leave,
};

const cws_ws_adapter_t* cws_ws_adapter_inproc(void) {
    return &g_inproc;
}

int cws_ws_set_adapter(cws_ws_t* ws, const cws_ws_adapter_t* adapter,
                       void* ctx) {
    if (!ws) return CWS_ERR_INVALID;
    pthread_mutex_lock(&ws->lock);
    if (!adapter || adapter->publish == g_inproc.publish) {
        ws->has_adapter = 0;
        ws->adapter_ctx = NULL;
    } else {
        ws->adapter = *adapter;
        ws->adapter_ctx = ctx;
        ws->has_adapter = 1;
    }
    pthread_mutex_unlock(&ws->lock);
    return CWS_OK;
}

static int is_inproc_publish(int (*fn)(void*, const char*, const void*, size_t)) {
    return fn == g_inproc.publish;
}

void ws_adapter_broadcast(cws_ws_t* ws, const char* room, const char* event,
                          const void* data, size_t len,
                          cws_ws_socket_t* exclude) {
    uint8_t* frame = NULL;
    size_t frame_len = 0;
    if (ws_build_envelope(event, data, len, &frame, &frame_len) != CWS_OK) {
        return;
    }

    ws_local_broadcast(ws, room, frame, frame_len, exclude);

    int custom = 0;
    int (*pub)(void*, const char*, const void*, size_t) = NULL;
    void* ctx = NULL;
    pthread_mutex_lock(&ws->lock);
    if (ws->has_adapter && ws->adapter.publish &&
        !is_inproc_publish(ws->adapter.publish)) {
        pub = ws->adapter.publish;
        ctx = ws->adapter_ctx;
        custom = 1;
    }
    pthread_mutex_unlock(&ws->lock);

    if (custom && pub) {
        (void)pub(ctx, room, frame, frame_len);
    }
    free(frame);
}
