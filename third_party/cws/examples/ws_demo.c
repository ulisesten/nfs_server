#define _GNU_SOURCE

#include "cws/cws.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * WebSocket demo.
 *
 *   /ws            WebSocket endpoint (GOST/Streebog handshake)
 *
 * Named events (envelope: `event\npayload`):
 *   echo\n<data>          -> replies echo\n<data>
 *   join\n<room>          -> joins room, replies joined\n<room>
 *   bcast\n<data>         -> io.to("lobby").emit("message", data)
 */

static int on_upgrade(cws_ws_socket_t* s, cws_request_t* req,
                      cws_response_t* res, void* ud) {
    (void)s; (void)res; (void)ud;
    cws_log_info("ws upgrade requested (path len=%zu)", req->path_len);
    return CWS_OK; /* accept everyone */
}

static void on_open(cws_ws_socket_t* s, void* ud) {
    (void)ud;
    cws_log_info("ws open id=%s", cws_ws_socket_id(s));
    cws_ws_join(s, "lobby");
    cws_ws_emit(s, "welcome", "hello", 5);
}

static void on_close(cws_ws_socket_t* s, int code, const char* reason,
                     size_t reason_len, void* ud) {
    (void)reason; (void)reason_len; (void)ud;
    cws_log_info("ws close id=%s code=%d", cws_ws_socket_id(s), code);
}

static void on_echo(cws_ws_socket_t* s, const char* event,
                    const void* data, size_t len, void* ud) {
    (void)ud;
    cws_ws_emit(s, event, data, len);
}

static void on_join(cws_ws_socket_t* s, const char* event,
                    const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    char room[64];
    size_t n = len < sizeof(room) - 1 ? len : sizeof(room) - 1;
    if (data && n) memcpy(room, data, n);
    room[n] = '\0';
    cws_ws_join(s, room);
    cws_ws_emit(s, "joined", room, strlen(room));
}

static void on_bcast(cws_ws_socket_t* s, const char* event,
                     const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    cws_ws_socket_to(s, "lobby", "message", data, len);
}

static cws_app_t* g_app = NULL;

static CWS_HANDLER(health_handler) {
    (void)req;
    const char* body = "{\"status\":\"ok\"}";
    cws_response_body(res, body, strlen(body), CWS_MT_APPLICATION_JSON);
    cws_response_send(res);
}

static CWS_HANDLER(metrics_handler) {
    (void)req;
    const cws_metrics_t* m = cws_app_metrics(g_app);
    if (!m) { cws_response_send_error(res, 500); return; }
    char* buf = NULL; size_t len = 0;
    if (cws_metrics_render(m, &buf, &len) != CWS_OK || !buf) {
        cws_response_send_error(res, 500);
        return;
    }
    cws_response_body_owned(res, buf, len, CWS_MT_TEXT_PLAIN);
    cws_response_send(res);
}

int main(void) {
    cws_app_t* app = cws_app_new();
    if (!app) return 1;
    g_app = app;

    cws_app_env_file(app, ".env");   /* optional: WS_* tuning */
    cws_app_port(app, 8090);
    cws_app_bind(app, "127.0.0.1");
    cws_app_log_level(app, CWS_LOG_INFO);

    CWS_GET(app, "/healthz", health_handler);
    CWS_GET(app, "/metrics", metrics_handler);

    cws_app_ws(app, "/ws", on_upgrade, on_open, NULL);
    cws_ws_t* ws = cws_app_websocket(app);
    cws_ws_on(ws, "echo", on_echo, NULL);
    cws_ws_on(ws, "join", on_join, NULL);
    cws_ws_on(ws, "bcast", on_bcast, NULL);
    cws_ws_on_close(ws, on_close, NULL);

    int rc = cws_app_run(app);
    cws_app_free(app);
    return rc == CWS_OK ? 0 : 1;
}
