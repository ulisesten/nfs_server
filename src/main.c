/*
 * nfs_server — servidor de videojuegos sobre la lib cws.
 *
 * Base lista para agregar endpoints:
 *   - Autenticación web (cookies) y móvil (Bearer) compartida con el ecosistema.
 *   - Acceso a SQL Server (core/sql_eject) con los SP de usuarios.
 *   - WebSocket autenticado en /ws/v1 (handshake GOST, salas y eventos).
 *   - Módulo de juego de ejemplo en src/api/v1/routes/game/.
 *
 * Carga .env, monta middlewares y sub-routers, y arranca el server.
 */

#include "cws/cws.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "api/v1/routes/users/users_routes.h"
#include "api/v1/routes/users/domain/users_domain.h"
#include "api/v1/routes/mobile/mobile_routes.h"
#include "api/v1/routes/game/game_routes.h"
#include "api/v1/routes/game/domain/game_domain.h"
#include "api/v1/routes/game/domain/online_domain.h"
#include "ws_api/v1/ws_v1.h"
#include "authorization.h"
#include "authorization_mobile.h"
#include "configuration.h"

static cws_app_t* g_app = NULL;

/* --- handlers base ------------------------------------------------------ */

static CWS_HANDLER(root_handler) {
    (void)req;
    const char* body = "{\"service\":\"nfs_server\",\"status\":\"running\"}";
    cws_response_body(res, body, strlen(body), CWS_MT_APPLICATION_JSON);
    cws_response_send(res);
}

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
        cws_response_send_error(res, 500); return;
    }
    cws_response_body_owned(res, buf, len, CWS_MT_TEXT_PLAIN);
    cws_response_send(res);
}

/* --- main --------------------------------------------------------------- */

int main(void) {
    g_app = cws_app_new();
    if (!g_app) return 1;

    app_config_t* cfg = configuration_new();
    if (!cfg) {
        fprintf(stderr, "configuration_new falló\n");
        cws_app_free(g_app);
        return 1;
    }

    cws_app_port(g_app, cfg->port);
    int port = cfg->port;
    cws_app_bind(g_app, "0.0.0.0");
    cws_app_pin(g_app, 1);
    cws_app_workers(g_app, 0);
    cws_app_log_level(g_app, CWS_LOG_INFO);

    /* Sesiones: tokens GOST + signin (web con cookies, móvil con Bearer). */
    if (!authorization_init() || !authorization_mobile_init()) {
        fprintf(stderr,
                "No se pudo inicializar auth: revisa SECRET_KEY y X_VECTOR "
                "(8 palabras hex separadas por coma) en .env\n");
        cws_app_free(g_app);
        return 1;
    }

    /* DAOs. Cada dominio abre su propio sql_eject. */
    users_domain_init();
    game_domain_init();
    online_domain_init();

    /* Middleware global: logger + CORS. */
    cws_app_use(g_app, cws_mw_logger);
    cws_app_use(g_app, cws_mw_cors);
    cws_mw_cors_configure(cfg_getenv("CORS_ORIGINS"), 1);

    /* Rutas base. */
    CWS_GET(g_app, "/",        root_handler);
    CWS_GET(g_app, "/healthz", health_handler);
    CWS_GET(g_app, "/metrics", metrics_handler);

    /* Auth web (cookies) + alta de usuarios:
     *   POST /api/v1/users/signin
     *   POST /api/v1/users/
     *   GET  /api/v1/users/me
     */
    cws_app_mount(g_app, "/api/v1/users", users_routes());

    /* Auth móvil (Bearer):
     *   POST /api/v1/auth/mobile/signin
     *   POST /api/v1/auth/mobile/refresh_token
     *   POST /api/v1/auth/mobile/logout
     *   GET  /api/v1/auth/mobile/me
     */
    cws_app_mount(g_app, "/api/v1/auth/mobile", mobile_routes());

    /* Módulo de juego (plantilla):
     *   GET  /api/v1/game/ping
     *   GET  /api/v1/game/session   (Bearer)
     */
    cws_app_mount(g_app, "/api/v1/game", game_routes());

    /* WebSocket API v1: /ws/v1 (Bearer obligatorio, handshake GOST). */
    if (ws_v1_init(g_app) != CWS_OK) {
        fprintf(stderr, "No se pudo inicializar WebSocket (/ws/v1)\n");
    }
    game_ws_init();

    /* Estáticos opcionales en /static (public/). */
    {
        cws_static_options_t opts = {
            .prefix = "/static",
            .dir = "public",
            .index = NULL,
            .set_headers = NULL,
            .user = NULL,
        };
        cws_app_static_mount(g_app, &opts);
    }

    configuration_free(cfg);
    fprintf(stderr, "nfs_server starting on port %d (PORT from .env)\n", port);
    int rc = cws_app_run(g_app);
    online_domain_shutdown();
    game_domain_shutdown();
    users_domain_shutdown();
    cws_app_free(g_app);
    return rc == CWS_OK ? 0 : 1;
}
