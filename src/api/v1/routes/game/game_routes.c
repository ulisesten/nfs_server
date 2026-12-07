/*
 * game_routes.c — plantilla de endpoints del juego.
 *
 * Reglas de la base:
 *   - El usuario SIEMPRE sale del token (authorization_mobile_request_user),
 *     nunca de un id que mande el cliente.
 *   - Responde JSON con el formato del ecosistema:
 *     {"success":true,"error":0,"data":{...}}
 *   - No expongas tokens, sales ni datos internos de otros usuarios.
 */

#define _POSIX_C_SOURCE 200809L

#include "game_routes.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "authorization_mobile.h"
#include "domain/game_domain.h"
#include "online_routes.h"
#include "jwt.h"
#include "ws_api/v1/ws_v1.h"

/* --- helpers ------------------------------------------------------------ */

static size_t json_escape_to(char* out, size_t cap, const char* s) {
    size_t o = 0;
    for (const unsigned char* p = (const unsigned char*)(s ? s : "");
         *p && o + 2 < cap; p++) {
        switch (*p) {
            case '"':  out[o++] = '\\'; out[o++] = '"'; break;
            case '\\': out[o++] = '\\'; out[o++] = '\\'; break;
            case '\n': out[o++] = '\\'; out[o++] = 'n'; break;
            case '\r': out[o++] = '\\'; out[o++] = 'r'; break;
            case '\t': out[o++] = '\\'; out[o++] = 't'; break;
            default:
                if (*p < 0x20) {
                    int n = snprintf(out + o, cap - o, "\\u%04x", *p);
                    if (n < 0 || (size_t)n >= cap - o) return o;
                    o += (size_t)n;
                } else {
                    out[o++] = (char)*p;
                }
                break;
        }
    }
    out[o] = '\0';
    return o;
}

static void send_json(cws_response_t* res, const char* body) {
    cws_response_body(res, body, strlen(body), CWS_MT_APPLICATION_JSON);
    cws_response_send(res);
}

static const char* result_str(const sql_result_t* r, const char* name) {
    if (!r || r->nrows == 0) return NULL;
    for (size_t c = 0; c < r->ncols; c++) {
        if (r->columns[c].name && strcmp(r->columns[c].name, name) == 0) {
            const sql_value_t* v = &r->rows[0].cols[c];
            if (!v->is_null && v->type == SQL_COL_STRING)
                return v->val.as_string;
        }
    }
    return NULL;
}

/* --- GET /ping ---------------------------------------------------------- */

static CWS_HANDLER(game_ping_handler) {
    (void)req;
    char body[160];
    int n = snprintf(body, sizeof(body),
                     "{\"service\":\"nfs_server\",\"game\":\"ready\",\"ts\":%lld}",
                     (long long)time(NULL));
    if (n < 0 || (size_t)n >= sizeof(body)) {
        cws_response_send_error(res, 500);
        return;
    }
    send_json(res, body);
}

/* --- GET /session (Bearer) ---------------------------------------------- */

static CWS_HANDLER(game_session_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { cws_response_send_error(res, 401); return; }

    /* Ejemplo de acceso a BD: perfil desde procUsersCons. Si la fila no
     * aparece, se usa el usuario del token (el token ya está validado). */
    const char* nombre = u->usu_nombre ? u->usu_nombre : "";
    const char* correo = u->usu_correo ? u->usu_correo : "";

    sql_result_t* r = game_domain_profile(u->usu_id);
    if (r) {
        const char* db_nombre = result_str(r, "usu_nombre");
        if (db_nombre && *db_nombre) nombre = db_nombre;
        /* usu_correo en cat_usuarios es el hash Streebog: no se devuelve.
         * El correo en claro viene del token (ya validado). */
    }

    char nom_esc[512], cor_esc[768];
    json_escape_to(nom_esc, sizeof(nom_esc), nombre);
    json_escape_to(cor_esc, sizeof(cor_esc), correo);

    char body[1536];
    int n = snprintf(body, sizeof(body),
                     "{\"success\":true,\"error\":0,\"data\":{"
                     "\"usu_id\":%lld,\"usu_nombre\":\"%s\","
                     "\"usu_correo\":\"%s\"}}",
                     (long long)u->usu_id, nom_esc, cor_esc);
    sql_result_free(r);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        cws_response_send_error(res, 500);
        return;
    }
    send_json(res, body);
}

/* --- router ------------------------------------------------------------- */

cws_router_t* game_routes(void) {
    cws_router_t* r = cws_router_new();
    if (!r) return NULL;

    cws_router_add(r, CWS_M_GET, "/ping", game_ping_handler);

    /* Rutas protegidas por Bearer. cws concatena el prefijo del mount con la
     * ruta interna: "/session" + "/" = GET /api/v1/game/session.
     * Para otra ruta protegida, crea otro sub-router con el mismo middleware
     * y móntalo en su prefijo (ver online_routes.c: /friends, /setup).
     */
    cws_router_t* prot = cws_router_new();
    if (prot) {
        cws_router_use(prot, cws_mw_authorization_mobile_verify);
        cws_router_add(prot, CWS_M_GET, "/", game_session_handler);
        cws_router_mount(r, "/session", prot);
    }

    /* Multijugador: /version, /setup, /friends y /sessions/* */
    online_routes_register(r);
    return r;
}

/* --- WebSocket ---------------------------------------------------------- */

/*
 * Punto de registro de eventos WS del juego. Ejemplo:
 *
 *   static void on_game_state(cws_ws_socket_t* s, const char* event,
 *                             const void* data, size_t len, void* ud) {
 *       int64_t usu_id = 0;
 *       const char* nombre = NULL;
 *       ws_v1_socket_identity(s, &usu_id, &nombre);
 *       ...
 *       cws_ws_emit(s, "game.state", json, len_json);
 *   }
 *
 *   ws_v1_on("game.state", on_game_state, NULL);
 */
void game_ws_init(void) {
    online_ws_init();
}
