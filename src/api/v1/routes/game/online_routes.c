/*
 * online_routes.c — endpoints y eventos WS del multijugador NFS4.
 *
 * Base: nfs_server (auth móvil Bearer + WSS /ws/v1 con GOST).
 * Estado: salas 1v1 en memoria (online_domain). El cliente usa:
 *   - REST para crear/listar/unirse/ready/start/heartbeat/kick.
 *   - WS  para session.join, race.input, race.hash y net.ping.
 *
 * Reglas del proyecto:
 *   - El usuario sale del token, nunca del body.
 *   - `usu_id` es interno; lo público es `usu_id_public`.
 *   - Formato de respuesta: {"success":true,"error":0,"data":...}.
 */

#define _POSIX_C_SOURCE 200809L

#include "online_routes.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <gost/gost.h>

#include "api/v1/routes/users/domain/users_domain.h"
#include "authorization_mobile.h"
#include "domain/online_domain.h"
#include "jwt.h"
#include "ws_api/v1/ws_v1.h"

#define ONLINE_BODY_MAX 8192
#define ONLINE_JSON_MAX 8192

/* --- JSON helpers ------------------------------------------------------- */

typedef struct json_buf {
    char*  out;
    size_t cap;
    size_t len;
    int    ok;
} json_buf_t;

static void jb_init(json_buf_t* b, char* out, size_t cap) {
    b->out = out;
    b->cap = cap;
    b->len = 0;
    b->ok = 1;
    if (cap) out[0] = '\0';
}

static void jb_printf(json_buf_t* b, const char* fmt, ...) {
    if (!b->ok || b->len >= b->cap) {
        b->ok = 0;
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->out + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= b->cap - b->len) {
        b->ok = 0;
        return;
    }
    b->len += (size_t)n;
}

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

static void jb_q(json_buf_t* b, const char* s) {
    char tmp[768];
    json_escape_to(tmp, sizeof(tmp), s);
    jb_printf(b, "\"%s\"", tmp);
}

static void send_json(cws_response_t* res, const char* body) {
    cws_response_body(res, body, strlen(body), CWS_MT_APPLICATION_JSON);
    cws_response_send(res);
}

static void send_error_json(cws_response_t* res, int status, const char* msg) {
    char body[512];
    char esc[384];
    json_escape_to(esc, sizeof(esc), msg ? msg : "error");
    int n = snprintf(body, sizeof(body),
                     "{\"success\":false,\"error\":1,\"msg\":\"%s\"}", esc);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        cws_response_send_error(res, 500);
        return;
    }
    cws_response_status(res, status);
    cws_response_body(res, body, (size_t)n, CWS_MT_APPLICATION_JSON);
    cws_response_send(res);
}

static const char* status_message(int rc) {
    switch (rc) {
        case ONLINE_ERR_NOTFOUND: return "Sala no encontrada";
        case ONLINE_ERR_FULL:     return "La sala está llena";
        case ONLINE_ERR_FORBIDDEN:return "Sin permisos para esta sala";
        case ONLINE_ERR_STATE:    return "La sala no está en el estado adecuado";
        case ONLINE_ERR_CODE:     return "Código de invitación incorrecto";
        case ONLINE_ERR_INVALID:  return "Datos inválidos";
        default:                  return "Error interno";
    }
}

static int status_for(int rc) {
    switch (rc) {
        case ONLINE_ERR_NOTFOUND: return 404;
        case ONLINE_ERR_FULL:     return 409;
        case ONLINE_ERR_FORBIDDEN:return 403;
        case ONLINE_ERR_STATE:    return 409;
        case ONLINE_ERR_CODE:     return 403;
        case ONLINE_ERR_INVALID:  return 400;
        default:                  return 500;
    }
}

static void send_rc(cws_response_t* res, int rc) {
    if (rc == ONLINE_OK) return;
    send_error_json(res, status_for(rc), status_message(rc));
}

/* --- request helpers ---------------------------------------------------- */

static char* body_dup(const cws_request_t* req) {
    if (!req || !req->body || req->body_len == 0 ||
        req->body_len > ONLINE_BODY_MAX)
        return NULL;
    char* out = (char*)malloc(req->body_len + 1);
    if (!out) return NULL;
    memcpy(out, req->body, req->body_len);
    out[req->body_len] = '\0';
    return out;
}

static char* path_param_dup(const cws_request_t* req, const char* name) {
    if (!req || !name) return NULL;
    size_t nlen = strlen(name);
    for (size_t i = 0; i < req->path_params_count; i++) {
        const cws_query_kv_t* p = &req->path_params[i];
        if (p->key_len == nlen && memcmp(p->key, name, nlen) == 0) {
            char* out = (char*)malloc(p->value_len + 1);
            if (!out) return NULL;
            memcpy(out, p->value, p->value_len);
            out[p->value_len] = '\0';
            return out;
        }
    }
    return NULL;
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

static const char* row_str(const sql_result_t* r, const sql_row_t* row,
                           const char* name) {
    if (!r || !row || !name) return NULL;
    for (size_t c = 0; c < r->ncols && c < row->ncols; c++) {
        if (r->columns[c].name && strcmp(r->columns[c].name, name) == 0) {
            const sql_value_t* v = &row->cols[c];
            if (!v->is_null && v->type == SQL_COL_STRING)
                return v->val.as_string;
        }
    }
    return NULL;
}

static int row_int(const sql_result_t* r, const sql_row_t* row,
                   const char* name, int64_t* out) {
    if (!r || !row || !name || !out) return 0;
    for (size_t c = 0; c < r->ncols && c < row->ncols; c++) {
        if (r->columns[c].name && strcmp(r->columns[c].name, name) == 0) {
            const sql_value_t* v = &row->cols[c];
            if (!v->is_null && v->type == SQL_COL_INT) {
                *out = v->val.as_int;
                return 1;
            }
        }
    }
    return 0;
}

static int ensure_public_id(int64_t usu_id, char* out, size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';

    sql_result_t* r = users_domain_get_public_id(usu_id);
    const char* pid = result_str(r, "usu_id_public");
    if (pid && *pid) {
        snprintf(out, cap, "%s", pid);
        sql_result_free(r);
        return 1;
    }
    sql_result_free(r);

    char* generated = jwt_core_nanoid(ONLINE_PUBLIC_LEN);
    if (!generated) return 0;
    sql_result_t* set = users_domain_set_public_id(usu_id, generated);
    int ok = set != NULL;
    sql_result_free(set);
    if (ok) snprintf(out, cap, "%s", generated);
    free(generated);
    return ok;
}

static void settings_defaults(online_settings_t* s) {
    memset(s, 0, sizeof(*s));
    snprintf(s->mode, sizeof(s->mode), "%s", "single_race");
    snprintf(s->track, sizeof(s->track), "%s", "GER");
    snprintf(s->visibility, sizeof(s->visibility), "%s", "public");
    snprintf(s->name, sizeof(s->name), "%s", "NFS4 1v1");
    s->laps = 2;
    s->ai_opponents = 4;
    s->max_players = 2;
}

static void copy_str(char* dst, size_t cap, const char* src) {
    if (!dst || cap == 0) return;
    if (!src) src = "";
    snprintf(dst, cap, "%s", src);
}

static int parse_settings(const char* body, online_settings_t* s,
                          int require_body) {
    if (!s) return 0;
    settings_defaults(s);
    if (!body || !*body) return require_body ? 0 : 1;

    char* v = NULL;
    int64_t n = 0;

    if (jwt_json_get_string(body, "name", &v) == 0 && v) {
        copy_str(s->name, sizeof(s->name), v);
        free(v);
        v = NULL;
    }
    if (jwt_json_get_string(body, "mode", &v) == 0 && v) {
        if (strcmp(v, "single_race") != 0 && strcmp(v, "hot_pursuit") != 0) {
            free(v);
            return 0;
        }
        copy_str(s->mode, sizeof(s->mode), v);
        free(v);
        v = NULL;
    }
    if (jwt_json_get_string(body, "trackId", &v) == 0 && v) {
        if (strlen(v) == 0 || strlen(v) >= sizeof(s->track)) {
            free(v);
            return 0;
        }
        copy_str(s->track, sizeof(s->track), v);
        free(v);
        v = NULL;
    }
    if (jwt_json_get_string(body, "visibility", &v) == 0 && v) {
        if (strcmp(v, "public") != 0 && strcmp(v, "private") != 0) {
            free(v);
            return 0;
        }
        copy_str(s->visibility, sizeof(s->visibility), v);
        free(v);
        v = NULL;
    }
    if (jwt_json_get_string(body, "password", &v) == 0 && v) {
        copy_str(s->password, sizeof(s->password), v);
        free(v);
        v = NULL;
    }
    if (jwt_json_get_int(body, "laps", &n) == 0) {
        if (n < 1 || n > 8) return 0;
        s->laps = (int)n;
    }
    if (jwt_json_get_int(body, "aiOpponents", &n) == 0) {
        if (n < 0 || n > 5) return 0;
        s->ai_opponents = (int)n;
    }
    if (jwt_json_get_int(body, "maxPlayers", &n) == 0) {
        if (n != 2) return 0;
        s->max_players = 2;
    }
    if (strcmp(s->visibility, "public") == 0)
        s->password[0] = '\0';
    return 1;
}

/* --- session JSON ------------------------------------------------------- */

static int session_json(const online_session_t* s, int include_code,
                        char* out, size_t cap) {
    if (!s || !out || cap == 0) return 0;
    json_buf_t b;
    jb_init(&b, out, cap);

    jb_printf(&b, "{");
    jb_printf(&b, "\"sessionId\":"); jb_q(&b, s->id);
    if (include_code) {
        jb_printf(&b, ",\"joinCode\":"); jb_q(&b, s->join_code);
    }
    jb_printf(&b, ",\"state\":"); jb_q(&b, s->state);
    jb_printf(&b, ",\"phase\":"); jb_q(&b, s->phase);
    jb_printf(&b, ",\"settings\":{");
    jb_printf(&b, "\"name\":"); jb_q(&b, s->settings.name);
    jb_printf(&b, ",\"mode\":"); jb_q(&b, s->settings.mode);
    jb_printf(&b, ",\"trackId\":"); jb_q(&b, s->settings.track);
    jb_printf(&b, ",\"laps\":%d,\"aiOpponents\":%d,\"maxPlayers\":%d",
              s->settings.laps, s->settings.ai_opponents,
              s->settings.max_players);
    jb_printf(&b, ",\"visibility\":"); jb_q(&b, s->settings.visibility);
    jb_printf(&b, "},\"playerCount\":%d,\"players\":[", s->player_count);
    int first = 1;
    for (int i = 0; i < ONLINE_MAX_PLAYERS; i++) {
        const online_player_t* p = &s->players[i];
        if (!p->used) continue;
        if (!first) jb_printf(&b, ",");
        first = 0;
        jb_printf(&b, "{\"publicId\":"); jb_q(&b, p->public_id);
        jb_printf(&b, ",\"displayName\":"); jb_q(&b, p->name);
        jb_printf(&b, ",\"slot\":%d,\"ready\":%d,\"host\":%d,\"online\":%d,"
                  "\"car\":%d,\"carValid\":%d}",
                  p->slot, p->ready, p->usu_id == s->host_usu, p->online,
                  p->car, p->car_valid);
    }
    jb_printf(&b, "],\"race\":{\"seed\":%lld,\"startTick\":%d,\"tickRate\":30,"
                  "\"protocol\":1},\"createdAt\":%lld,\"updatedAt\":%lld}",
              (long long)s->seed, s->start_tick,
              (long long)s->created, (long long)s->updated);
    return b.ok ? 1 : 0;
}

static const char* const k_room_prefix = "game:";

static void session_room(const char* id, char* out, size_t cap) {
    snprintf(out, cap, "%s%s", k_room_prefix, id ? id : "");
}

static void broadcast_session(const online_session_t* s, const char* event,
                              int include_code) {
    if (!s || !s->used || !event) return;
    cws_ws_t* hub = ws_v1_hub();
    if (!hub) return;
    char json[ONLINE_JSON_MAX];
    if (!session_json(s, include_code, json, sizeof(json))) return;
    char room[64];
    session_room(s->id, room, sizeof(room));
    cws_ws_to(hub, room, event, json, strlen(json));
}

static void broadcast_closed(const char* id) {
    if (!id || !*id) return;
    cws_ws_t* hub = ws_v1_hub();
    if (!hub) return;
    char body[256], esc[64];
    json_escape_to(esc, sizeof(esc), id);
    int n = snprintf(body, sizeof(body),
                     "{\"sessionId\":\"%s\",\"state\":\"closed\"}", esc);
    if (n <= 0 || (size_t)n >= sizeof(body)) return;
    char room[64];
    session_room(id, room, sizeof(room));
    cws_ws_to(hub, room, "session.state", body, (size_t)n);
}

static void send_session(cws_response_t* res, int status,
                         const online_session_t* s, int include_code) {
    char json[ONLINE_JSON_MAX], body[ONLINE_JSON_MAX + 64];
    if (!session_json(s, include_code, json, sizeof(json))) {
        send_error_json(res, 500, "No se pudo serializar la sala");
        return;
    }
    int n = snprintf(body, sizeof(body),
                     "{\"success\":true,\"error\":0,\"data\":%s}", json);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        send_error_json(res, 500, "Respuesta demasiado grande");
        return;
    }
    cws_response_status(res, status);
    send_json(res, body);
}

/* --- HTTP handlers ------------------------------------------------------ */

static CWS_HANDLER(version_handler) {
    (void)req;
    const char* body =
        "{\"success\":true,\"error\":0,\"data\":{"
        "\"service\":\"nfs_server\",\"game\":\"nfs4\",\"protocol\":1,"
        "\"domain\":\"nfs.ctburst.click\",\"tickRate\":30,"
        "\"features\":[\"sessions\",\"lobby\",\"lockstep\",\"state_hash\"]}}";
    send_json(res, body);
}

static CWS_HANDLER(setup_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }

    char public_id[ONLINE_PUBLIC_LEN + 1];
    if (!ensure_public_id(u->usu_id, public_id, sizeof(public_id))) {
        send_error_json(res, 500, "No se pudo obtener el id público");
        return;
    }
    char name[ONLINE_NAME_LEN + 1];
    copy_str(name, sizeof(name), u->usu_nombre ? u->usu_nombre : "");

    char body[512], esc_id[64], esc_name[256];
    json_escape_to(esc_id, sizeof(esc_id), public_id);
    json_escape_to(esc_name, sizeof(esc_name), name);
    int n = snprintf(body, sizeof(body),
                     "{\"success\":true,\"error\":0,\"data\":{"
                     "\"usu_id_public\":\"%s\",\"usu_nombre\":\"%s\","
                     "\"ws_path\":\"/ws/v1\",\"api_base\":\"/api/v1\"}}",
                     esc_id, esc_name);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        send_error_json(res, 500, "Respuesta demasiado grande");
        return;
    }
    send_json(res, body);
}

static CWS_HANDLER(sessions_list_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }

    online_session_t list[20];
    int n = online_list(list, 20);
    char body[24576];
    json_buf_t b;
    jb_init(&b, body, sizeof(body));
    jb_printf(&b, "{\"success\":true,\"error\":0,\"data\":{\"sessions\":[");
    int first = 1;
    for (int i = 0; i < n; i++) {
        char one[ONLINE_JSON_MAX];
        if (!session_json(&list[i], 0, one, sizeof(one))) continue;
        if (!first) jb_printf(&b, ",");
        first = 0;
        jb_printf(&b, "%s", one);
    }
    jb_printf(&b, "]}}");
    if (!b.ok) {
        send_error_json(res, 500, "Lista demasiado grande");
        return;
    }
    send_json(res, body);
}

static CWS_HANDLER(sessions_create_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }

    char* body = body_dup(req);
    online_settings_t settings;
    if (!parse_settings(body, &settings, 0)) {
        free(body);
        send_error_json(res, 400, "Ajustes de sala inválidos");
        return;
    }
    char public_id[ONLINE_PUBLIC_LEN + 1];
    if (!ensure_public_id(u->usu_id, public_id, sizeof(public_id))) {
        free(body);
        send_error_json(res, 500, "No se pudo obtener el id público");
        return;
    }

    online_session_t s;
    int rc = online_create(u->usu_id, public_id,
                           u->usu_nombre ? u->usu_nombre : "",
                           &settings, &s);
    free(body);
    if (rc != ONLINE_OK) { send_rc(res, rc); return; }

    send_session(res, 201, &s, 1);
    broadcast_session(&s, "session.state", 1);
}

static CWS_HANDLER(session_get_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    if (!id) { send_error_json(res, 400, "Falta sessionId"); return; }

    online_session_t s;
    int rc = online_get(id, &s);
    if (rc != ONLINE_OK) {
        free(id);
        send_rc(res, rc);
        return;
    }
    int member = online_member(&s, u->usu_id);
    if (strcmp(s.settings.visibility, "private") == 0 && member < 0) {
        free(id);
        send_error_json(res, 403, "Sala privada");
        return;
    }
    send_session(res, 200, &s, member >= 0);
    free(id);
}

static CWS_HANDLER(session_patch_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    char* body = body_dup(req);
    if (!id) { free(body); send_error_json(res, 400, "Falta sessionId"); return; }

    online_settings_t settings;
    if (!parse_settings(body, &settings, 1)) {
        free(id); free(body);
        send_error_json(res, 400, "Ajustes de sala inválidos");
        return;
    }
    online_session_t s;
    int rc = online_patch(id, u->usu_id, &settings, &s);
    free(id); free(body);
    if (rc != ONLINE_OK) { send_rc(res, rc); return; }

    send_session(res, 200, &s, 1);
    broadcast_session(&s, "session.state", 1);
}

static CWS_HANDLER(session_delete_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    if (!id) { send_error_json(res, 400, "Falta sessionId"); return; }

    online_session_t s;
    int rc = online_get(id, &s);
    if (rc == ONLINE_OK) rc = online_delete(id, u->usu_id);
    if (rc == ONLINE_OK) {
        broadcast_closed(id);
        send_json(res, "{\"success\":true,\"error\":0,\"data\":{}}");
    } else {
        send_rc(res, rc);
    }
    free(id);
}

static CWS_HANDLER(session_join_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    char* body = body_dup(req);
    if (!id) { free(body); send_error_json(res, 400, "Falta sessionId"); return; }

    char* code = NULL;
    if (body) jwt_json_get_string(body, "joinCode", &code);
    char public_id[ONLINE_PUBLIC_LEN + 1];
    if (!ensure_public_id(u->usu_id, public_id, sizeof(public_id))) {
        free(id); free(body); free(code);
        send_error_json(res, 500, "No se pudo obtener el id público");
        return;
    }
    online_session_t s;
    int rc = online_join(id, u->usu_id, public_id,
                         u->usu_nombre ? u->usu_nombre : "", code, &s);
    free(id); free(body); free(code);
    if (rc != ONLINE_OK) { send_rc(res, rc); return; }

    send_session(res, 200, &s, 1);
    broadcast_session(&s, "session.state", 1);
}

static CWS_HANDLER(session_leave_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    if (!id) { send_error_json(res, 400, "Falta sessionId"); return; }

    online_session_t s;
    int rc = online_leave(id, u->usu_id, &s);
    if (rc == ONLINE_OK) {
        send_json(res, "{\"success\":true,\"error\":0,\"data\":{}}");
        if (s.used) broadcast_session(&s, "session.state", 1);
        else broadcast_closed(id);
    } else {
        send_rc(res, rc);
    }
    free(id);
}

static CWS_HANDLER(session_ready_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    char* body = body_dup(req);
    if (!id) { free(body); send_error_json(res, 400, "Falta sessionId"); return; }

    int64_t ready = 0;
    if (body) jwt_json_get_int(body, "ready", &ready);
    online_session_t s;
    int rc = online_ready(id, u->usu_id, ready != 0, &s);
    free(id); free(body);
    if (rc != ONLINE_OK) { send_rc(res, rc); return; }

    send_session(res, 200, &s, 1);
    broadcast_session(&s, "session.state", 1);
}

static CWS_HANDLER(session_start_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    if (!id) { send_error_json(res, 400, "Falta sessionId"); return; }

    online_session_t s;
    int rc = online_start(id, u->usu_id, &s);
    free(id);
    if (rc != ONLINE_OK) { send_rc(res, rc); return; }

    send_session(res, 200, &s, 1);
    broadcast_session(&s, "race.start", 1);
    broadcast_session(&s, "session.state", 1);
}

static CWS_HANDLER(session_heartbeat_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    if (!id) { send_error_json(res, 400, "Falta sessionId"); return; }

    online_session_t s;
    int rc = online_heartbeat(id, u->usu_id, &s);
    free(id);
    if (rc != ONLINE_OK) { send_rc(res, rc); return; }
    send_session(res, 200, &s, 1);
}

static CWS_HANDLER(session_kick_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }
    char* id = path_param_dup(req, "id");
    char* body = body_dup(req);
    if (!id) { free(body); send_error_json(res, 400, "Falta sessionId"); return; }

    char* target = NULL;
    if (body) jwt_json_get_string(body, "publicId", &target);
    if (!target || !*target) {
        free(id); free(body);
        send_error_json(res, 400, "Falta publicId");
        return;
    }
    online_session_t s;
    int rc = online_kick(id, u->usu_id, target, &s);
    free(id); free(body); free(target);
    if (rc != ONLINE_OK) { send_rc(res, rc); return; }

    send_session(res, 200, &s, 1);
    broadcast_session(&s, "session.state", 1);
}

/* --- friends / invites ------------------------------------------------- */

static CWS_HANDLER(friends_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }

    /* La lista de amigos se deriva de las conversaciones 1:1 existentes
     * (misma idea que el servidor de mensajería). Si el SP no está aplicado,
     * se cae a la lista de usuarios con id público. */
    sql_result_t* rows = users_domain_conversations(u->usu_id);
    int fromConversations = rows != NULL;
    if (!rows) {
        cws_log_warn("friends: procChatConversacionesCons no disponible; "
                     "usando users_domain_list");
        rows = users_domain_list(u->usu_id);
    }
    if (!rows) {
        send_error_json(res, 500, "No se pudo listar amigos");
        return;
    }

    char body[16384];
    json_buf_t b;
    jb_init(&b, body, sizeof(body));
    jb_printf(&b, "{\"success\":true,\"error\":0,\"data\":{\"friends\":[");
    int first = 1;
    for (size_t i = 0; i < rows->nrows; i++) {
        const sql_row_t* row = &rows->rows[i];
        const char* pid = row_str(rows, row, "usu_id_public");
        const char* name = row_str(rows, row, "usu_nombre");
        int64_t uid = 0;
        if (!pid || !*pid) continue;
        if (!row_int(rows, row, "usu_id", &uid)) continue;
        if (!first) jb_printf(&b, ",");
        first = 0;
        jb_printf(&b, "{\"publicId\":"); jb_q(&b, pid);
        jb_printf(&b, ",\"name\":"); jb_q(&b, name ? name : "");
        jb_printf(&b, ",\"online\":%d", ws_v1_user_online(uid));
        if (fromConversations) {
            int64_t unread = 0;
            if (row_int(rows, row, "unread", &unread))
                jb_printf(&b, ",\"unread\":%lld", (long long)unread);
        }
        jb_printf(&b, "}");
    }
    jb_printf(&b, "]}}");
    sql_result_free(rows);
    if (!b.ok) {
        send_error_json(res, 500, "Lista de amigos demasiado grande");
        return;
    }
    send_json(res, body);
}

static CWS_HANDLER(session_invite_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { send_error_json(res, 401, "No autenticado"); return; }

    char* id = path_param_dup(req, "id");
    char* body = body_dup(req);
    if (!id) { free(body); send_error_json(res, 400, "Falta sessionId"); return; }

    char* target = NULL;
    if (body) jwt_json_get_string(body, "publicId", &target);
    if (!target || !*target) {
        free(id); free(body);
        send_error_json(res, 400, "Falta publicId");
        return;
    }

    online_session_t s;
    int rc = online_get(id, &s);
    if (rc != ONLINE_OK) {
        free(id); free(body); free(target);
        send_rc(res, rc);
        return;
    }
    if (s.host_usu != u->usu_id) {
        free(id); free(body); free(target);
        send_error_json(res, 403, "Solo el host puede invitar");
        return;
    }

    sql_result_t* rows = users_domain_by_public_id(target);
    int64_t target_usu = 0;
    char target_name[ONLINE_NAME_LEN + 1];
    target_name[0] = '\0';
    if (rows && rows->nrows > 0) {
        row_int(rows, &rows->rows[0], "usu_id", &target_usu);
        const char* name = row_str(rows, &rows->rows[0], "usu_nombre");
        if (name) snprintf(target_name, sizeof(target_name), "%s", name);
    }
    sql_result_free(rows);
    if (target_usu <= 0) {
        free(id); free(body); free(target);
        send_error_json(res, 404, "Amigo no encontrado");
        return;
    }

    char public_id[ONLINE_PUBLIC_LEN + 1];
    if (!ensure_public_id(u->usu_id, public_id, sizeof(public_id))) {
        free(id); free(body); free(target);
        send_error_json(res, 500, "No se pudo obtener el id publico");
        return;
    }

    char sess[ONLINE_JSON_MAX];
    if (!session_json(&s, 1, sess, sizeof(sess))) {
        free(id); free(body); free(target);
        send_error_json(res, 500, "No se pudo serializar la sala");
        return;
    }
    char esc_pid[64], esc_name[256], esc_target[64];
    json_escape_to(esc_pid, sizeof(esc_pid), public_id);
    json_escape_to(esc_name, sizeof(esc_name), u->usu_nombre ? u->usu_nombre : "");
    json_escape_to(esc_target, sizeof(esc_target), target);

    char payload[ONLINE_JSON_MAX + 512];
    int n = snprintf(payload, sizeof(payload),
                     "{\"session\":%s,\"from\":{\"publicId\":\"%s\","
                     "\"name\":\"%s\"}}",
                     sess, esc_pid, esc_name);
    int delivered = 0;
    if (n > 0 && (size_t)n < sizeof(payload)) {
        delivered = ws_v1_user_online(target_usu) ? 1 : 0;
        ws_v1_emit_to_user(target_usu, "game.invite", payload, (size_t)n);
    }

    char resp[256];
    int rn = snprintf(resp, sizeof(resp),
                      "{\"success\":true,\"error\":0,\"data\":{"
                      "\"targetPublicId\":\"%s\",\"targetName\":\"%s\","
                      "\"online\":%d}}",
                      esc_target, target_name, delivered);
    free(id); free(body); free(target);
    if (rn < 0 || (size_t)rn >= sizeof(resp)) {
        send_error_json(res, 500, "Respuesta demasiado grande");
        return;
    }
    send_json(res, resp);
}

/* --- method dispatchers (una ruta raíz por método) -------------------- */

static CWS_HANDLER(setup_dispatch) {
    if (req->method == CWS_M_GET || req->method == CWS_M_POST) {
        setup_handler(req, res);
        return;
    }
    cws_response_send_error(res, 405);
}

static CWS_HANDLER(sessions_root_dispatch) {
    if (req->method == CWS_M_GET) {
        sessions_list_handler(req, res);
        return;
    }
    if (req->method == CWS_M_POST) {
        sessions_create_handler(req, res);
        return;
    }
    cws_response_send_error(res, 405);
}

static CWS_HANDLER(session_item_dispatch) {
    if (req->method == CWS_M_GET) {
        session_get_handler(req, res);
        return;
    }
    if (req->method == CWS_M_PATCH) {
        session_patch_handler(req, res);
        return;
    }
    if (req->method == CWS_M_DELETE) {
        session_delete_handler(req, res);
        return;
    }
    cws_response_send_error(res, 405);
}

/* --- WebSocket handlers ------------------------------------------------- */

static void ws_error(cws_ws_socket_t* s, const char* msg) {
    cws_ws_emit(s, "error", msg ? msg : "error", strlen(msg ? msg : "error"));
}

static void ws_session_join(cws_ws_socket_t* s, const char* event,
                            const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    int64_t usu_id = 0;
    if (!ws_v1_socket_identity(s, &usu_id, NULL)) {
        ws_error(s, "no autenticado");
        return;
    }
    char* body = NULL;
    if (data && len > 0 && len <= ONLINE_BODY_MAX) {
        body = (char*)malloc(len + 1);
        if (body) {
            memcpy(body, data, len);
            body[len] = '\0';
        }
    }
    char* id = NULL;
    if (body) jwt_json_get_string(body, "sessionId", &id);
    if (!id || !*id) {
        free(body); free(id);
        ws_error(s, "sessionId requerido");
        return;
    }
    online_session_t sess;
    int rc = online_get(id, &sess);
    if (rc != ONLINE_OK || online_member(&sess, usu_id) < 0) {
        free(body); free(id);
        ws_error(s, "sala no encontrada");
        return;
    }
    if (sess.players[0].usu_id == usu_id) sess.players[0].online = 1;
    if (sess.players[1].usu_id == usu_id) sess.players[1].online = 1;

    char room[64];
    session_room(id, room, sizeof(room));
    cws_ws_join(s, room);

    char json[ONLINE_JSON_MAX];
    if (session_json(&sess, 1, json, sizeof(json)))
        cws_ws_to(ws_v1_hub(), room, "session.state", json, strlen(json));
    free(body);
    free(id);
}

static void ws_race_input(cws_ws_socket_t* s, const char* event,
                          const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    int64_t usu_id = 0;
    if (!ws_v1_socket_identity(s, &usu_id, NULL) || !data || len == 0 ||
        len > 512) {
        ws_error(s, "input inválido");
        return;
    }
    char* body = (char*)malloc(len + 1);
    if (!body) return;
    memcpy(body, data, len);
    body[len] = '\0';
    char* id = NULL;
    jwt_json_get_string(body, "sessionId", &id);
    if (!id || !*id) {
        free(body); free(id);
        ws_error(s, "sessionId requerido");
        return;
    }
    online_session_t sess;
    int rc = online_get(id, &sess);
    if (rc != ONLINE_OK || online_member(&sess, usu_id) < 0 ||
        strcmp(sess.state, "racing") != 0) {
        free(body); free(id);
        ws_error(s, "sala no válida");
        return;
    }
    char room[64];
    session_room(id, room, sizeof(room));
    cws_ws_socket_to(s, room, "race.input", data, len);
    free(body);
    free(id);
}

static void ws_lobby_phase(cws_ws_socket_t* s, const char* event,
                            const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    int64_t usu_id = 0;
    if (!ws_v1_socket_identity(s, &usu_id, NULL) || !data || len == 0 ||
        len > 256) {
        ws_error(s, "fase inválida");
        return;
    }
    char* body = (char*)malloc(len + 1);
    if (!body) return;
    memcpy(body, data, len);
    body[len] = '\0';
    char* id = NULL;
    char* phase = NULL;
    jwt_json_get_string(body, "sessionId", &id);
    jwt_json_get_string(body, "phase", &phase);
    free(body);
    if (!id || !*id || !phase || !*phase) {
        free(id);
        free(phase);
        ws_error(s, "fase inválida");
        return;
    }
    online_session_t sess;
    int rc = online_set_phase(id, usu_id, phase, &sess);
    if (rc != ONLINE_OK) {
        free(id);
        free(phase);
        ws_error(s, "no se pudo cambiar la fase");
        return;
    }
    char room[64];
    session_room(id, room, sizeof(room));
    char json[ONLINE_JSON_MAX];
    if (session_json(&sess, 1, json, sizeof(json)))
        cws_ws_to(ws_v1_hub(), room, "session.state", json, strlen(json));
    free(id);
    free(phase);
}

static void ws_race_simready(cws_ws_socket_t* s, const char* event,
                             const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    int64_t usu_id = 0;
    if (!ws_v1_socket_identity(s, &usu_id, NULL) || !data || len == 0 ||
        len > 256) {
        ws_error(s, "simready inválido");
        return;
    }
    char* body = (char*)malloc(len + 1);
    if (!body) return;
    memcpy(body, data, len);
    body[len] = '\0';
    char* id = NULL;
    jwt_json_get_string(body, "sessionId", &id);
    free(body);
    if (!id || !*id) {
        free(id);
        ws_error(s, "sessionId requerido");
        return;
    }
    int both = 0;
    online_session_t sess;
    int rc = online_sim_ready(id, usu_id, &both, &sess);
    if (rc != ONLINE_OK) {
        free(id);
        ws_error(s, "simready no válido para esta sala");
        return;
    }
    if (both)
        broadcast_session(&sess, "race.go", 1);
    free(id);
}

static void ws_race_state(cws_ws_socket_t* s, const char* event,
                          const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    int64_t usu_id = 0;
    if (!ws_v1_socket_identity(s, &usu_id, NULL) || !data || len == 0 ||
        len > 512) {
        ws_error(s, "estado inválido");
        return;
    }
    char* body = (char*)malloc(len + 1);
    if (!body) return;
    memcpy(body, data, len);
    body[len] = '\0';
    char* id = NULL;
    jwt_json_get_string(body, "sessionId", &id);
    free(body);
    if (!id || !*id) {
        free(id);
        ws_error(s, "sessionId requerido");
        return;
    }
    online_session_t sess;
    int rc = online_get(id, &sess);
    if (rc != ONLINE_OK || online_member(&sess, usu_id) < 0 ||
        strcmp(sess.state, "racing") != 0) {
        free(id);
        ws_error(s, "sala no válida");
        return;
    }
    char room[64];
    session_room(id, room, sizeof(room));
    cws_ws_socket_to(s, room, "race.state", data, len);
    free(id);
}

static void ws_race_hash(cws_ws_socket_t* s, const char* event,
                         const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    int64_t usu_id = 0;
    if (!ws_v1_socket_identity(s, &usu_id, NULL) || !data || len == 0 ||
        len > 512) {
        ws_error(s, "hash inválido");
        return;
    }
    char* body = (char*)malloc(len + 1);
    if (!body) return;
    memcpy(body, data, len);
    body[len] = '\0';

    char* id = NULL;
    int64_t tick = 0, hash = 0;
    jwt_json_get_string(body, "sessionId", &id);
    jwt_json_get_int(body, "tick", &tick);
    jwt_json_get_int(body, "hash", &hash);
    free(body);
    if (!id || !*id) {
        free(id);
        ws_error(s, "sessionId requerido");
        return;
    }
    int desync = 0;
    uint32_t local = 0, remote = 0;
    int64_t out_tick = tick;
    int rc = online_hash(id, usu_id, tick, (uint32_t)hash, &desync,
                         &local, &remote, &out_tick);
    if (rc != ONLINE_OK) {
        free(id);
        ws_error(s, "hash no válido para esta sala");
        return;
    }
    char room[64];
    session_room(id, room, sizeof(room));
    if (desync) {
        char msg[256];
        int n = snprintf(msg, sizeof(msg),
                         "{\"sessionId\":\"%s\",\"tick\":%lld,"
                         "\"local\":%u,\"remote\":%u}", id,
                         (long long)out_tick, local, remote);
        if (n > 0 && (size_t)n < sizeof(msg))
            cws_ws_to(ws_v1_hub(), room, "race.desync", msg, (size_t)n);
    } else {
        cws_ws_socket_to(s, room, "race.hash", data, len);
    }
    free(id);
}

static void ws_lobby_car(cws_ws_socket_t* s, const char* event,
                         const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    int64_t usu_id = 0;
    if (!ws_v1_socket_identity(s, &usu_id, NULL) || !data || len == 0 ||
        len > 512) {
        ws_error(s, "car inválido");
        return;
    }
    char* body = (char*)malloc(len + 1);
    if (!body) return;
    memcpy(body, data, len);
    body[len] = '\0';
    char* id = NULL;
    int64_t car = 0;
    jwt_json_get_string(body, "sessionId", &id);
    jwt_json_get_int(body, "car", &car);
    free(body);
    if (!id || !*id || car < 0 || car > 0xFFFF) {
        free(id);
        ws_error(s, "car inválido");
        return;
    }
    online_session_t sess;
    int rc = online_set_car(id, usu_id, (int)car, &sess);
    if (rc != ONLINE_OK) {
        free(id);
        ws_error(s, "no se pudo guardar el coche");
        return;
    }
    char room[64];
    session_room(id, room, sizeof(room));
    char json[ONLINE_JSON_MAX];
    if (session_json(&sess, 1, json, sizeof(json)))
        cws_ws_to(ws_v1_hub(), room, "session.state", json, strlen(json));
    free(id);
}

static void ws_lobby_track(cws_ws_socket_t* s, const char* event,
                           const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    int64_t usu_id = 0;
    if (!ws_v1_socket_identity(s, &usu_id, NULL) || !data || len == 0 ||
        len > 512) {
        ws_error(s, "ruta inválida");
        return;
    }
    char* body = (char*)malloc(len + 1);
    if (!body) return;
    memcpy(body, data, len);
    body[len] = '\0';
    char* id = NULL;
    char* track = NULL;
    jwt_json_get_string(body, "sessionId", &id);
    jwt_json_get_string(body, "trackId", &track);
    free(body);
    if (!id || !*id || !track || !*track) {
        free(id);
        free(track);
        ws_error(s, "ruta inválida");
        return;
    }
    online_session_t sess;
    int rc = online_set_track(id, usu_id, track, &sess);
    if (rc != ONLINE_OK) {
        free(id);
        free(track);
        ws_error(s, "no se pudo guardar la ruta");
        return;
    }
    char room[64];
    session_room(id, room, sizeof(room));
    char json[ONLINE_JSON_MAX];
    if (session_json(&sess, 1, json, sizeof(json)))
        cws_ws_to(ws_v1_hub(), room, "session.state", json, strlen(json));
    free(id);
    free(track);
}

static void ws_net_ping(cws_ws_socket_t* s, const char* event,
                        const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    cws_ws_emit(s, "net.pong", data ? data : "", len);
}

void online_ws_init(void) {
    ws_v1_on("session.join", ws_session_join, NULL);
    ws_v1_on("race.input", ws_race_input, NULL);
    ws_v1_on("race.state", ws_race_state, NULL);
    ws_v1_on("race.simready", ws_race_simready, NULL);
    ws_v1_on("race.hash", ws_race_hash, NULL);
    ws_v1_on("lobby.car", ws_lobby_car, NULL);
    ws_v1_on("lobby.track", ws_lobby_track, NULL);
    ws_v1_on("lobby.phase", ws_lobby_phase, NULL);
    ws_v1_on("net.ping", ws_net_ping, NULL);
}

/* --- router ------------------------------------------------------------- */

void online_routes_register(cws_router_t* r) {
    if (!r) return;

    cws_router_add(r, CWS_M_GET, "/version", version_handler);

    cws_router_t* setup = cws_router_new();
    if (setup) {
        cws_router_use(setup, cws_mw_authorization_mobile_verify);
        /* CWS_M_UNKNOWN sirve GET y POST; el dispatcher decide. Registrar dos
         * métodos en "/" haría que el último pisara al anterior. */
        cws_router_add(setup, CWS_M_UNKNOWN, "/", setup_dispatch);
        cws_router_mount(r, "/setup", setup);
    }

    cws_router_t* friends = cws_router_new();
    if (friends) {
        cws_router_use(friends, cws_mw_authorization_mobile_verify);
        cws_router_add(friends, CWS_M_GET, "/", friends_handler);
        cws_router_mount(r, "/friends", friends);
    }

    cws_router_t* sessions = cws_router_new();
    if (sessions) {
        cws_router_use(sessions, cws_mw_authorization_mobile_verify);
        cws_router_add(sessions, CWS_M_UNKNOWN, "/", sessions_root_dispatch);
        cws_router_add(sessions, CWS_M_UNKNOWN, "/:id", session_item_dispatch);
        cws_router_add(sessions, CWS_M_POST, "/:id/join", session_join_handler);
        cws_router_add(sessions, CWS_M_POST, "/:id/leave", session_leave_handler);
        cws_router_add(sessions, CWS_M_POST, "/:id/ready", session_ready_handler);
        cws_router_add(sessions, CWS_M_POST, "/:id/start", session_start_handler);
        cws_router_add(sessions, CWS_M_POST, "/:id/heartbeat",
                       session_heartbeat_handler);
        cws_router_add(sessions, CWS_M_POST, "/:id/kick", session_kick_handler);
        cws_router_add(sessions, CWS_M_POST, "/:id/invite", session_invite_handler);
        cws_router_mount(r, "/sessions", sessions);
    }
}
