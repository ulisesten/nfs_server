# Agregar endpoints — recetario para agentes

Guía canónica para añadir HTTP, WebSocket, autenticación y base de datos.
Mapa de archivos: [`STRUCTURE.md`](STRUCTURE.md).

## 0. Reglas que no se negocian

1. **El usuario sale del token**, nunca de `usu_id`/`user_id` del body.
2. No exponer `usu_id` de otros usuarios ni datos internos.
3. El router **no** ejecuta SQL: eso va en `domain/`.
4. Siempre `sql_result_free()` del resultado.
5. No loggear tokens, contraseñas, hashes ni datos personales.
6. Actualizar `docs/IMPLEMENTATION_STATUS.md` en el mismo cambio.
7. Los textos de `req->body` y los accesores **no están NUL-terminados**:
   copia a un buffer propio antes de usar `strlen`/`strcmp`.

## 1. Endpoint HTTP público

En `src/api/v1/routes/game/game_routes.c` (el helper `send_json` ya existe):

```c
static void send_json(cws_response_t* res, const char* body) {
    cws_response_body(res, body, strlen(body), CWS_MT_APPLICATION_JSON);
    cws_response_send(res);
}

static CWS_HANDLER(game_ping_handler) {
    (void)req;
    char body[128];
    int n = snprintf(body, sizeof(body),
                     "{\"success\":true,\"error\":0,\"data\":{\"ok\":true}}");
    if (n < 0 || (size_t)n >= sizeof(body)) {
        cws_response_send_error(res, 500);
        return;
    }
    send_json(res, body);
}
```

Regístralo en `game_routes()`:

```c
cws_router_add(r, CWS_M_GET, "/ping", game_ping_handler);
```

Ruta final: `GET /api/v1/game/ping`.

## 2. Endpoint HTTP protegido (Bearer móvil)

Patrón: sub-router con middleware, y el handler lee el usuario del request.

```c
static CWS_HANDLER(game_profile_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { cws_response_send_error(res, 401); return; }

    char body[512];
    int n = snprintf(body, sizeof(body),
                     "{\"success\":true,\"error\":0,\"data\":{"
                     "\"usu_id\":%lld,\"usu_nombre\":\"%s\"}}",
                     (long long)u->usu_id,
                     u->usu_nombre ? u->usu_nombre : "");
    if (n < 0 || (size_t)n >= sizeof(body)) {
        cws_response_send_error(res, 500);
        return;
    }
    send_json(res, body);
}
```

En el router:

```c
/* cws concatena el prefijo del mount + la ruta interna. */
cws_router_t* prot = cws_router_new();
if (prot) {
    cws_router_use(prot, cws_mw_authorization_mobile_verify);
    cws_router_add(prot, CWS_M_GET, "/", game_profile_handler);
    cws_router_mount(r, "/profile", prot);
}
```

Ruta final: `GET /api/v1/game/profile`.

Para varias rutas protegidas usa **un sub-router por prefijo**. cws no
matchea un sub-router montado en `/` (el nodo raíz no se recorre):

```c
static int mount_bearer(cws_router_t* r, const char* path,
                        cws_method_t method, cws_handler_t handler) {
    cws_router_t* sub = cws_router_new();
    if (!sub) return CWS_ERR_NOMEM;
    cws_router_use(sub, cws_mw_authorization_mobile_verify);
    cws_router_add(sub, method, "/", handler);
    return cws_router_mount(r, path, sub);
}

mount_bearer(r, "/profile", CWS_M_GET,  game_profile_handler);
mount_bearer(r, "/match",   CWS_M_POST, game_match_handler);
```

Rutas finales: `/api/v1/game/profile` y `/api/v1/game/match`.

Alternativa con prefijo común: monta un sub-router en `/private` con rutas
`/profile` y `/match` → `/api/v1/game/private/profile`, etc.

Header que envía el cliente:

```http
Authorization: Bearer <access_token>
```

Respuestas: `401` si falta/expira el token.

### Leer body JSON

`req->body` no termina en `\0`. Patrón seguro:

```c
char* body = NULL;
if (req->body && req->body_len > 0 && req->body_len <= 8192) {
    body = malloc(req->body_len + 1);
    if (body) {
        memcpy(body, req->body, req->body_len);
        body[req->body_len] = '\0';
    }
}
char* valor = NULL;
if (body) jwt_json_get_string(body, "campo", &valor);
free(valor);
free(body);
```

## 3. Endpoint protegido web (cookies)

Solo si el juego tiene panel web. Usa el canal web existente:

```c
cws_router_use(prot, cws_mw_authorization_verify);
const jwt_user_t* u = authorization_request_user(req);
```

Requiere `access_token` (cookie), `x-csrf-token` y validación de IP. Para apps
móviles/juego usa **Bearer**, no cookies.

## 4. Endpoint con base de datos

### 4.1 SP (SQL Server)

Convención del ecosistema: `tipoConsulta`/`tipoProceso` + `success/error/msg`.

```sql
CREATE OR ALTER PROCEDURE dbo.procGameMatchCons
    @tipoConsulta SMALLINT,
    @usu_id       INT = NULL
AS
BEGIN
    SET NOCOUNT ON;

    IF @tipoConsulta = 1
    BEGIN
        SELECT match_id, estado, creado
          FROM dbo.opr_game_matches
         WHERE usu_id = @usu_id;
        RETURN;
    END

    SELECT success = 'false', error = 1, msg = 'tipoConsulta inválido';
END
GO
```

Guárdalo en `sql/procGameMatchCons.sql` y actualiza `sql/README.md` si es base
nueva.

### 4.2 Dominio (C)

En `src/api/v1/routes/game/domain/game_domain.c`:

```c
sql_result_t* game_domain_matches(int64_t usu_id) {
    if (!g_sql) return NULL;

    sql_param_t p[2];
    size_t n = 0;
    p[n++] = (sql_param_t){ "tipoConsulta", SQL_PT_INT, { .as_int = 1 } };
    p[n++] = (sql_param_t){ "usu_id", SQL_PT_INT, { .as_int = usu_id } };

    sql_result_t* out = calloc(1, sizeof(*out));
    if (!out) return NULL;

    pthread_mutex_lock(&g_lock);
    int rc = sql_eject_store(g_sql, "procGameMatchCons", GAME_DB, p, n, out);
    pthread_mutex_unlock(&g_lock);

    if (rc != CWS_OK) { sql_result_free(out); return NULL; }
    return out;
}
```

Reglas del dominio:

- Un `sql_eject_t` por dominio y un `pthread_mutex_t` que lo protege.
- Nombres de parámetros **sin `@`**.
- Parámetros que no envíes se rellenan con `0`, `''` o `NULL`.
- Declara la función en `game_domain.h`.

### 4.3 Ruta que usa el dominio

```c
static CWS_HANDLER(game_matches_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { cws_response_send_error(res, 401); return; }

    sql_result_t* r = game_domain_matches(u->usu_id);
    if (!r) { cws_response_send_error(res, 500); return; }

    /* r->nrows, r->ncols, r->columns[c].name, r->rows[i].cols[c] */
    char body[4096];
    size_t o = 0;
    o += (size_t)snprintf(body + o, sizeof(body) - o,
                          "{\"success\":true,\"error\":0,\"data\":[");
    for (size_t i = 0; i < r->nrows; i++) {
        /* leer columnas con un helper como result_str() */
    }
    snprintf(body + o, sizeof(body) - o, "]}");
    sql_result_free(r);
    send_json(res, body);
}
```

### 4.4 Leer `sql_result_t`

```c
typedef struct sql_result {
    size_t        ncols;
    sql_column_t* columns;   /* columns[c].name */
    size_t        nrows;
    sql_row_t*    rows;      /* rows[r].cols[c] */
} sql_result_t;

/* valor: rows[r].cols[c]
 *   .is_null
 *   .type   SQL_COL_INT | SQL_COL_STRING | SQL_COL_DECIMAL | SQL_COL_DATETIME
 *   .val.as_int / .as_string / .as_decimal / .as_datetime
 */
```

No guardes el puntero de `as_string` después de `sql_result_free()`.

### 4.5 Agregar un SP nuevo

1. Crea `sql/procXxx.sql`.
2. Aplícalo con un login DDL:
   ```bash
   sqlcmd -S <server> -d <base> -i sql/procXxx.sql
   ```
3. Agrega la función al dominio.
4. Actualiza `docs/IMPLEMENTATION_STATUS.md`.

## 5. Módulo nuevo (si `game/` se queda corto)

Estructura recomendada:

```text
src/api/v1/routes/mygame/
├── mygame_routes.c
├── mygame_routes.h
└── domain/
    ├── mygame_domain.c
    └── mygame_domain.h
```

`mygame_routes.h`:

```c
#ifndef MYGAME_ROUTES_H
#define MYGAME_ROUTES_H
#include "cws/cws.h"
cws_router_t* mygame_routes(void);
#endif
```

En `src/main.c`:

```c
#include "api/v1/routes/mygame/mygame_routes.h"
#include "api/v1/routes/mygame/domain/mygame_domain.h"

mygame_domain_init();
cws_app_mount(g_app, "/api/v1/mygame", mygame_routes());

/* al final */
mygame_domain_shutdown();
```

CMake usa `file(GLOB_RECURSE src/*.c core/*.c)`: no hay que editar
`CMakeLists.txt` al agregar `.c`.

## 6. Evento WebSocket

### 6.1 Handler

```c
#include "ws_api/v1/ws_v1.h"

static void on_game_state(cws_ws_socket_t* s, const char* event,
                          const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    if (!data || len == 0 || len > 4096) {
        cws_ws_emit(s, "error", "payload inválido", 16);
        return;
    }

    char out[256];
    int n = snprintf(out, sizeof(out), "{\"ok\":true}");
    if (n > 0 && (size_t)n < sizeof(out))
        cws_ws_emit(s, "game.state", out, (size_t)n);
}
```

### 6.2 Registro

`game_ws_init()` ya está cableado en `main()` después de `ws_v1_init()`.
Solo agrega tus registros dentro de esa función, en
`src/api/v1/routes/game/game_routes.c`:

```c
void game_ws_init(void) {
    ws_v1_on("game.state", on_game_state, NULL);
}
```

### 6.3 Emitir

```c
/* a un socket */
cws_ws_emit(s, "game.event", json, len);

/* a una sala (todos, incluido el emisor) */
cws_ws_to(ws_v1_hub(), "game:42", "game.event", json, len);

/* a una sala excluyendo al emisor */
cws_ws_socket_to(s, "game:42", "game.event", json, len);

/* a todos los sockets del usuario */
ws_v1_emit_to_user(usu_id, "game.invite", json, len);
```

### 6.4 Identidad del socket

`ws_v1.c` guarda la identidad autenticada. Los handlers del juego la leen con:

```c
int64_t usu_id = 0;
const char* nombre = NULL;
if (!ws_v1_socket_identity(s, &usu_id, &nombre)) {
    cws_ws_emit(s, "error", "no autenticado", 14);
    return;
}
/* usu_id es interno: úsalo server-side, no lo emitas.
 * `nombre` es propiedad de la identidad: no lo liberes. */
```

Los eventos base (`lobby`, `message`, `join`, `leave`) ya existen; no los
reimplementes.

## 7. Referencia de auth

| Endpoint | Método | Auth | Body / header |
|---|---|---|---|
| `/api/v1/auth/mobile/signin` | POST | — | `{"usu_correo","usu_contrasena"}` |
| `/api/v1/auth/mobile/refresh_token` | POST | refresh | `X-Refresh-Token` |
| `/api/v1/auth/mobile/logout` | POST | Bearer | — |
| `/api/v1/auth/mobile/me` | GET | Bearer | — |
| `/api/v1/users/signin` | POST | — | cookies web |
| `/api/v1/users/` | POST | — | alta web |
| `/api/v1/users/me` | GET | cookie+CSRF | — |

- Access: `ACCESS_TOKEN_EXPIRATION_MINUTES` (5 min).
- Refresh: `REFRESH_TOKEN_EXPIRATION_DAYS`.
- Logout global rota `usu_salt` e invalida todos los tokens.
- Tokens opacos GOST: no los parsees en el cliente.

## 8. Referencia de base de datos

`cat_usuarios` (auth):

| Columna | Nota |
|---|---|
| `usu_id` | interno, identity |
| `usu_nombre` | nombre visible |
| `usu_correo` | **hash Streebog** del correo |
| `usu_contrasena` | hash de contraseña (KDF + pepper) |
| `usu_salt` | salt de sesión (rotación en logout) |
| `usu_id_public` | id público de 12 (opcional) |
| `fecha_alta/mod`, `usuario_alta/mod` | auditoría |

SP:

- `procUsersCons @tipoConsulta=1` → login por correo hasheado.
- `procUsersCons @tipoConsulta=2` → perfil por `usu_id`.
- `procUsersProc @tipoRegistro=1` → alta.
- `procUsersProc @tipoRegistro=2` → logout (rota salt).
- `procUsersProc @tipoRegistro=3` → asigna id público.

Base hardcodeada:

- `core/authorization.h` → `AUTH_DB`.
- `core/authorization_mobile.h` → `AUTH_MOBILE_DB`.
- `src/api/v1/routes/game/domain/game_domain.c` → `GAME_DB`.

Si usas otra base, cambia las tres.

## 9. Probar

```bash
# build
cmake -S . -B build && cmake --build build -j
./build/nfs_server

# salud
curl -s http://127.0.0.1:8090/healthz
curl -s http://127.0.0.1:8090/api/v1/game/ping

# login móvil
TOK=$(curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"usu_correo":"user@test.local","usu_contrasena":"..."}' \
  http://127.0.0.1:8090/api/v1/auth/mobile/signin \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')

curl -s -H "Authorization: Bearer $TOK" \
  http://127.0.0.1:8090/api/v1/game/session
```

WebSocket: usa el cliente Python de [`../WS_README.md`](../WS_README.md)
(handshake GOST). El navegador estándar **no** conecta.

## 10. Checklist antes de terminar

- [ ] El `usu_id` sale del token, no del body.
- [ ] Ruta protegida con el middleware correcto (Bearer o cookie).
- [ ] SQL solo en `domain/`, con mutex y `sql_result_free`.
- [ ] Sin secretos/tokens en logs ni respuestas.
- [ ] Tamaños validados (body ≤ 8192, WS ≤ 4096).
- [ ] Códigos: 400 datos inválidos, 401 sin token, 404 no existe, 500 fallo.
- [ ] Probado con `curl` y, si aplica, con el cliente WS.
- [ ] `docs/IMPLEMENTATION_STATUS.md` actualizado.
