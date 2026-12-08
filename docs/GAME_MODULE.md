# Módulo de juego — ejemplo concreto

> Guía general y reglas: [`ADD_ENDPOINT.md`](ADD_ENDPOINT.md).
> Mapa de archivos: [`STRUCTURE.md`](STRUCTURE.md).

El servidor ya trae auth, DB y WSS. Aquí solo se agrega la lógica del juego.

## Estado

- [IMPLEMENTADO][servidor] router `/api/v1/game`, `game_domain` y hook WS.
- [PENDIENTE][servidor] endpoints y tablas reales del juego.
- [PENDIENTE][cliente] consumo de esos endpoints.

## 1. Endpoint HTTP con BD

### 1.1 SP

Crea el SP en SQL Server. Patrón del ecosistema:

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

### 1.2 Dominio

En `src/api/v1/routes/game/domain/game_domain.c` agrega la función siguiendo
`game_domain_profile()`:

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

### 1.3 Ruta

En `game_routes.c`:

```c
static CWS_HANDLER(game_matches_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { cws_response_send_error(res, 401); return; }

    sql_result_t* r = game_domain_matches(u->usu_id);
    /* armar JSON con r->columns/r->rows */
    sql_result_free(r);
    send_json(res, "{\"success\":true,\"error\":0,\"data\":[]}");
}
```

Regístrala como sub-router protegido (cws concatena prefijo + ruta interna):

```c
cws_router_t* matches = cws_router_new();
if (matches) {
    cws_router_use(matches, cws_mw_authorization_mobile_verify);
    cws_router_add(matches, CWS_M_GET, "/", game_matches_handler);
    cws_router_mount(r, "/matches", matches);
}
```

Ruta final: `GET /api/v1/game/matches`.

## 2. Evento WebSocket

```c
#include "ws_api/v1/ws_v1.h"

static void on_game_state(cws_ws_socket_t* s, const char* event,
                          const void* data, size_t len, void* ud) {
    (void)event; (void)ud;
    /* data/len traen el payload crudo; valida tamaño y JSON */
    char out[256];
    int n = snprintf(out, sizeof(out), "{\"ok\":true}");
    cws_ws_emit(s, "game.state", out, (size_t)n);
}

void game_ws_init(void) {
    ws_v1_on("game.state", on_game_state, NULL);
}
```

Para emitir a un usuario concreto:

```c
ws_v1_emit_to_user(usu_id, "game.match_start", json, len);
```

## 3. Lista de amigos / contactos

Ya está implementada en `src/api/v1/routes/game/online_routes.c`
(`friends_handler`).

**Endpoint**

```http
GET /api/v1/game/friends
Authorization: Bearer <access_token>
```

**Flujo**

1. `GET|POST /api/v1/game/setup` — asegura el `usu_id_public` propio.
2. `GET /api/v1/game/friends` — lista de contactos.

**Respuesta**

```json
{
  "success": true,
  "error": 0,
  "data": {
    "friends": [
      {"publicId": "Ny5IiLev59ia", "name": "ChatA", "online": 0, "unread": 2},
      {"publicId": "kXjl36K9cgtn", "name": "Ulises", "online": 1, "unread": 1}
    ]
  }
}
```

- `publicId` = `cat_usuarios.usu_id_public` (12 chars). Es el id que se usa
  para invitar/crear salas; **no** se expone `usu_id`.
- `online` = `ws_v1_user_online(usu_id)`.
- `unread` = mensajes sin leer de esa conversación (solo si se pudo usar el SP
  de conversaciones).

**Origen de los datos**

- `users_domain_conversations()` → `procChatConversacionesCons`
  (`sql/procChatConversacionesCons.sql`), derivado de `opr_chat_mensajes`:
  una fila por conversación, ordenada por último mensaje.
- Si el SP no está aplicado, cae a `users_domain_list()` (todos los usuarios
  con `usu_id_public`) y deja un warning en el log. En ese modo no hay
  `unread` y la lista **no** es realmente de contactos.
- Sin conversaciones, la lista sale vacía. No hay tabla de contactos aparte;
  para solicitudes de amistad/bloqueo hay que crear tablas y endpoints.

**SQL requerido**

```bash
sqlcmd -S <server> -d <base> -i sql/procChatConversacionesCons.sql
```

## 4. Reglas

- El usuario sale **siempre** del token, nunca del payload.
- No exponer `usu_id` de otros usuarios; usa ids públicos del juego.
- Validar tamaños (`WS_V1_MAX_TEXT` = 4096 bytes) y JSON.
- No loggear tokens, contraseñas ni datos personales.
- Si agregas una clave de `.env`, genera su hash con
  `./scripts/gen_env_hashes.sh CLAVE` y pégala en `core/configuration.c`.
- Actualiza `docs/IMPLEMENTATION_STATUS.md` en el mismo cambio.
