# nfs_server

Servidor de videojuegos en C sobre [`cws`](https://github.com/ulisesten/c_web_server),
con la misma base de autenticación (GOST), SQL Server y WebSocket que el resto
del ecosistema. Está pensado como esqueleto: **solo agregas los endpoints del
juego**.

## Estado

- [IMPLEMENTADO][servidor] auth web (cookies) y móvil (Bearer), usuarios
  (`cat_usuarios`), WSS autenticado en `/ws/v1`, CORS, métricas y estáticos.
- [IMPLEMENTADO][servidor] módulo de juego de ejemplo (`/api/v1/game/ping`,
  `/api/v1/game/session`) y hook `ws_v1_on()` para eventos WS.
- [PENDIENTE][servidor] endpoints reales del juego (partidas, inventario,
  rankings, matchmaking, etc.).
- [PENDIENTE][ops] base de datos, TLS/nginx y despliegue del servicio.
- Evidencia: `src/main.c`, `src/ws_api/v1/ws_v1.c`,
  `src/api/v1/routes/game/`, `sql/`.

## Qué incluye

| Parte | Ubicación |
|---|---|
| Configuración `.env` | `core/configuration.c` |
| Tokens GOST + signin | `core/authorization*.c`, `core/jwt*.c` |
| SQL Server (ODBC) | `core/sql_eject.c` |
| Usuarios | `src/api/v1/routes/users/` |
| Auth móvil Bearer | `src/api/v1/routes/mobile/` |
| WebSocket `/ws/v1` | `src/ws_api/v1/` |
| Plantilla del juego | `src/api/v1/routes/game/` |
| SQL de auth | `sql/` |

## Requisitos

- CMake ≥ 3.16, GCC con C11.
- `unixODBC` + **ODBC Driver 17 for SQL Server**.
- `libcurl` y `openssl`.
- SQL Server con la base de auth (o crea una con `sql/README.md`).

`run.sh` instala las dependencias en Debian/Ubuntu o Fedora/RHEL.

## Configuración

```bash
cp .env.example .env
$EDITOR .env
```

Claves importantes:

- `PORT` (default `8090`).
- `DB_*`: conexión a SQL Server.
- `SECRET_KEY` y `X_VECTOR`: **usa los mismos valores que el server de auth**
  si quieres aceptar los mismos tokens.
- `CORS_ORIGINS`: orígenes web permitidos.

## Compilar y ejecutar

```bash
./run.sh --build-only
./build/nfs_server
```

o manualmente:

```bash
cmake -S . -B build
cmake --build build -j
./build/nfs_server
```

Comprueba:

```bash
curl -s http://127.0.0.1:8090/healthz
curl -s http://127.0.0.1:8090/api/v1/game/ping
```

## Endpoints incluidos

| Método | Ruta | Auth | Descripción |
|---|---|---|---|
| GET | `/` | — | identidad del servicio |
| GET | `/healthz` | — | health check |
| GET | `/metrics` | — | métricas de cws |
| POST | `/api/v1/users/signin` | — | login web (cookies) |
| POST | `/api/v1/users/` | — | alta de usuario |
| GET | `/api/v1/users/me` | cookie + CSRF | usuario web |
| POST | `/api/v1/auth/mobile/signin` | — | login móvil (tokens) |
| POST | `/api/v1/auth/mobile/refresh_token` | refresh | nuevo access |
| POST | `/api/v1/auth/mobile/logout` | Bearer | logout global |
| GET | `/api/v1/auth/mobile/me` | Bearer | usuario del token |
| GET | `/api/v1/game/ping` | — | plantilla pública |
| GET | `/api/v1/game/session` | Bearer | perfil desde BD |
| WS | `/ws/v1` | Bearer | salas, ping/echo, eventos |

Contrato de auth: [`AUTH_README.md`](AUTH_README.md).
WebSocket: [`WS_README.md`](WS_README.md).

## Agregar endpoints

### HTTP

1. Abre `src/api/v1/routes/game/game_routes.c`.
2. Crea el handler:

```c
static CWS_HANDLER(game_match_handler) {
    const jwt_user_t* u = authorization_mobile_request_user(req);
    if (!u) { cws_response_send_error(res, 401); return; }
    /* ... validar body, llamar al dominio ... */
    send_json(res, "{\"success\":true,\"error\":0,\"data\":{}}");
}
```

3. Regístralo en el router protegido:

```c
cws_router_add(prot, CWS_M_POST, "/match", game_match_handler);
```

4. Si toca BD, agrega la función en `domain/game_domain.c` siguiendo
   `game_domain_profile()`: `sql_param_t`, `sql_eject_store`, `sql_result_free`.

### WebSocket

En el init de tu módulo:

```c
#include "ws_api/v1/ws_v1.h"

static void on_game_state(cws_ws_socket_t* s, const char* event,
                          const void* data, size_t len, void* ud) {
    /* validar y responder con cws_ws_emit() o cws_ws_to() */
}

void game_ws_init(void) {
    ws_v1_on("game.state", on_game_state, NULL);
}
```

Emisión a un usuario concreto (sala interna `user:<usu_id>`):

```c
ws_v1_emit_to_user(usu_id, "game.invite", json, len);
```

## Compatibilidad con auth

- Misma tabla `cat_usuarios` y mismos `procUsersProc`/`procUsersCons`.
- Misma `SECRET_KEY`/`X_VECTOR` ⇒ los tokens emitidos por auth valen aquí.
- El `usu_id` es interno: no se emite por WSS; en HTTP solo se devuelve el
  propio usuario autenticado.

## Documentación

- [`docs/STRUCTURE.md`](docs/STRUCTURE.md) — mapa de carpetas y flujos.
- [`docs/ADD_ENDPOINT.md`](docs/ADD_ENDPOINT.md) — recetario para agregar
  endpoints (auth, SQL, HTTP y WS).
- [`AUTH_README.md`](AUTH_README.md) — login, refresh y tokens.
- [`WS_README.md`](WS_README.md) — protocolo WebSocket.
- [`sql/README.md`](sql/README.md) — base de datos.
- [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md) — estado.
- [`docs/GAME_MODULE.md`](docs/GAME_MODULE.md) — cómo crecer el módulo.
