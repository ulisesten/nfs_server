# Estructura y flujos — nfs_server

Mapa rápido para ubicar dónde va cada cosa. Para el paso a paso de un endpoint
nuevo, ver [`ADD_ENDPOINT.md`](ADD_ENDPOINT.md).

## Árbol

```text
nfs_server/
├── CMakeLists.txt              # target nfs_server (GLOB de src/ y core/)
├── .env.example                # plantilla de configuración
├── core/                       # infraestructura reutilizable
│   ├── configuration.{c,h}     # carga .env + cfg_getenv() por hash
│   ├── authorization.{c,h}     # auth web (cookies + CSRF + IP)
│   ├── authorization_mobile.*  # auth móvil (Bearer)
│   ├── jwt*.{c,h}              # tokens GOST (access/refresh/csrf)
│   ├── password.{c,h}          # hash/verify de contraseñas
│   └── sql_eject.{c,h}         # ejecutor de SP en SQL Server (ODBC)
├── src/
│   ├── main.c                  # wiring: init, middleware, mount, run
│   ├── api/v1/routes/
│   │   ├── mobile/             # /api/v1/auth/mobile
│   │   ├── users/              # /api/v1/users
│   │   │   └── domain/         # DAO de usuarios (SP)
│   │   └── game/               # ← módulo del juego
│   │       ├── game_routes.c   # handlers HTTP + router
│   │       ├── online_routes.c # /api/v1/game/setup y /sessions/* (+ WS)
│   │       └── domain/         # DAO del juego (SP) y salas 1v1 en memoria
│   │           └── online_domain.c  # salas 1v1 (efímeras, sin SQL)
│   └── ws_api/v1/
│       ├── ws_v1.c             # endpoint /ws/v1, auth, salas, eventos base
│       └── ws_v1.h             # ws_v1_on(), emit_to_user(), online()
├── sql/
│   ├── tables/cat_usuarios.sql # DDL base de auth
│   ├── procUsersCons.sql       # SP de consulta
│   ├── procUsersProc.sql       # SP de alta/logout
│   └── migrations/
├── scripts/
│   ├── gen_env_hashes.sh       # genera los case de cfg_getenv()
│   └── hashgen.c
├── docs/                       # esta documentación
└── third_party/                # cws + c_gost_encryption (vendorizados)
```

## Capas y responsabilidades

| Capa | Archivo | Hace | NO hace |
|---|---|---|---|
| Wiring | `src/main.c` | init de auth/DAOs, middleware, mounts, `cws_app_run` | lógica de negocio |
| Router HTTP | `.../routes/*_routes.c` | valida request, auth, arma JSON | SQL directo |
| Dominio | `.../domain/*_domain.c` | SP + `sql_eject`, mapea filas | HTTP/JSON |
| Auth | `core/authorization*.c` | valida tokens y deja `jwt_user_t` en el request | permisos de juego |
| DB | `core/sql_eject.c` | ejecuta SP, devuelve `sql_result_t` | reglas de negocio |
| WSS | `src/ws_api/v1/ws_v1.c` | upgrade, salas, eventos base | lógica del juego |
| SQL | `sql/*.sql` | tablas y SP | código C |

## Flujo de una petición HTTP

```text
cliente
  → cws (HTTP)
  → cws_mw_logger
  → cws_mw_cors
  → router (/api/v1/game)
  → [middleware auth si la ruta es protegida]
  → handler (CWS_HANDLER)
  → domain (opcional)
  → sql_eject_store → SP SQL Server
  → sql_result_t
  → JSON + cws_response_send
```

Regla: el handler **nunca** confía en un `usu_id` del body; lo saca del token
con `authorization_mobile_request_user(req)` (Bearer) o
`authorization_request_user(req)` (cookie web).

## Flujo de autenticación

```text
POST /api/v1/auth/mobile/signin
  → authorization_mobile_signin
  → procUsersCons @tipoConsulta=1 @usu_correo=<hash Streebog>
  → verify password (argon/KDF + pepper)
  → emite access_token + refresh_token (GOST, session_type móvil)

request protegida
  → cws_mw_authorization_mobile_verify
  → verifica firma + exp + session_type + salt contra el DAO
  → req->__user = jwt_user_t
  → authorization_mobile_request_user(req)
```

- `cat_usuarios.usu_correo` guarda el **hash** del correo, no el correo.
- El correo en claro vive en el token (`u->usu_correo`) durante la sesión.
- `usu_id` es interno: no se emite por WSS y solo se devuelve al propio
  usuario autenticado.

## Flujo de base de datos

```text
game_domain_init()
  → configuration_new() + sql_eject_new(cfg)

handler
  → game_domain_xxx()
  → pthread_mutex_lock (sql_eject no es thread-safe)
  → sql_eject_store(g_sql, "procXxx", "soda_stream", params, n, &out)
  → sql_result_t { ncols, columns[], nrows, rows[] }
  → leer columnas por nombre
  → sql_result_free(&out)
```

- Cada dominio abre su propio `sql_eject_t` y su propio mutex.
- `sql_eject_store` rellena parámetros faltantes con defaults por tipo (0, NULL, 1900-01-01).
- Los nombres de parámetros se pasan **sin `@`** (`"usu_id"`, `"tipoConsulta"`).
- La base está fijada en `AUTH_DB`, `AUTH_MOBILE_DB` y `GAME_DB`.

## Flujo WebSocket

```text
GET /ws/v1  (Upgrade + Authorization: Bearer)
  → ws_upgrade: valida token, crea ws_identity_t {usu_id, nombre}
  → ws_open: join "lobby" + "user:<usu_id>", emite "welcome"
  → evento (texto "evento\npayload")
  → handler registrado con cws_ws_on() o ws_v1_on()
  → cws_ws_emit(s, ...) / cws_ws_to(hub, room, ...)
  → ws_close: libera identidad
```

Eventos base: `ping`, `echo`, `join`, `leave`, `message`, `whoami`, `stats`.
Los del juego se registran con `ws_v1_on("game.xxx", handler, NULL)`.

## Dónde tocar para…

| Quiero… | Ir a |
|---|---|
| agregar endpoint HTTP | `src/api/v1/routes/game/game_routes.c` |
| consultar/guardar en BD | `src/api/v1/routes/game/domain/game_domain.c` + `sql/` |
| proteger una ruta con Bearer | sub-router con `cws_mw_authorization_mobile_verify` |
| proteger con cookie web | sub-router con `cws_mw_authorization_verify` |
| agregar evento WS | `ws_v1_on()` desde el init del módulo |
| lista de amigos/presencia | `online_routes.c` (`friends_handler`) |
| salas 1v1 / lobby | `online_routes.c` + `online_domain.c` |
| emitir a un usuario | `ws_v1_emit_to_user(usu_id, ...)` |
| agregar una variable `.env` | `scripts/gen_env_hashes.sh CLAVE` + `core/configuration.c` |
| montar un módulo nuevo | `src/main.c` (`cws_app_mount`) |
| tablas/SP nuevos | `sql/` y actualizar `sql/README.md` |

## Arranque

```text
main()
  → configuration_new()            # carga .env
  → authorization_init()
  → authorization_mobile_init()
  → users_domain_init()
  → game_domain_init()
  → middleware + rutas
  → ws_v1_init()
  → cws_app_run()
  → shutdown de dominios
```

Si agregas un dominio nuevo, agrega su `init/shutdown` aquí.
