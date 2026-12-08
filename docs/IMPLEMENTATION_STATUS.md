# Estado de implementación — nfs_server

Fuente única de verdad. Marcar `[IMPLEMENTADO]`, `[PARCIAL]`, `[CLIENTE]`,
`[PENDIENTE]`, `[BLOQUEADO]` u `[OPS]` en cada cambio.

## Base del servidor

| Área | Estado | Lado | Evidencia / pendiente |
|---|---|---|---|
| Compilación CMake + lib cws/GOST | [IMPLEMENTADO] | Servidor | `CMakeLists.txt`, `third_party/` |
| Configuración `.env` | [IMPLEMENTADO] | Servidor | `core/configuration.c`, `.env.example` |
| SQL Server (ODBC/sql_eject) | [IMPLEMENTADO] | Servidor | `core/sql_eject.c` |
| Auth web (cookies + CSRF) | [IMPLEMENTADO] | Servidor | `core/authorization.c`, `/api/v1/users` |
| Auth móvil (Bearer) | [IMPLEMENTADO] | Servidor | `core/authorization_mobile.c`, `/api/v1/auth/mobile` |
| Alta/consulta de usuarios | [IMPLEMENTADO] | Servidor | `sql/procUsersProc.sql`, `sql/procUsersCons.sql` |
| WSS `/ws/v1` con auth GOST | [IMPLEMENTADO] | Servidor | `src/ws_api/v1/ws_v1.c` |
| Salas, ping/echo, mensajes de sala | [IMPLEMENTADO] | Servidor | `ws_v1.c` |
| Hook de eventos del juego | [IMPLEMENTADO] | Servidor | `ws_v1_on()`, `ws_v1_socket_identity()` |
| Documentación para agentes | [IMPLEMENTADO] | Servidor | `docs/STRUCTURE.md`, `docs/ADD_ENDPOINT.md`, `AGENTS.md` |
| Módulo HTTP de juego (plantilla) | [IMPLEMENTADO] | Servidor | `/api/v1/game/ping`, `/session` |
| Estado/ajustes del cliente | [IMPLEMENTADO] | Servidor | `GET/POST /api/v1/game/setup` |
| Salas 1v1 (crear/listar/unirse) | [IMPLEMENTADO] | Servidor | `src/api/v1/routes/game/online_{routes,domain}.c` |
| Lobby (ready/start/heartbeat/kick/leave) | [IMPLEMENTADO] | Servidor | `POST /api/v1/game/sessions/:id/*` |
| Lockstep + hashes de estado | [IMPLEMENTADO] | Servidor | WS `race.input`, `race.hash`, `race.desync` |
| Lobby de coche/ruta por WSS | [IMPLEMENTADO] | Servidor | WS `lobby.car`, `lobby.track`; `carValid` en `session.state` |
| Start solo con ambos coches | [IMPLEMENTADO] | Servidor | `online_start` exige `carValid` de los dos jugadores |
| Fases de lobby por WSS | [IMPLEMENTADO] | Servidor | WS `lobby.phase` (`route`/`car`) en `session.state` |
| Barrera de simulacion | [IMPLEMENTADO] | Servidor | WS `race.simready` / `race.go` cuando ambos cargaron |
| Amigos y presencia | [IMPLEMENTADO] | Servidor | `GET /api/v1/game/friends` + `ws_v1_user_online` |
| Invitaciones a sala | [IMPLEMENTADO] | Servidor | `POST /api/v1/game/sessions/:id/invite`, WS `game.invite` |
| Matchmaking por ranking | [PENDIENTE] | Servidor | v1 usa lista de salas públicas |
| Ranking / historial persistente | [PENDIENTE] | Servidor | requiere tablas y SP propios |
| TLS / nginx / servicio systemd | [OPS] | Operación | pendiente de desplegar |
| Pruebas E2E con cliente del juego | [PENDIENTE] | Cliente + servidor | falta cliente NFS4 (GOST/C++) |

## Base de datos

| Área | Estado | Lado | Evidencia / pendiente |
|---|---|---|---|
| `cat_usuarios` | [IMPLEMENTADO] | BD | `sql/tables/cat_usuarios.sql` |
| SP de auth | [IMPLEMENTADO] | BD | `sql/procUsersCons.sql`, `sql/procUsersProc.sql` |
| Tablas/SP del juego | [PENDIENTE] | BD | diseñar según el juego |
| Conversaciones (amigos) | [IMPLEMENTADO] | BD | `sql/procChatConversacionesCons.sql` |

## Notas

- Si el server comparte base con auth, **no** apliques
  `sql/tables/cat_usuarios.sql`; usa la tabla existente.
- Los tokens son compatibles solo si `SECRET_KEY` y `X_VECTOR` son idénticos.
- El `usu_id` es interno; no se emite por WSS.
- Las salas 1v1 son **en memoria** (`online_domain.c`): se pierden al
  reiniciar. No usan SQL a propósito para mantener el servidor base intacto.
- El alta de usuario (`POST /api/v1/users/`) espera `usu_ape_paterno` y
  `usu_ape_materno`: el SP los inserta como `NULL` si faltan y la tabla los
  declara `NOT NULL`.
- Flujo online: `GET /game/setup` → `POST /game/sessions` → el otro jugador
  `POST /game/sessions/:id/join` → ambos `ready` → el host `start`. El WS solo
  se suscribe a la sala después del join REST (`session.join`).
