# Instrucciones para agentes — nfs_server

## Mapa rápido (leer antes de tocar código)

| Necesito… | Archivo |
|---|---|
| entender la estructura | `docs/STRUCTURE.md` |
| agregar un endpoint HTTP/WS | `docs/ADD_ENDPOINT.md` |
| montar rutas, middleware, init | `src/main.c` |
| endpoint HTTP del juego | `src/api/v1/routes/game/game_routes.c` |
| SQL/SP del juego | `src/api/v1/routes/game/domain/game_domain.c` + `sql/` |
| auth Bearer / usuario del token | `core/authorization_mobile.h` |
| auth web (cookies) | `core/authorization.h` |
| ejecutar SP en SQL Server | `core/sql_eject.h` |
| eventos WebSocket | `src/ws_api/v1/ws_v1.h` (`ws_v1_on`, `ws_v1_socket_identity`, `ws_v1_emit_to_user`) |
| tablas/SP de auth | `sql/README.md` |

## Para agregar un endpoint

1. Lee `docs/ADD_ENDPOINT.md` (recetario con código).
2. El `usu_id` sale **del token**, nunca del body.
3. SQL solo en `domain/`; usa mutex y `sql_result_free()`.
4. Prueba con `curl` y, si es WS, con el cliente de `WS_README.md`.
5. Actualiza `docs/IMPLEMENTATION_STATUS.md` en el mismo cambio.

Build/prueba rápida:

```bash
cmake -S . -B build && cmake --build build -j
./build/nfs_server
curl -s http://127.0.0.1:8090/healthz
curl -s http://127.0.0.1:8090/api/v1/game/ping
```


## Documentación de estado (obligatoria)

Cada vez que se documente una implementación, un requerimiento o una auditoría:

1. **Marcar el estado real**, sin ambigüedad:
   - `[IMPLEMENTADO]` — existe código/config y evidencia (archivo/commit/test).
   - `[PARCIAL]` — una parte existe; indicar exactamente qué falta.
   - `[CLIENTE]` — requerido en la app; el servidor no lo resuelve.
   - `[PENDIENTE]` — no existe todavía.
   - `[BLOQUEADO]` — depende de una decisión, credencial, acceso o tercero.
   - `[OPS]` — configuración/despliegue, no código de la app.
2. **Separar planos**: servidor (`nfs_server`), cliente del juego,
   fork/lib (GOST/WebRTC), BD y operación. No mezclar “implementado” de un
   plano con otro.
3. **Cada documento de feature debe empezar con un bloque `Estado`:**
   - Implementado (servidor)
   - Implementado (cliente)
   - Pendiente (servidor)
   - Requerido al cliente
   - Bloqueado / decisiones
   - Evidencia (archivo, commit, test)
4. **No declarar “implementado” sin evidencia.** Si no se probó E2E, decirlo.
5. **Si falta algo, listarlo explícitamente** con el plano y el siguiente
   paso; no dejarlo implícito.
6. **Actualizar `docs/IMPLEMENTATION_STATUS.md`** en el mismo commit que el
   cambio. Es la fuente única de verdad.
7. **Los requerimientos no son estado**: un documento de requerimiento puede
   describir lo que se desea; su estado va en el bloque `Estado`.
8. **Seguridad**: no incluir secretos, tokens, claves, SDP ni teléfonos en
   docs, logs o commits.

Usa esta plantilla al crear/actualizar documentación:

```md
## Estado

- [IMPLEMENTADO][servidor] ...
- [IMPLEMENTADO][cliente] ...
- [PARCIAL][servidor] ...; falta ...
- [PENDIENTE][cliente] ...
- [BLOQUEADO][ops] ... (depende de ...)
- Evidencia: `archivo`, commit `...`, test `...`
```

La regla aplica a `docs/`, README, comentarios de API y mensajes de commit.
