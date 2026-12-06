#ifndef GAME_ROUTES_H
#define GAME_ROUTES_H

#include "cws/cws.h"

/*
 * Router del módulo de juego. Se monta en /api/v1/game.
 *
 * Endpoints incluidos como plantilla:
 *   GET /ping     -> público, comprueba que el server responde.
 *   GET /session  -> protegido (Bearer), perfil del usuario autenticado.
 *
 * Para agregar endpoints: crea el handler con CWS_HANDLER, añade la ruta con
 * cws_router_add() y, si toca BD, añade la consulta en domain/game_domain.c.
 */
cws_router_t* game_routes(void);

/* Registra los eventos WebSocket del juego. Se llama desde main() después
 * de ws_v1_init(). Agrega aquí los ws_v1_on("game.xxx", ...). */
void game_ws_init(void);

#endif
