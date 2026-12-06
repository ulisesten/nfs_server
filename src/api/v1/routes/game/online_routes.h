#ifndef ONLINE_ROUTES_H
#define ONLINE_ROUTES_H

#include "cws/cws.h"

/* Registra los endpoints /api/v1/game (version, setup, sessions). */
void online_routes_register(cws_router_t* router);

/* Registra los eventos WS del juego (session.join, race.input, race.hash). */
void online_ws_init(void);

#endif
