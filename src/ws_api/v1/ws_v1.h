#ifndef WS_API_V1_WS_V1_H
#define WS_API_V1_WS_V1_H

#include "cws/cws.h"

/*
 * WebSocket API v1 (src/ws_api/v1).
 *
 * Inicializa el hub WebSocket de la lib cws (handshake GOST/Streebog) y monta
 * el endpoint en WS_V1_PATH ("/ws/v1"). Debe llamarse una sola vez, después de
 * cargar el .env y antes de cws_app_run().
 *
 * Devuelve CWS_OK o un error de cws (CWS_ERR_*).
 */
int ws_v1_init(cws_app_t* app);

/* Registra un evento de aplicación (p. ej. "game.state"). Los módulos del
 * juego llaman a esta función desde su propio init. */
int ws_v1_on(const char* event, cws_ws_event_fn cb, void* ud);

/* Identidad autenticada del socket (la guarda ws_upgrade).
 * Devuelve 1 y llena usu_id/nombre; 0 si el socket no está autenticado. */
int ws_v1_socket_identity(cws_ws_socket_t* s, int64_t* usu_id,
                          const char** nombre);

/* Hub WebSocket inicializado (NULL si ws_v1_init no se llamó o falló). */
cws_ws_t* ws_v1_hub(void);

/* Ruta del endpoint ("/ws/v1"). */
const char* ws_v1_path(void);

/*
 * Emite un evento a todos los sockets del usuario (sala interna
 * user:<usu_id>). No expone usu_id en el payload; el llamador arma el JSON.
 *
 * \return CWS_OK o error de cws (CWS_ERR_INVALID si no hay hub).
 */
int ws_v1_emit_to_user(int64_t usu_id, const char* event,
                       const void* payload, size_t len);

/* 1 si el usuario tiene al menos un socket WS activo. */
int ws_v1_user_online(int64_t usu_id);

#endif
