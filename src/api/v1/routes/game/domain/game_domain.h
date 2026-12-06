#ifndef GAME_DOMAIN_H
#define GAME_DOMAIN_H

#include <stdint.h>

#include "sql_eject.h"

/*
 * DAO del módulo de juego.
 *
 * Usa la MISMA base y los MISMOS SP de usuarios que auth (por defecto
 * "soda_stream"), para que el server de juego sea compatible con el resto
 * del ecosistema. Agrega aquí las consultas del juego (inventario, partidas,
 * rankings, etc.) siguiendo el patrón de game_domain_profile().
 */

void game_domain_init(void);
void game_domain_shutdown(void);

/* Perfil del usuario autenticado.
 * Ejecuta procUsersCons @tipoConsulta=2.
 * Devuelve filas con usu_id, usu_correo, usu_nombre.
 * Liberar con sql_result_free(). NULL si falla. */
sql_result_t* game_domain_profile(int64_t usu_id);

#endif
