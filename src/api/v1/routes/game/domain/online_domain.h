#ifndef ONLINE_DOMAIN_H
#define ONLINE_DOMAIN_H

#include <stdint.h>

/*
 * Dominio online de NFS4 (salas 1v1).
 *
 * Estado en memoria, protegido por un mutex. No toca SQL: las salas son
 * efímeras y se pierden al reiniciar el servidor. La identidad pública es
 * `usu_id_public` (12 chars); `usu_id` es interno y nunca sale en JSON/WS.
 */

#define ONLINE_MAX_SESSIONS 128
#define ONLINE_MAX_PLAYERS  2
#define ONLINE_ID_LEN       16
#define ONLINE_PUBLIC_LEN   12
#define ONLINE_NAME_LEN     64
#define ONLINE_CODE_LEN     4

typedef struct online_settings {
    char mode[20];        /* single_race | hot_pursuit */
    char track[8];        /* GER, ENG, ... */
    char visibility[10];  /* public | private */
    char password[33];    /* solo private */
    char name[41];        /* nombre de la sala */
    int laps;
    int ai_opponents;
    int max_players;      /* siempre 2 */
} online_settings_t;

typedef struct online_player {
    int used;
    int64_t usu_id;                  /* interno */
    char public_id[ONLINE_PUBLIC_LEN + 1];
    char name[ONLINE_NAME_LEN + 1];
    int ready;
    int online;
    int slot;
    int car;
    int car_valid;
} online_player_t;

typedef struct online_session {
    int used;
    char id[ONLINE_ID_LEN + 1];
    char join_code[ONLINE_CODE_LEN + 1];
    int64_t host_usu;
    online_settings_t settings;
    char state[12];                  /* lobby | countdown | racing | results */
    char phase[12];                  /* route | car (fase del lobby) */
    int64_t seed;
    int start_tick;
    int player_count;
    online_player_t players[ONLINE_MAX_PLAYERS];
    int64_t created;
    int64_t updated;

    /* Último hash de estado por slot, para detectar desincronización. */
    int sim_ready[ONLINE_MAX_PLAYERS];
    int hash_valid[ONLINE_MAX_PLAYERS];
    int64_t hash_tick[ONLINE_MAX_PLAYERS];
    uint32_t hash_value[ONLINE_MAX_PLAYERS];
} online_session_t;

enum {
    ONLINE_OK = 0,
    ONLINE_ERR_NOTFOUND = 1,
    ONLINE_ERR_FULL = 2,
    ONLINE_ERR_FORBIDDEN = 3,
    ONLINE_ERR_STATE = 4,
    ONLINE_ERR_CODE = 5,
    ONLINE_ERR_INVALID = 6
};

void online_domain_init(void);
void online_domain_shutdown(void);

int online_create(int64_t host_usu, const char* public_id, const char* name,
                  const online_settings_t* settings, online_session_t* out);
int online_join(const char* id, int64_t usu_id, const char* public_id,
                const char* name, const char* join_code,
                online_session_t* out);
int online_get(const char* id, online_session_t* out);
int online_get_for_user(int64_t usu_id, online_session_t* out);
int online_list(online_session_t* out, int max);

int online_ready(const char* id, int64_t usu_id, int ready,
                 online_session_t* out);
int online_set_car(const char* id, int64_t usu_id, int car,
                   online_session_t* out);
int online_set_track(const char* id, int64_t usu_id, const char* track_id,
                     online_session_t* out);
/* Marca que el cliente ya cargo la pista y puede simular. Si ambos estan
 * listos, deja *both_ready=1 para que el router emita race.go. */
int online_sim_ready(const char* id, int64_t usu_id, int* both_ready,
                     online_session_t* out);
/* Fase del lobby controlada por el host: "route" o "car". */
int online_set_phase(const char* id, int64_t usu_id, const char* phase,
                     online_session_t* out);
int online_start(const char* id, int64_t usu_id, online_session_t* out);
int online_leave(const char* id, int64_t usu_id, online_session_t* out);
int online_patch(const char* id, int64_t usu_id,
                 const online_settings_t* settings, online_session_t* out);
int online_kick(const char* id, int64_t host_usu, const char* target_public,
                online_session_t* out);
int online_heartbeat(const char* id, int64_t usu_id, online_session_t* out);
int online_delete(const char* id, int64_t usu_id);

/* Devuelve 0..ONLINE_MAX_PLAYERS-1 si el usuario es miembro, -1 si no. */
int online_member(const online_session_t* session, int64_t usu_id);

/* Guarda el hash del tick. Si ambos jugadores enviaron el mismo tick y los
 * hashes difieren, desync=1 y devuelve ambos valores. */
int online_hash(const char* id, int64_t usu_id, int64_t tick, uint32_t hash,
                int* desync, uint32_t* local_hash, uint32_t* remote_hash,
                int64_t* out_tick);

#endif
