/*
 * online_domain.c — salas 1v1 en memoria para NFS4.
 *
 * Reglas:
 *   - Sin SQL: las salas son efímeras.
 *   - `usu_id` es interno; la identidad que viaja es `usu_id_public`.
 *   - Un mutex protege el array; las funciones copian la sala a `out` antes
 *     de soltarlo, así el handler puede serializar sin bloquear.
 */

#include "online_domain.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>


static online_session_t g_sessions[ONLINE_MAX_SESSIONS];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_prng_seed;
static uint64_t g_prng_counter;

static const char k_id_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";

static void random_chars(char* out, size_t len) {
    /* IDs de sala/join code: no son secretos criptográficos. Usamos un PRNG
     * local para no bloquear el handler con getentropy (visto colgarse en
     * algunos workers) y no retener el mutex global durante una llamada al
     * sistema. */
    if (!out || len == 0 || len > 128) return;
    uint64_t x = g_prng_seed ^
                 (++g_prng_counter * 0x9E3779B97F4A7C15ull);
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out[i] = k_id_alphabet[x & 0x3F];
    }
    out[len] = '\0';
}

static int id_taken_locked(const char* id) {
    for (int i = 0; i < ONLINE_MAX_SESSIONS; i++) {
        if (g_sessions[i].used && strcmp(g_sessions[i].id, id) == 0)
            return 1;
    }
    return 0;
}

static void make_unique_id_locked(char* out, size_t len) {
    do {
        random_chars(out, len);
    } while (id_taken_locked(out));
}

static online_session_t* find_locked(const char* id) {
    if (!id || !*id) return NULL;
    for (int i = 0; i < ONLINE_MAX_SESSIONS; i++) {
        if (g_sessions[i].used && strcmp(g_sessions[i].id, id) == 0)
            return &g_sessions[i];
    }
    return NULL;
}

static int user_slot_locked(const online_session_t* s, int64_t usu_id) {
    for (int i = 0; i < ONLINE_MAX_PLAYERS; i++) {
        if (s->players[i].used && s->players[i].usu_id == usu_id)
            return i;
    }
    return -1;
}

static void copy_out(const online_session_t* s, online_session_t* out) {
    if (out) *out = *s;
}

static void copy_settings(online_settings_t* dst,
                          const online_settings_t* src) {
    if (!dst || !src) return;
    *dst = *src;
    dst->mode[sizeof(dst->mode) - 1] = '\0';
    dst->track[sizeof(dst->track) - 1] = '\0';
    dst->visibility[sizeof(dst->visibility) - 1] = '\0';
    dst->password[sizeof(dst->password) - 1] = '\0';
    dst->name[sizeof(dst->name) - 1] = '\0';
}

void online_domain_init(void) {
    g_prng_seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    g_prng_counter = 0;
    pthread_mutex_lock(&g_lock);
    memset(g_sessions, 0, sizeof(g_sessions));
    pthread_mutex_unlock(&g_lock);
}

void online_domain_shutdown(void) {
    online_domain_init();
}

int online_create(int64_t host_usu, const char* public_id, const char* name,
                  const online_settings_t* settings, online_session_t* out) {
    if (host_usu <= 0 || !public_id || !*public_id || !settings)
        return ONLINE_ERR_INVALID;

    int rc = ONLINE_ERR_FULL;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < ONLINE_MAX_SESSIONS; i++) {
        online_session_t* s = &g_sessions[i];
        if (s->used) continue;
        memset(s, 0, sizeof(*s));
        s->used = 1;
        /* Generar el id en un buffer aparte: si escribimos directamente en
         * s->id, id_taken_locked() compara el id recién escrito con la propia
         * sala y el bucle no termina nunca. */
        char new_id[ONLINE_ID_LEN + 1];
        make_unique_id_locked(new_id, ONLINE_ID_LEN);
        memcpy(s->id, new_id, sizeof(new_id));
        random_chars(s->join_code, ONLINE_CODE_LEN);
        s->host_usu = host_usu;
        copy_settings(&s->settings, settings);
        snprintf(s->state, sizeof(s->state), "%s", "lobby");
        snprintf(s->phase, sizeof(s->phase), "%s", "route");
        s->seed = 0;
        s->start_tick = 0;
        s->player_count = 1;
        s->created = s->updated = (int64_t)time(NULL);
        s->players[0].used = 1;
        s->players[0].usu_id = host_usu;
        snprintf(s->players[0].public_id, sizeof(s->players[0].public_id),
                 "%s", public_id);
        snprintf(s->players[0].name, sizeof(s->players[0].name), "%s",
                 name ? name : "");
        s->players[0].ready = 0;
        s->players[0].online = 0;
        s->players[0].slot = 0;
        s->players[0].car = 0;
        s->players[0].car_valid = 0;
        copy_out(s, out);
        rc = ONLINE_OK;
        break;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_join(const char* id, int64_t usu_id, const char* public_id,
                const char* name, const char* join_code,
                online_session_t* out) {
    if (!id || !*id || usu_id <= 0 || !public_id || !*public_id)
        return ONLINE_ERR_INVALID;

    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (user_slot_locked(s, usu_id) >= 0) {
        copy_out(s, out);
        rc = ONLINE_OK; /* idempotente */
    } else if (strcmp(s->state, "lobby") != 0) {
        rc = ONLINE_ERR_STATE;
    } else if (s->player_count >= ONLINE_MAX_PLAYERS) {
        rc = ONLINE_ERR_FULL;
    } else if (strcmp(s->settings.visibility, "private") == 0 &&
               (!join_code || strcmp(join_code, s->join_code) != 0)) {
        rc = ONLINE_ERR_CODE;
    } else {
        for (int i = 0; i < ONLINE_MAX_PLAYERS; i++) {
            if (s->players[i].used) continue;
            s->players[i].used = 1;
            s->players[i].usu_id = usu_id;
            snprintf(s->players[i].public_id,
                     sizeof(s->players[i].public_id), "%s", public_id);
            snprintf(s->players[i].name, sizeof(s->players[i].name), "%s",
                     name ? name : "");
            s->players[i].ready = 0;
            s->players[i].online = 0;
            s->players[i].slot = i;
            s->players[i].car = 0;
            s->players[i].car_valid = 0;
            s->player_count++;
            s->updated = (int64_t)time(NULL);
            copy_out(s, out);
            rc = ONLINE_OK;
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_get(const char* id, online_session_t* out) {
    if (!id || !*id) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (s) {
        copy_out(s, out);
        rc = ONLINE_OK;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_get_for_user(int64_t usu_id, online_session_t* out) {
    if (usu_id <= 0) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < ONLINE_MAX_SESSIONS; i++) {
        online_session_t* s = &g_sessions[i];
        if (s->used && user_slot_locked(s, usu_id) >= 0) {
            copy_out(s, out);
            rc = ONLINE_OK;
            break;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_list(online_session_t* out, int max) {
    int n = 0;
    if (!out || max <= 0) return 0;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < ONLINE_MAX_SESSIONS && n < max; i++) {
        online_session_t* s = &g_sessions[i];
        if (!s->used) continue;
        if (strcmp(s->settings.visibility, "public") != 0) continue;
        if (strcmp(s->state, "results") == 0) continue;
        out[n++] = *s;
    }
    pthread_mutex_unlock(&g_lock);
    return n;
}

int online_ready(const char* id, int64_t usu_id, int ready,
                 online_session_t* out) {
    if (!id || !*id || usu_id <= 0) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else {
        int slot = user_slot_locked(s, usu_id);
        if (slot < 0) {
            rc = ONLINE_ERR_FORBIDDEN;
        } else if (strcmp(s->state, "lobby") != 0) {
            rc = ONLINE_ERR_STATE;
        } else {
            s->players[slot].ready = ready ? 1 : 0;
            s->updated = (int64_t)time(NULL);
            copy_out(s, out);
            rc = ONLINE_OK;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_set_car(const char* id, int64_t usu_id, int car,
                   online_session_t* out) {
    if (!id || !*id || usu_id <= 0 || car < 0) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else {
        int slot = user_slot_locked(s, usu_id);
        if (slot < 0) {
            rc = ONLINE_ERR_FORBIDDEN;
        } else if (strcmp(s->state, "lobby") != 0) {
            rc = ONLINE_ERR_STATE;
        } else {
            s->players[slot].car = car;
            s->players[slot].car_valid = 1;
            s->players[slot].ready = 1;
            s->updated = (int64_t)time(NULL);
            copy_out(s, out);
            rc = ONLINE_OK;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_set_track(const char* id, int64_t usu_id, const char* track_id,
                     online_session_t* out) {
    if (!id || !*id || usu_id <= 0 || !track_id || !*track_id)
        return ONLINE_ERR_INVALID;
    if (strlen(track_id) >= sizeof(((online_settings_t*)0)->track))
        return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (s->host_usu != usu_id) {
        rc = ONLINE_ERR_FORBIDDEN;
    } else if (strcmp(s->state, "lobby") != 0) {
        rc = ONLINE_ERR_STATE;
    } else {
        snprintf(s->settings.track, sizeof(s->settings.track), "%s",
                 track_id);
        s->updated = (int64_t)time(NULL);
        copy_out(s, out);
        rc = ONLINE_OK;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_start(const char* id, int64_t usu_id, online_session_t* out) {
    if (!id || !*id || usu_id <= 0) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (s->host_usu != usu_id) {
        rc = ONLINE_ERR_FORBIDDEN;
    } else if (strcmp(s->state, "lobby") != 0) {
        rc = ONLINE_ERR_STATE;
    } else if (s->player_count != ONLINE_MAX_PLAYERS ||
               !s->players[0].ready || !s->players[1].ready ||
               !s->players[0].car_valid || !s->players[1].car_valid) {
        rc = ONLINE_ERR_STATE;
    } else {
        uint64_t mix = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 16);
        for (int i = 0; i < ONLINE_ID_LEN; i++)
            mix = mix * 131u + (uint8_t)s->id[i];
        snprintf(s->state, sizeof(s->state), "%s", "racing");
        snprintf(s->phase, sizeof(s->phase), "%s", "race");
        s->seed = (int64_t)(mix & 0x7FFFFFFFFFFFFFFFull);
        if (s->seed == 0) s->seed = 1;
        s->start_tick = 0;
        s->sim_ready[0] = s->sim_ready[1] = 0;
        s->hash_valid[0] = s->hash_valid[1] = 0;
        s->updated = (int64_t)time(NULL);
        copy_out(s, out);
        rc = ONLINE_OK;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_sim_ready(const char* id, int64_t usu_id, int* both_ready,
                     online_session_t* out) {
    if (!id || !*id || usu_id <= 0) return ONLINE_ERR_INVALID;
    if (both_ready) *both_ready = 0;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else {
        int slot = user_slot_locked(s, usu_id);
        if (slot < 0) {
            rc = ONLINE_ERR_FORBIDDEN;
        } else if (strcmp(s->state, "racing") != 0) {
            rc = ONLINE_ERR_STATE;
        } else {
            s->sim_ready[slot] = 1;
            if (s->sim_ready[0] && s->sim_ready[1] && both_ready)
                *both_ready = 1;
            s->updated = (int64_t)time(NULL);
            copy_out(s, out);
            rc = ONLINE_OK;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_set_phase(const char* id, int64_t usu_id, const char* phase,
                     online_session_t* out) {
    if (!id || !*id || usu_id <= 0 || !phase || !*phase ||
        (strcmp(phase, "route") != 0 && strcmp(phase, "car") != 0))
        return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (s->host_usu != usu_id) {
        rc = ONLINE_ERR_FORBIDDEN;
    } else if (strcmp(s->state, "lobby") != 0) {
        rc = ONLINE_ERR_STATE;
    } else {
        snprintf(s->phase, sizeof(s->phase), "%s", phase);
        s->updated = (int64_t)time(NULL);
        copy_out(s, out);
        rc = ONLINE_OK;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_leave(const char* id, int64_t usu_id, online_session_t* out) {
    if (!id || !*id || usu_id <= 0) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else {
        int slot = user_slot_locked(s, usu_id);
        if (slot < 0) {
            rc = ONLINE_ERR_FORBIDDEN;
        } else if (s->host_usu == usu_id) {
            /* El host cierra la sala; el otro jugador recibe session.state
             * con state=closed desde el handler. */
            snprintf(s->state, sizeof(s->state), "%s", "closed");
            s->used = 0;
            if (out) memset(out, 0, sizeof(*out));
            rc = ONLINE_OK;
        } else {
            s->players[slot].used = 0;
            s->player_count--;
            s->updated = (int64_t)time(NULL);
            copy_out(s, out);
            rc = ONLINE_OK;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_patch(const char* id, int64_t usu_id,
                 const online_settings_t* settings, online_session_t* out) {
    if (!id || !*id || usu_id <= 0 || !settings) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (s->host_usu != usu_id) {
        rc = ONLINE_ERR_FORBIDDEN;
    } else if (strcmp(s->state, "lobby") != 0) {
        rc = ONLINE_ERR_STATE;
    } else {
        copy_settings(&s->settings, settings);
        s->updated = (int64_t)time(NULL);
        copy_out(s, out);
        rc = ONLINE_OK;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_kick(const char* id, int64_t host_usu, const char* target_public,
                online_session_t* out) {
    if (!id || !*id || host_usu <= 0 || !target_public || !*target_public)
        return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (s->host_usu != host_usu) {
        rc = ONLINE_ERR_FORBIDDEN;
    } else if (strcmp(s->state, "lobby") != 0) {
        rc = ONLINE_ERR_STATE;
    } else {
        for (int i = 0; i < ONLINE_MAX_PLAYERS; i++) {
            if (!s->players[i].used) continue;
            if (s->players[i].usu_id == host_usu) continue;
            if (strcmp(s->players[i].public_id, target_public) == 0) {
                s->players[i].used = 0;
                s->player_count--;
                s->updated = (int64_t)time(NULL);
                copy_out(s, out);
                rc = ONLINE_OK;
                break;
            }
        }
        if (rc != ONLINE_OK) rc = ONLINE_ERR_NOTFOUND;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_heartbeat(const char* id, int64_t usu_id, online_session_t* out) {
    if (!id || !*id || usu_id <= 0) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (user_slot_locked(s, usu_id) < 0) {
        rc = ONLINE_ERR_FORBIDDEN;
    } else {
        s->updated = (int64_t)time(NULL);
        copy_out(s, out);
        rc = ONLINE_OK;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_delete(const char* id, int64_t usu_id) {
    if (!id || !*id || usu_id <= 0) return ONLINE_ERR_INVALID;
    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (s->host_usu != usu_id) {
        rc = ONLINE_ERR_FORBIDDEN;
    } else {
        s->used = 0;
        rc = ONLINE_OK;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

int online_member(const online_session_t* session, int64_t usu_id) {
    if (!session) return -1;
    for (int i = 0; i < ONLINE_MAX_PLAYERS; i++) {
        if (session->players[i].used && session->players[i].usu_id == usu_id)
            return i;
    }
    return -1;
}

int online_hash(const char* id, int64_t usu_id, int64_t tick, uint32_t hash,
                int* desync, uint32_t* local_hash, uint32_t* remote_hash,
                int64_t* out_tick) {
    if (desync) *desync = 0;
    if (local_hash) *local_hash = 0;
    if (remote_hash) *remote_hash = 0;
    if (out_tick) *out_tick = tick;
    if (!id || !*id || usu_id <= 0) return ONLINE_ERR_INVALID;

    int rc = ONLINE_ERR_NOTFOUND;
    pthread_mutex_lock(&g_lock);
    online_session_t* s = find_locked(id);
    if (!s) {
        rc = ONLINE_ERR_NOTFOUND;
    } else if (strcmp(s->state, "racing") != 0) {
        rc = ONLINE_ERR_STATE;
    } else {
        int slot = user_slot_locked(s, usu_id);
        if (slot < 0) {
            rc = ONLINE_ERR_FORBIDDEN;
        } else {
            s->hash_valid[slot] = 1;
            s->hash_tick[slot] = tick;
            s->hash_value[slot] = hash;
            int other = 1 - slot;
            if (s->hash_valid[other] && s->hash_tick[other] == tick) {
                if (local_hash) *local_hash = hash;
                if (remote_hash) *remote_hash = s->hash_value[other];
                if (desync && hash != s->hash_value[other]) *desync = 1;
            }
            rc = ONLINE_OK;
        }
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}
