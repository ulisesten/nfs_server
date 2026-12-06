#include "ws_private.h"

#include "cws/errors.h"

#include <stdlib.h>
#include <string.h>

static char* room_strdup(const char* s) {
    size_t n = strlen(s);
    char* p = (char*)malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

cws_ws_room_t* ws_room_find_locked(cws_ws_t* ws, const char* room) {
    for (size_t i = 0; i < ws->n_rooms; i++) {
        if (strcmp(ws->rooms[i].name, room) == 0) return &ws->rooms[i];
    }
    return NULL;
}

static cws_ws_room_t* room_create_locked(cws_ws_t* ws, const char* room) {
    if (ws->n_rooms == ws->cap_rooms) {
        size_t ncap = ws->cap_rooms ? ws->cap_rooms * 2 : 16;
        cws_ws_room_t* arr = (cws_ws_room_t*)realloc(
            ws->rooms, ncap * sizeof(*arr));
        if (!arr) return NULL;
        ws->rooms = arr;
        ws->cap_rooms = ncap;
    }
    cws_ws_room_t* r = &ws->rooms[ws->n_rooms];
    memset(r, 0, sizeof(*r));
    r->name = room_strdup(room);
    if (!r->name) return NULL;
    ws->n_rooms++;
    return r;
}

static void room_destroy_locked(cws_ws_t* ws, cws_ws_room_t* r) {
    size_t idx = (size_t)(r - ws->rooms);
    free(r->name);
    free(r->members);
    if (idx + 1 < ws->n_rooms) {
        ws->rooms[idx] = ws->rooms[ws->n_rooms - 1];
    }
    ws->n_rooms--;
}

int ws_room_add_locked(cws_ws_t* ws, cws_ws_socket_t* s, const char* room) {
    /* Already a member? (idempotent) */
    for (size_t i = 0; i < s->n_rooms; i++) {
        if (strcmp(s->rooms[i], room) == 0) return CWS_OK;
    }
    if (ws->cfg.max_rooms_per_socket > 0 &&
        (int)s->n_rooms >= ws->cfg.max_rooms_per_socket) {
        return CWS_ERR_OVERFLOW;
    }

    cws_ws_room_t* r = ws_room_find_locked(ws, room);
    if (!r) {
        r = room_create_locked(ws, room);
        if (!r) return CWS_ERR_NOMEM;
    }

    /* Socket membership list. */
    if (s->n_rooms == s->cap_rooms) {
        size_t ncap = s->cap_rooms ? s->cap_rooms * 2 : 8;
        char** arr = (char**)realloc(s->rooms, ncap * sizeof(*arr));
        if (!arr) return CWS_ERR_NOMEM;
        s->rooms = arr;
        s->cap_rooms = ncap;
    }
    char* name = room_strdup(room);
    if (!name) return CWS_ERR_NOMEM;
    s->rooms[s->n_rooms++] = name;

    /* Room member list. */
    if (r->count == r->cap) {
        size_t ncap = r->cap ? r->cap * 2 : 8;
        cws_ws_socket_t** arr = (cws_ws_socket_t**)realloc(
            r->members, ncap * sizeof(*arr));
        if (!arr) return CWS_ERR_NOMEM;
        r->members = arr;
        r->cap = ncap;
    }
    ws_socket_ref(s);
    r->members[r->count++] = s;
    return CWS_OK;
}

int ws_room_remove_locked(cws_ws_t* ws, cws_ws_socket_t* s, const char* room) {
    int found = 0;
    for (size_t i = 0; i < s->n_rooms; i++) {
        if (strcmp(s->rooms[i], room) == 0) {
            free(s->rooms[i]);
            s->rooms[i] = s->rooms[s->n_rooms - 1];
            s->n_rooms--;
            found = 1;
            break;
        }
    }
    if (!found) return CWS_OK; /* idempotent */

    cws_ws_room_t* r = ws_room_find_locked(ws, room);
    if (r) {
        for (size_t i = 0; i < r->count; i++) {
            if (r->members[i] == s) {
                ws_socket_unref(s);
                r->members[i] = r->members[r->count - 1];
                r->count--;
                break;
            }
        }
        if (r->count == 0) room_destroy_locked(ws, r);
    }
    return CWS_OK;
}

void ws_room_leave_all_locked(cws_ws_t* ws, cws_ws_socket_t* s) {
    while (s->n_rooms > 0) {
        /* Remove the entry from the room's member list BEFORE freeing the
         * socket's owned name (the name is the lookup key). No length limit. */
        char* name = s->rooms[0];
        cws_ws_room_t* r = ws_room_find_locked(ws, name);
        if (r) {
            for (size_t i = 0; i < r->count; i++) {
                if (r->members[i] == s) {
                    ws_socket_unref(s);
                    r->members[i] = r->members[r->count - 1];
                    r->count--;
                    break;
                }
            }
            if (r->count == 0) room_destroy_locked(ws, r);
        }
        free(name);
        s->rooms[0] = s->rooms[s->n_rooms - 1];
        s->n_rooms--;
    }
}

int ws_room_snapshot(cws_ws_t* ws, const char* room,
                     cws_ws_socket_t*** out, size_t* out_n) {
    *out = NULL;
    *out_n = 0;
    pthread_mutex_lock(&ws->lock);
    cws_ws_room_t* r = ws_room_find_locked(ws, room);
    if (!r || r->count == 0) {
        pthread_mutex_unlock(&ws->lock);
        return CWS_OK;
    }
    cws_ws_socket_t** arr = (cws_ws_socket_t**)malloc(
        r->count * sizeof(*arr));
    if (!arr) {
        pthread_mutex_unlock(&ws->lock);
        return CWS_ERR_NOMEM;
    }
    size_t n = 0;
    for (size_t i = 0; i < r->count; i++) {
        cws_ws_socket_t* s = r->members[i];
        if (atomic_load(&s->closed)) continue;
        ws_socket_ref(s);
        arr[n++] = s;
    }
    pthread_mutex_unlock(&ws->lock);
    *out = arr;
    *out_n = n;
    return CWS_OK;
}

size_t ws_room_count(cws_ws_t* ws, const char* room) {
    pthread_mutex_lock(&ws->lock);
    cws_ws_room_t* r = ws_room_find_locked(ws, room);
    size_t n = r ? r->count : 0;
    pthread_mutex_unlock(&ws->lock);
    return n;
}
