#define _POSIX_C_SOURCE 200809L

#include "game_domain.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "configuration.h"
#include "cws/cws.h"

/* Misma base que auth/users. Si el server de juego usa otra base, cámbialo
 * aquí y aplica sql/tables/cat_usuarios.sql + los SP de sql/. */
#define GAME_DB "soda_stream"

/* procUsersCons: tipos de consulta. */
#define CONS_USER_INFO 2

static sql_eject_t* g_sql = NULL;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

void game_domain_init(void) {
    app_config_t* cfg = configuration_new();
    if (!cfg) return;
    sql_eject_t* se = sql_eject_new(cfg);
    configuration_free(cfg);
    if (!se) return;
    sql_eject_free(g_sql);
    g_sql = se;
}

void game_domain_shutdown(void) {
    pthread_mutex_lock(&g_lock);
    sql_eject_free(g_sql);
    g_sql = NULL;
    pthread_mutex_unlock(&g_lock);
}

sql_result_t* game_domain_profile(int64_t usu_id) {
    if (!g_sql) return NULL;

    sql_param_t p[2];
    size_t n = 0;
    p[n++] = (sql_param_t){ "tipoConsulta", SQL_PT_INT,
                            { .as_int = CONS_USER_INFO } };
    p[n++] = (sql_param_t){ "usu_id", SQL_PT_INT, { .as_int = usu_id } };

    sql_result_t* out = (sql_result_t*)calloc(1, sizeof(*out));
    if (!out) return NULL;

    pthread_mutex_lock(&g_lock);
    int rc = sql_eject_store(g_sql, "procUsersCons", GAME_DB, p, n, out);
    pthread_mutex_unlock(&g_lock);

    if (rc != CWS_OK) {
        sql_result_free(out);
        return NULL;
    }
    return out;
}
