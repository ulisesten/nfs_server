# SQL — base de autenticación

El server de juego usa **las mismas tablas y SP de usuarios** que auth
(`cat_usuarios`, `procUsersProc`, `procUsersCons`). Así los tokens y las
cuentas son compatibles entre servidores.

## Si compartes la base existente

No apliques nada: `soda_stream` ya tiene la tabla y los SP. Solo configura
`.env` con las mismas credenciales y la misma `SECRET_KEY`/`X_VECTOR` para
aceptar los mismos tokens.

## Si creas una base nueva

Con un login con DDL, en este orden:

```bash
sqlcmd -S <server> -d <base> -i sql/tables/cat_usuarios.sql
sqlcmd -S <server> -d <base> -i sql/migrations/0001_password_hash_nvarchar255.sql
sqlcmd -S <server> -d <base> -i sql/procUsersCons.sql
sqlcmd -S <server> -d <base> -i sql/procUsersProc.sql
```

Verifica:

```sql
EXEC dbo.procUsersCons @tipoConsulta=2, @usu_id=1;
-- debe devolver usu_id, usu_correo, usu_nombre
```

> `usu_correo` guarda el **hash Streebog** del correo, no el correo en claro.
> No insertes usuarios a mano; usa `POST /api/v1/users/` (web) o el flujo de
> alta que agregues.

## Cambiar de base

La base está en `AUTH_DB`/`AUTH_MOBILE_DB` (`core/authorization*.h`) y
`GAME_DB` (`src/api/v1/routes/game/domain/game_domain.c`). Si usas otra,
cámbialas en los tres sitios o centralízalas.
