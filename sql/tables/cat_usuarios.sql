SET ANSI_NULLS ON
GO
SET QUOTED_IDENTIFIER ON
GO
-- ===================================================
-- cat_usuarios — tabla base de autenticación.
--
-- Solo se crea si no existe. Si el server de juego comparte la base con
-- auth, NO la apliques: ya existe y debes usar la misma.
-- ===================================================

IF OBJECT_ID('dbo.cat_usuarios', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.cat_usuarios (
        usu_id          INT IDENTITY(1,1) NOT NULL
            CONSTRAINT PK_cat_usuarios PRIMARY KEY,
        usu_nombre      NVARCHAR(100) NOT NULL,
        usu_ape_paterno NVARCHAR(100) NOT NULL
            CONSTRAINT DF_cat_usuarios_ape_pat DEFAULT (''),
        usu_ape_materno NVARCHAR(100) NOT NULL
            CONSTRAINT DF_cat_usuarios_ape_mat DEFAULT (''),
        usu_correo      NVARCHAR(150) NOT NULL,  -- hash Streebog
        usu_contrasena  NVARCHAR(255) NULL,
        fecha_alta      DATETIME NOT NULL
            CONSTRAINT DF_cat_usuarios_fecha_alta DEFAULT (SYSUTCDATETIME()),
        usuario_alta    INT NOT NULL
            CONSTRAINT DF_cat_usuarios_usuario_alta DEFAULT (0),
        fecha_mod       DATETIME NULL,
        usuario_mod     INT NULL,
        usu_salt        CHAR(10) NULL,
        usu_id_public   CHAR(12) NULL
    );

    CREATE UNIQUE INDEX UX_cat_usuarios_correo
        ON dbo.cat_usuarios (usu_correo);

    CREATE UNIQUE INDEX UX_cat_usuarios_public
        ON dbo.cat_usuarios (usu_id_public)
        WHERE usu_id_public IS NOT NULL;
END
GO
