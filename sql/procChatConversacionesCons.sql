SET ANSI_NULLS ON
GO
SET QUOTED_IDENTIFIER ON
GO
-- ===================================================
-- procChatConversacionesCons — conversaciones 1:1 de un usuario.
--
-- Devuelve un contacto por conversación (el otro participante), ordenado
-- por el último mensaje. Sirve para construir la lista de amigos/contactos
-- a partir de la mensajería existente (opr_chat_mensajes).
--
-- No devuelve usu_id al cliente; el handler solo emite usu_id_public.
-- ===================================================
CREATE OR ALTER PROCEDURE dbo.procChatConversacionesCons
    @usu_id INT
AS
BEGIN
    SET NOCOUNT ON;

    IF @usu_id IS NULL
    BEGIN
        SELECT success = 'false', msg = 'usu_id es requerido', error = 1;
        RETURN;
    END

    SELECT
        u.usu_id,
        u.usu_id_public,
        u.usu_nombre,
        c.last_msg_id,
        lm.msg_fecha AS last_msg_fecha,
        c.unread
    FROM (
        SELECT
            CASE WHEN m.msg_usu_emisor = @usu_id
                 THEN m.msg_usu_receptor ELSE m.msg_usu_emisor END AS otro_id,
            MAX(m.msg_id) AS last_msg_id,
            SUM(CASE WHEN m.msg_usu_receptor = @usu_id
                      AND m.msg_leido = 0
                      AND m.msg_eliminado = 0 THEN 1 ELSE 0 END) AS unread
        FROM dbo.opr_chat_mensajes m
        WHERE (m.msg_usu_emisor = @usu_id OR m.msg_usu_receptor = @usu_id)
          AND m.msg_eliminado = 0
        GROUP BY CASE WHEN m.msg_usu_emisor = @usu_id
                      THEN m.msg_usu_receptor ELSE m.msg_usu_emisor END
    ) c
    JOIN dbo.cat_usuarios u
      ON u.usu_id = c.otro_id
    JOIN dbo.opr_chat_mensajes lm
      ON lm.msg_id = c.last_msg_id
    WHERE u.usu_id_public IS NOT NULL
      AND LEN(LTRIM(RTRIM(u.usu_id_public))) = 12
    ORDER BY c.last_msg_id DESC;
END
GO
