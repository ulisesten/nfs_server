#!/usr/bin/env bash
#
# install-systemd.sh — instala nfs_server como servicio systemd en Fedora.
#
# Uso:
#   sudo ./deploy/install-systemd.sh
#   sudo ./deploy/install-systemd.sh --uninstall
#
# Instala:
#   /usr/local/bin/nfs_server          binario
#   /opt/nfs_server/.env               configuración (no se sobrescribe)
#   /opt/nfs_server/public/            estáticos opcionales
#   /etc/systemd/system/nfs-server.service
#
# El servicio corre como usuario de sistema `nfs` en /opt/nfs_server.
# No abre puertos en firewalld: si usas Nginx en el mismo host, basta con
# proxy_pass a 127.0.0.1:8090.

set -euo pipefail

SERVICE="nfs-server.service"
SERVICE_USER="nfs"
INSTALL_DIR="/opt/nfs_server"
BIN_DST="/usr/local/bin/nfs_server"
UNIT_DST="/etc/systemd/system/$SERVICE"

if [ "$(id -u)" -ne 0 ]; then
    echo "Ejecuta como root: sudo $0 $*" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

uninstall() {
    systemctl disable --now "$SERVICE" 2>/dev/null || true
    rm -f "$UNIT_DST"
    systemctl daemon-reload
    rm -f "$BIN_DST"
    echo "Servicio desinstalado. Se conserva $INSTALL_DIR (datos/.env)."
    echo "Borra $INSTALL_DIR y el usuario $SERVICE_USER si ya no los necesitas."
}

if [ "${1:-}" = "--uninstall" ]; then
    uninstall
    exit 0
fi

# 1) Binario: compilar solo si falta.
if [ ! -x "$ROOT/build/nfs_server" ]; then
    echo "==> Compilando nfs_server con CMake ..."
    cmake -S "$ROOT" -B "$ROOT/build"
    cmake --build "$ROOT/build" -j"$(nproc 2>/dev/null || echo 4)"
fi

# 2) Usuario de sistema sin login.
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    echo "==> Creando usuario de sistema $SERVICE_USER ..."
    useradd --system --home-dir "$INSTALL_DIR" --no-create-home \
        --shell /sbin/nologin "$SERVICE_USER"
fi

# 3) Archivos.
echo "==> Instalando en $INSTALL_DIR ..."
install -d -m 0755 "$INSTALL_DIR" "$INSTALL_DIR/public"
install -m 0755 "$ROOT/build/nfs_server" "$BIN_DST"

if [ -d "$ROOT/public" ]; then
    cp -a "$ROOT/public/." "$INSTALL_DIR/public/"
fi

if [ ! -f "$INSTALL_DIR/.env" ]; then
    if [ -f "$ROOT/.env" ]; then
        install -m 0640 "$ROOT/.env" "$INSTALL_DIR/.env"
        echo "==> Copiado .env del repo."
    else
        install -m 0640 "$ROOT/.env.example" "$INSTALL_DIR/.env"
        echo "AVISO: no había .env; se copió .env.example." >&2
        echo "       Edita $INSTALL_DIR/.env (BD, SECRET_KEY, X_VECTOR) antes de usar." >&2
    fi
fi

chown -R "root:$SERVICE_USER" "$INSTALL_DIR"
chmod 0755 "$INSTALL_DIR" "$INSTALL_DIR/public"
chmod 0640 "$INSTALL_DIR/.env"

# 4) Unit.
echo "==> Instalando $SERVICE ..."
install -m 0644 "$ROOT/deploy/$SERVICE" "$UNIT_DST"

# 5) SELinux (Fedora): etiquetas por defecto para binario y directorio.
if command -v restorecon >/dev/null 2>&1; then
    restorecon -Rv "$BIN_DST" "$INSTALL_DIR" >/dev/null 2>&1 || true
fi

# 6) Arranque automático.
systemctl daemon-reload
systemctl enable "$SERVICE"
systemctl restart "$SERVICE"

echo
systemctl --no-pager --full status "$SERVICE" || true
echo
echo "Listo. Comprueba con:"
echo "  systemctl status $SERVICE"
echo "  journalctl -u $SERVICE -f"
echo "  curl -s http://127.0.0.1:8090/healthz"
