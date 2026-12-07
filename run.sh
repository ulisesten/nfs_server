#!/usr/bin/env bash
#
# run.sh — ejecuta nfs_server. Solo compila si hace falta.
#
# Uso:
#   ./run.sh                ejecuta build/nfs_server (si no existe, lo compila)
#   ./run.sh --build        compila con CMake (incremental) y ejecuta
#   ./run.sh --rebuild      borra build/, compila y ejecuta
#   ./run.sh --build-only   compila y sale
#   ./run.sh --deps         instala dependencias del sistema y sale
#   ./run.sh --no-submodules
#   ./run.sh --submodules-remote
#   ./run.sh --help
#
# Por defecto NO instala paquetes ni reconfigura CMake: arranca directo.
# Las credenciales de BD se leen de .env.

set -euo pipefail

cd "$(dirname "$0")"

BINARY="build/nfs_server"
MODE="run"
UPDATE_SUBMODULES=1
SUBMODULES_REMOTE="${SUBMODULES_REMOTE:-0}"

for arg in "$@"; do
    case "$arg" in
        --build)             MODE="build" ;;
        --rebuild)           MODE="rebuild" ;;
        --build-only)        MODE="build-only" ;;
        --deps)              MODE="deps" ;;
        --skip-deps)         : ;;  # compatibilidad: ya no instala por defecto
        --no-submodules)     UPDATE_SUBMODULES=0 ;;
        --submodules-remote) SUBMODULES_REMOTE=1 ;;
        --help|-h)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *) echo "Opción desconocida: $arg" >&2; exit 1 ;;
    esac
done

update_submodules() {
    [ "$UPDATE_SUBMODULES" -eq 0 ] && return 0
    [ -f .gitmodules ] || return 0
    echo "==> Actualizando submódulos ..."
    git submodule sync --recursive
    if [ "$SUBMODULES_REMOTE" = "1" ]; then
        git submodule update --init --recursive --remote
    else
        git submodule update --init --recursive
    fi
}

install_deps() {
    local distro pkgman sudo_cmd=""
    . /etc/os-release 2>/dev/null || true
    distro="${ID:-unknown}"
    if [ "$(id -u)" -ne 0 ]; then
        if command -v sudo >/dev/null 2>&1; then
            sudo_cmd="sudo"
        else
            echo "Se necesitan permisos de root (o sudo) para instalar." >&2
            exit 1
        fi
    fi
    case "$distro" in
        ubuntu|debian)
            $sudo_cmd apt-get update -y
            $sudo_cmd apt-get install -y --no-install-recommends \
                git cmake gcc make unixodbc unixodbc-dev odbcinst curl
            curl -fsSL https://packages.microsoft.com/keys/microsoft.asc \
                | $sudo_cmd tee /etc/apt/trusted.gpg.d/microsoft.asc >/dev/null
            $sudo_cmd add-apt-repository -y \
                "deb [arch=amd64] https://packages.microsoft.com/ubuntu/${VERSION_ID}/prod $(lsb_release -cs) main"
            $sudo_cmd apt-get update -y
            $sudo_cmd env ACCEPT_EULA=Y apt-get install -y msodbcsql17
            ;;
        fedora|rhel|centos)
            $sudo_cmd dnf install -y git cmake gcc make unixODBC unixODBC-devel curl
            if [ ! -f /etc/yum.repos.d/mssql-release.repo ]; then
                if [ "$distro" = "fedora" ]; then
                    curl -fSLo /tmp/mssql-release.repo \
                        https://packages.microsoft.com/config/fedora/${VERSION_ID}/prod.repo
                else
                    curl -fSLo /tmp/mssql-release.repo \
                        https://packages.microsoft.com/config/rhel/${VERSION_ID%.*}/prod.repo
                fi
                $sudo_cmd cp /tmp/mssql-release.repo /etc/yum.repos.d/mssql-release.repo
            fi
            $sudo_cmd env ACCEPT_EULA=Y dnf install -y msodbcsql17
            ;;
        *)
            echo "Distribución no soportada ($distro)." >&2
            echo "Instala manualmente cmake, gcc, unixODBC y el driver ODBC 17." >&2
            exit 1
            ;;
    esac
}

build() {
    if [ ! -f build/CMakeCache.txt ]; then
        cmake -S . -B build
    fi
    cmake --build build -j"$(nproc 2>/dev/null || echo 4)"
}

run_server() {
    if [ ! -f .env ] && [ -f .env.example ]; then
        cp .env.example .env
        echo "AVISO: se creó .env desde .env.example; edítalo antes de usar." >&2
    fi
    echo "==> Arrancando nfs_server (Ctrl+C para detener) ..."
    exec "./$BINARY"
}

update_submodules

case "$MODE" in
    deps)       install_deps ;;
    rebuild)    rm -rf build; build; run_server ;;
    build)      build; run_server ;;
    build-only) build; echo "==> Listo: $BINARY" ;;
    run)
        if [ ! -x "$BINARY" ]; then
            build
        fi
        run_server
        ;;
esac
