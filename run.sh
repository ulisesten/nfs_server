#!/usr/bin/env bash
#
# run.sh — actualiza submódulos (si los hay), compila y ejecuta nfs_server.
#
# Uso:
#   ./run.sh                    actualiza submódulos, compila y ejecuta
#   ./run.sh --build-only       compila pero no ejecuta
#   ./run.sh --skip-deps        no instala dependencias del sistema
#   ./run.sh --deps             fuerza la instalación de dependencias
#   ./run.sh --no-submodules    no toca los submódulos git
#   ./run.sh --submodules-remote
#                               actualiza los submódulos a la última rama remota
#   ./run.sh --help             muestra esta ayuda
#
# Variables:
#   SUBMODULES_REMOTE=1         equivale a --submodules-remote
#
# Requiere una conexión a Internet la primera vez (paquetes y driver ODBC de
# SQL Server). Las credenciales de BD se leen de .env.

set -euo pipefail

cd "$(dirname "$0")"

BUILD_ONLY=0
SKIP_DEPS=0
FORCE_DEPS=0
UPDATE_SUBMODULES=1
SUBMODULES_REMOTE="${SUBMODULES_REMOTE:-0}"

for arg in "$@"; do
    case "$arg" in
        --build-only)        BUILD_ONLY=1 ;;
        --skip-deps)         SKIP_DEPS=1 ;;
        --deps)              FORCE_DEPS=1 ;;
        --no-submodules)     UPDATE_SUBMODULES=0 ;;
        --submodules-remote) SUBMODULES_REMOTE=1 ;;
        --help|-h)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *) echo "Opción desconocida: $arg" >&2; exit 1 ;;
    esac
done

# ---------------------------------------------------------------------------
# 0) Submódulos git (cws, c_gost_encryption, ...)
# ---------------------------------------------------------------------------
update_submodules() {
    if [ "$UPDATE_SUBMODULES" -eq 0 ]; then
        echo "==> Submódulos: omitidos (--no-submodules)"
        return 0
    fi

    if [ ! -f .gitmodules ] && ! git config --get-regexp '^submodule\.' >/dev/null 2>&1; then
        echo "==> Submódulos: no hay submódulos git configurados"
        return 0
    fi

    echo "==> Actualizando submódulos git ..."
    git submodule sync --recursive
    if [ "$SUBMODULES_REMOTE" = "1" ]; then
        git submodule update --init --recursive --remote
    else
        git submodule update --init --recursive
    fi
}

# ---------------------------------------------------------------------------
# 1) Dependencias del sistema
# ---------------------------------------------------------------------------
have_deps() {
    command -v cmake >/dev/null 2>&1 &&
        command -v gcc >/dev/null 2>&1 &&
        command -v make >/dev/null 2>&1 &&
        command -v odbcinst >/dev/null 2>&1 &&
        odbcinst -q -d 2>/dev/null | grep -q 'ODBC Driver 1[78] for SQL Server'
}

install_deps() {
    local distro pkgman sudo_cmd=""
    if [ -r /etc/os-release ]; then
        . /etc/os-release
        distro="${ID:-unknown}"
    else
        distro="unknown"
    fi

    if [ "$(id -u)" -ne 0 ]; then
        if command -v sudo >/dev/null 2>&1; then
            sudo_cmd="sudo"
        else
            echo "Se necesitan permisos de root para instalar dependencias." >&2
            echo "Ejecuta como root, instala sudo o usa --skip-deps." >&2
            exit 1
        fi
    fi

    case "$distro" in
        ubuntu|debian)
            pkgman="apt-get"
            $sudo_cmd "$pkgman" update -y
            $sudo_cmd "$pkgman" install -y --no-install-recommends \
                git cmake gcc make \
                unixodbc unixodbc-dev odbcinst

            # Microsoft ODBC Driver 17 for SQL Server
            curl -fsSL https://packages.microsoft.com/keys/microsoft.asc \
                | $sudo_cmd tee /etc/apt/trusted.gpg.d/microsoft.asc >/dev/null
            if ! grep -q packages.microsoft.com /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null; then
                $sudo_cmd add-apt-repository \
                    "deb [arch=amd64] https://packages.microsoft.com/ubuntu/${VERSION_ID}/prod $(lsb_release -cs) main"
            fi
            $sudo_cmd "$pkgman" update -y
            $sudo_cmd env ACCEPT_EULA=Y "$pkgman" install -y msodbcsql17
            ;;

        fedora|rhel|centos)
            pkgman="dnf"
            $sudo_cmd "$pkgman" install -y git cmake gcc make unixODBC unixODBC-devel curl

            # Microsoft ODBC Driver 17 for SQL Server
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
            $sudo_cmd env ACCEPT_EULA=Y "$pkgman" install -y msodbcsql17
            ;;

        *)
            echo "Distribución no soportada ($distro): instala manualmente" \
                 "cmake, gcc, unixODBC y 'ODBC Driver 17 for SQL Server'." >&2
            exit 1
            ;;
    esac
}

# ---------------------------------------------------------------------------
# 2) Dependencias vendorizadas
# ---------------------------------------------------------------------------
check_vendor() {
    if [ ! -f third_party/cws/CMakeLists.txt ] ||
       [ ! -f third_party/c_gost_encryption/CMakeLists.txt ]; then
        echo "Faltan third_party/cws o third_party/c_gost_encryption." >&2
        echo "Cópialas, agrégalas como submódulos o ejecuta ./run.sh --submodules-remote." >&2
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# 3) Compilación
# ---------------------------------------------------------------------------
build() {
    cmake -S . -B build
    cmake --build build -j"$(nproc 2>/dev/null || echo 4)"
}

# ---------------------------------------------------------------------------
# 4) Arranque
# ---------------------------------------------------------------------------
run_server() {
    if [ ! -f .env ]; then
        if [ -f .env.example ]; then
            cp .env.example .env
            echo "AVISO: no existía .env; se copió .env.example." >&2
            echo "       Edita .env con la BD y SECRET_KEY/X_VECTOR antes de usar." >&2
        else
            echo "AVISO: no existe .env; el servidor puede fallar al conectar a la BD." >&2
        fi
    fi
    echo "==> Arrancando nfs_server (Ctrl+C para detener) ..."
    exec ./build/nfs_server
}

# ---------------------------------------------------------------------------

update_submodules

if [ "$SKIP_DEPS" -eq 0 ]; then
    if [ "$FORCE_DEPS" -eq 1 ] || ! have_deps; then
        install_deps
    else
        echo "==> Dependencias del sistema: ya están instaladas"
    fi
fi

check_vendor
build

if [ "$BUILD_ONLY" -eq 1 ]; then
    echo "==> Compilación lista en build/nfs_server"
    exit 0
fi
run_server
