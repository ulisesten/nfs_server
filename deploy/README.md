# Servicio systemd (Fedora Server)

Instala `nfs_server` como servicio de arranque automático.

## Instalación rápida

Desde la raíz del repo:

```bash
sudo ./deploy/install-systemd.sh
```

El instalador:

1. Compila con CMake si falta `build/nfs_server`.
2. Crea el usuario de sistema `nfs` (sin login).
3. Instala:
   - `/usr/local/bin/nfs_server`
   - `/opt/nfs_server/.env` (no sobrescribe uno existente)
   - `/opt/nfs_server/public/`
   - `/etc/systemd/system/nfs-server.service`
4. Etiqueta con `restorecon` (SELinux de Fedora).
5. `systemctl enable nfs-server` y `systemctl restart nfs-server`.

## Configuración

Edita el `.env` instalado:

```bash
sudo nano /opt/nfs_server/.env
sudo systemctl restart nfs-server
```

El proceso corre como `nfs`, con `WorkingDirectory=/opt/nfs_server`; el
servidor lee `.env` desde ahí.

## Operación

```bash
systemctl status nfs-server
systemctl restart nfs-server
systemctl stop nfs-server
journalctl -u nfs-server -f
curl -s http://127.0.0.1:8090/healthz
```

El servicio arranca solo en cada boot (`WantedBy=multi-user.target`) y se
reinicia si falla (`Restart=on-failure`).

## Firewalld

El servidor escucha en `0.0.0.0:8090`, pero **no abras ese puerto** si Nginx
hace de reverse proxy en el mismo host:

```nginx
location /api/ { proxy_pass http://127.0.0.1:8090; }
location /ws/  { proxy_pass http://127.0.0.1:8090; ... }
```

Firewalld solo debe exponer `443` (y `80` para la redirección/ACME).
Comprueba con:

```bash
sudo firewall-cmd --list-all
```

## SELinux

Fedora Server suele venir con SELinux enforcing. El instalador ejecuta
`restorecon` sobre el binario y el directorio. Si el servicio falla por SELinux:

```bash
sudo ausearch -m avc -ts recent
sudo journalctl -u nfs-server -n 50
```

Para un binario en `$PATH` (`/usr/local/bin`) el contexto habitual es `bin_t`
y no debería necesitar política extra.

## Desinstalar

```bash
sudo ./deploy/install-systemd.sh --uninstall
```

Desinstala el unit y el binario; conserva `/opt/nfs_server` (datos y `.env`).

## Base de datos

Para que la lista de amigos use las conversaciones, aplica una vez el SP:

```bash
sqlcmd -S <server> -d <base> -i sql/procChatConversacionesCons.sql
```

Sin ese SP, el endpoint cae a la lista de usuarios con `usu_id_public`.
