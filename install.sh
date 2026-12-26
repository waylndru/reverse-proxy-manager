#!/usr/bin/env bash
set -Eeuo pipefail

INSTALL_DIR="/opt/reverse-proxy-manager"
SERVICE_USER="reverse-proxy-manager"
SERVICE_GROUP="reverse-proxy-manager"
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd /  # Python would import modules lying in the directory of the caller
PORT_ARG=""
NON_INTERACTIVE=false
ASSUME_YES=false
SERVER_ARG=""
WAS_ACTIVE=false
ENV_TMP=""
TLS_ARG=""
MANAGED=false
BACKUP_DIR=""
CHANGED=false
FINISHED=false
BACKUP_ROOT="/var/backups/reverse-proxy-manager"
ENV_FILE="/etc/default/reverse-proxy-manager"
SERVER_USER="reverse-proxy-caddy"
SERVER_LIBRARY="/usr/local/lib/reverse-proxy-manager"
SERVER_ETC="/etc/reverse-proxy-manager"
MIN_HAPROXY="2.6"
# Version 3 and older used another name for everything; such an installation is
# taken over. Nothing of it changes until the new service answers.
OLD_NAME="haproxy-manager"
OLD_DIR="/opt/$OLD_NAME"
OLD_ENV="/etc/default/$OLD_NAME"
OLD_BACKUPS="/var/backups/$OLD_NAME"
OLD_DATABASE="haproxy_manager.db"
MOVING=false
MOVING_MARK="$INSTALL_DIR/.moving"  # holds the backup while a move is not finished
UPDATE_MARK="$INSTALL_DIR/.updating"  # the same for an update, and whether the service ran
PREVIOUS_SERVICE="reverse-proxy-manager"
PREVIOUS_DIR="$INSTALL_DIR"
PREVIOUS_ENV="$ENV_FILE"
PREVIOUS_DATABASE="reverse_proxy_manager.db"
MIN_PYTHON="3.10"

usage() {
    cat <<'EOF'
Reverse Proxy Manager installer

Usage:
  sudo bash install.sh [PORT]
  sudo bash install.sh [--port PORT] [--non-interactive] [--yes]

Options:
  --port PORT          Web UI port (default: existing value or 8888)
  --tls                Serve the Web UI over HTTPS (default for new installations)
  --no-tls             Serve the Web UI over plain HTTP
  --server NAME        Web server to manage: haproxy, nginx or caddy (default:
                       haproxy; can be changed later in the Web UI)
  --managed            Manage this server from another one: asks nothing, uses HTTPS,
                       needs no owner account and prints a joining code at the end
  --non-interactive    Do not read from the terminal
  --yes, -y            Confirm installation/update
  --help, -h           Show this help

The installer always uses /opt/reverse-proxy-manager. On updates it creates a backup
and preserves data/, including the SQLite database, certificates and backups.
If the new version does not start, the previous one is put back.
EOF
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

while (($#)); do
    case "$1" in
        --port)
            (($# >= 2)) || die "--port requires a value"
            PORT_ARG="$2"
            shift 2
            ;;
        --tls)
            TLS_ARG=true
            shift
            ;;
        --no-tls)
            TLS_ARG=false
            shift
            ;;
        --server)
            [[ "${2:-}" =~ ^(haproxy|nginx|caddy)$ ]] || die "--server requires haproxy, nginx or caddy"
            SERVER_ARG="$2"
            shift 2
            ;;
        --managed)
            MANAGED=true
            shift
            ;;
        --non-interactive)
            NON_INTERACTIVE=true
            shift
            ;;
        --yes|-y)
            ASSUME_YES=true
            shift
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        [0-9]*)
            [[ -z "$PORT_ARG" ]] || die "port was specified more than once"
            PORT_ARG="$1"
            shift
            ;;
        *)
            die "unknown option: $1 (use --help)"
            ;;
    esac
done
if [[ "$MANAGED" == true ]]; then
    [[ "$TLS_ARG" != false ]] || die "--managed needs HTTPS and cannot be used together with --no-tls"
    NON_INTERACTIVE=true
    ASSUME_YES=true
    TLS_ARG=true
fi

(( EUID == 0 )) || die "run this installer as root (for example: sudo bash install.sh)"

required_files=(
    app/main.py app/models.py app/schemas.py app/engines/haproxy.py app/storage.py app/topology.py app/legacy.py app/ssl_manager.py
    app/database.py app/migrations.py app/auth.py app/auth_routes.py app/cli.py
    app/config_parser.py app/certificate_sets.py app/privileged.py app/__init__.py
    app/restore.py app/server.py app/acme_server.py app/locks.py app/routes/__init__.py
    static/index.html static/css/app.css static/js/app.js static/js/core.js static/vendor/preact-htm.js
    static/css/portal.css static/js/map.js static/js/timebar.js static/fonts/onest-latin.woff2 static/fonts/onest-cyrillic.woff2
    app/containers.py app/container_labels.py scripts/reverse-proxy-containers
    app/changes.py app/dns.py app/conditions.py app/metrics.py app/journal.py requirements.lock scripts/reverse-proxy-manager-privileged
    scripts/reverse-proxy-managerctl
    deploy/reverse-proxy-manager.service deploy/reverse-proxy-manager.sudoers
    LICENSE README.md docs/AUTHENTICATION.md docs/CLI.md docs/LOGGING.md docs/CERTIFICATES.md
    docs/STORAGE.md docs/SERVERS.md docs/MONITORING.md docs/ACCESS.md docs/MOVING.md docs/NODES.md app/nodes.py app/link.py
)
for file in "${required_files[@]}"; do
    [[ -f "$SOURCE_DIR/$file" ]] || die "installation source is incomplete: missing $SOURCE_DIR/$file"
done

if [[ -f "$OLD_DIR/app/main.py" && ( ! -f "$INSTALL_DIR/app/main.py" || -f "$MOVING_MARK" ) ]]; then
    [[ "$SOURCE_DIR" != "$OLD_DIR" && "$SOURCE_DIR" != "$INSTALL_DIR" ]] ||
        die "run the installer from another directory: the program moves from $OLD_DIR to $INSTALL_DIR"
    MOVING=true
    PREVIOUS_SERVICE="$OLD_NAME"
    PREVIOUS_DIR="$OLD_DIR"
    PREVIOUS_ENV="$OLD_ENV"
    PREVIOUS_DATABASE="$OLD_DATABASE"
elif [[ "$SOURCE_DIR" != "$INSTALL_DIR" &&
      -d "$INSTALL_DIR" &&
      -n "$(find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 -print -quit)" &&
      ! -f "$INSTALL_DIR/app/main.py" &&
      ! -f "$INSTALL_DIR/.installing" ]]; then
    die "$INSTALL_DIR is not empty and is not a recognized installation of this manager"
fi

EXISTING_PORT=""
if [[ -r "$PREVIOUS_ENV" ]]; then
    EXISTING_PORT="$(sed -nE "s/^PORT=[\"']?([0-9]{1,5})[\"']?[[:space:]]*\$/\1/p" "$PREVIOUS_ENV" | tail -n 1)"
fi
DEFAULT_PORT="${EXISTING_PORT:-8888}"
PORT="${PORT_ARG:-$DEFAULT_PORT}"
ACTION="Install"
# A first installation that was cut off has nothing to go back to and is simply repeated.
if [[ "$MOVING" == true ]] || { [[ -f "$INSTALL_DIR/app/main.py" ]] &&
   { [[ ! -f "$INSTALL_DIR/.installing" && -f /etc/systemd/system/reverse-proxy-manager.service ]] ||
     systemctl is-active --quiet reverse-proxy-manager 2>/dev/null; }; }; then
    ACTION="Update"
fi
EXISTING_TLS=""
if [[ -r "$PREVIOUS_ENV" ]]; then
    # The same words as in app/server.py, which serves HTTPS when nothing is said.
    # Releases without that file knew plain HTTP only.
    EXISTING_TLS="$(sed -nE "s/^[A-Z]*_TLS=[\"']?([A-Za-z0-9]+)[\"']?[[:space:]]*\$/\1/p" "$PREVIOUS_ENV" | tail -n 1)"
    case "${EXISTING_TLS,,}" in
        1|true|yes|on) EXISTING_TLS=true ;;
        "") [[ -f "$PREVIOUS_DIR/app/server.py" ]] && EXISTING_TLS=true ;;
        *) EXISTING_TLS=false ;;
    esac
fi
TLS="${TLS_ARG:-$EXISTING_TLS}"

if [[ "$NON_INTERACTIVE" == false ]] &&
   { [[ -t 0 ]] || [[ -t 1 ]] || [[ -t 2 ]]; }; then
    printf 'Reverse Proxy Manager %s\n\n' "${ACTION,,}" > /dev/tty
    printf 'Web UI port [%s]: ' "$PORT" > /dev/tty
    IFS= read -r selected_port < /dev/tty || true
    PORT="${selected_port:-$PORT}"
    if [[ -z "$TLS" && "$ACTION" == "Update" ]]; then
        printf 'Serve the Web UI over HTTPS? The URL changes to https:// [Y/n]: ' > /dev/tty
        IFS= read -r selected_tls < /dev/tty || true
        case "${selected_tls:-y}" in
            n|N|no|NO) TLS=false ;;
            *) TLS=true ;;
        esac
    fi
elif [[ "$ASSUME_YES" == false ]]; then
    die "no interactive terminal; add --non-interactive --yes"
fi

[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1 && PORT <= 65535 )) ||
    die "port must be an integer between 1 and 65535"
(( PORT >= 1024 )) || [[ "$PORT" == "$EXISTING_PORT" ]] ||
    die "ports below 1024 are reserved for root, and the manager does not run as root; choose a higher one"

if [[ "$ACTION" == "Update" && -n "$SERVER_ARG" ]]; then
    die "--server is for new installations; use the Web UI or: reverse-proxy-managerctl server use $SERVER_ARG"
fi
if [[ -z "$TLS" ]]; then
    # An unattended update must not change the URL behind the administrator's back.
    [[ "$ACTION" == "Update" ]] && TLS=false || TLS=true
fi
SCHEME=http
[[ "$TLS" == false ]] || SCHEME=https

CURRENT_MANAGER_PORT=false
if [[ "$PORT" == "$EXISTING_PORT" ]] &&
   { systemctl is-active --quiet "$PREVIOUS_SERVICE" 2>/dev/null || [[ -f "$MOVING_MARK" ]]; }; then
    CURRENT_MANAGER_PORT=true
fi
if [[ "$CURRENT_MANAGER_PORT" == false ]] && command -v ss >/dev/null 2>&1; then
    PORT_LISTENERS="$(ss -ltnH "( sport = :$PORT )" 2>/dev/null || true)"
    if [[ -n "$PORT_LISTENERS" ]]; then
        echo "ERROR: TCP port $PORT is already in use:" >&2
        echo "$PORT_LISTENERS" >&2
        exit 1
    fi
fi

echo "=== Reverse Proxy Manager installer ==="
echo "Action:      $ACTION"
echo "Install dir: $INSTALL_DIR"
echo "Web UI:      $SCHEME, port $PORT"
echo "Data:        preserved during updates"
if [[ "$MOVING" == true ]]; then
    echo "Moves from:  $OLD_DIR (its service, command and folders get the new name too)"
fi

if [[ "$ASSUME_YES" == false ]]; then
    printf '\nContinue? [Y/n] ' > /dev/tty
    IFS= read -r answer < /dev/tty || true
    case "${answer:-y}" in
        y|Y|yes|YES) ;;
        *) echo "Cancelled."; exit 0 ;;
    esac
fi

setting() {
    [[ ! -r "$ENV_FILE" ]] || sed -n "s/[[:space:]]*\$//; s/^$1=//p" "$ENV_FILE" | tail -n 1 | tr -d "\"'"
}

service_answers() {
    # Where the service listens, according to its settings file.
    local host port tls scheme=http attempt ENV_FILE="${1:-$ENV_FILE}"
    host="$(setting '[A-Z]*_HOST')"
    port="$(setting PORT)"
    tls="$(setting '[A-Z]*_TLS')"
    case "${tls,,}" in
        ""|1|true|yes|on) scheme=https ;;
    esac
    case "$host" in
        ""|0.0.0.0) host=127.0.0.1 ;;
        ::) host="[::1]" ;;  # listens on IPv6 only
        *:*) host="[$host]" ;;
    esac
    for attempt in {1..30}; do
        if curl -fsSk --noproxy '*' --max-time 2 "$scheme://$host:${port:-8888}/healthz" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

install_system_files() {
    install -o root -g root -m 0755 \
        "$INSTALL_DIR/scripts/reverse-proxy-manager-privileged" \
        /usr/local/sbin/reverse-proxy-manager-privileged
    visudo -cqf "$INSTALL_DIR/deploy/reverse-proxy-manager.sudoers"
    install -o root -g root -m 0440 \
        "$INSTALL_DIR/deploy/reverse-proxy-manager.sudoers" \
        /etc/sudoers.d/reverse-proxy-manager
    install -o root -g root -m 0755 \
        "$INSTALL_DIR/scripts/reverse-proxy-managerctl" \
        /usr/local/sbin/reverse-proxy-managerctl
    install -o root -g root -m 0644 \
        "$INSTALL_DIR/deploy/reverse-proxy-manager.service" \
        /etc/systemd/system/reverse-proxy-manager.service
    # Before systemd 254 these options also forbid sudo, and with it the helper.
    if systemd-run --quiet --collect --wait --pipe -p User="$SERVICE_USER" -p LockPersonality=yes \
        grep -Eq '^NoNewPrivs:\s+1' /proc/self/status 2>/dev/null; then
        sed -Ei '/^(PrivateDevices|ProtectHostname|ProtectClock|ProtectKernel[A-Za-z]*|RestrictRealtime|LockPersonality|MemoryDenyWriteExecute|RestrictAddressFamilies|SystemCallArchitectures)=/d' \
            /etc/systemd/system/reverse-proxy-manager.service
    fi
    # Older versions, which an unsuccessful update puts back, do not have these.
    if [[ -d "$INSTALL_DIR/deploy/units" ]]; then
        install -o root -g root -m 0644 "$INSTALL_DIR"/deploy/units/*.service /etc/systemd/system/
        if [[ -f "$INSTALL_DIR/deploy/units/reverse-proxy-rdp.socket" ]]; then
            install -o root -g root -m 0644 "$INSTALL_DIR/deploy/units/reverse-proxy-rdp.socket" /etc/systemd/system/
        fi
        if [[ -f "$INSTALL_DIR/deploy/units/reverse-proxy-containers.path" ]]; then
            # Waits for Docker, also for one that is installed later, and then reads its list of containers.
            # Whoever has switched that off is not asked again.
            local wanted=true
            [[ ! -f /etc/systemd/system/reverse-proxy-containers.path ]] ||
                systemctl is-enabled --quiet reverse-proxy-containers.path || wanted=false
            install -o root -g root -m 0644 "$INSTALL_DIR/deploy/units/reverse-proxy-containers.path" /etc/systemd/system/
            systemctl daemon-reload
            [[ "$wanted" == false ]] || systemctl enable --quiet --now reverse-proxy-containers.path ||
                echo "  warning: containers of Docker will not be found" >&2
            ! systemctl is-active --quiet reverse-proxy-containers.service ||
                systemctl restart reverse-proxy-containers.service
        elif [[ -f /etc/systemd/system/reverse-proxy-containers.path ]]; then
            systemctl disable --quiet --now reverse-proxy-containers.path reverse-proxy-containers.service 2>/dev/null || true
            rm -f -- /etc/systemd/system/reverse-proxy-containers.{path,service}
        fi
        if [[ -f /etc/systemd/system/reverse-proxy-udp.service ]]; then
            # Starts with HAProxy, and only when there are UDP entries.
            systemctl enable --quiet reverse-proxy-udp.service
        fi
        if [[ -f /etc/systemd/system/reverse-proxy-rdp.socket ]]; then
            # Only the socket waits; the program starts with the first RDP visitor.
            systemctl daemon-reload
            systemctl enable --quiet --now reverse-proxy-rdp.socket ||
                echo "  warning: port 127.0.0.1:8406 is taken, RDP by name will not work" >&2
        fi
        install -d -m 0755 -o root -g root "$SERVER_LIBRARY/keys"
        install -o root -g root -m 0644 "$INSTALL_DIR"/deploy/keys/*.asc "$SERVER_LIBRARY/keys/"
    fi
    systemctl daemon-reload
}

# The configurations of the web servers, as far as there are any.
server_configs() {
    local file
    for file in /etc/haproxy/haproxy.cfg "$SERVER_ETC"/{nginx,caddy,udp}/*.{conf,json}; do
        [[ ! -f "$file" ]] || printf '%s\n' "$file"
    done
}

reload_servers() {
    local unit
    for unit in haproxy reverse-proxy-{nginx,caddy,udp}; do
        ! systemctl is-active --quiet "$unit" || systemctl reload "$unit" || return 1
    done
    # The program for RDP by name reads files that have moved. Remote Desktop
    # clients connect again by themselves.
    ! systemctl is-active --quiet reverse-proxy-rdp.service || systemctl restart reverse-proxy-rdp.service
}

# Files outside the program that the service reads by its group: own_files FROM TO
own_files() {
    local file
    [[ ! -d /var/www/acme ]] || find /var/www/acme -group "$1" -exec chgrp "$2" {} +
    for file in "$(setting RPM_TLS_CERT)" "$(setting RPM_TLS_KEY)"; do
        [[ ! -f "$file" || "$(stat -Lc %G "$file")" != "$1" ]] || chgrp "$2" "$file"
    done
}

# Everything outside the folder of the program that carries the old name.
take_over() {
    local file group files=()
    mapfile -t files < <(server_configs)
    echo "      Taking over the settings, the certificates and the configuration in use..."
    # What somebody allowed the old account to read, such as a certificate of the Web UI.
    for group in $(id -nG "$OLD_NAME" 2>/dev/null); do
        [[ "$group" == "$OLD_NAME" ]] || usermod --append --groups "$group" "$SERVICE_USER"
    done
    own_files "$OLD_NAME" "$SERVICE_GROUP"
    if [[ -d "/etc/letsencrypt/$OLD_NAME" ]]; then
        cp -a "/etc/letsencrypt/$OLD_NAME" /etc/letsencrypt/reverse-proxy-manager
    fi
    for file in /etc/letsencrypt/renewal/*.conf; do
        [[ ! -f "$file" ]] || python3 -I "$INSTALL_DIR/app/legacy.py" settings "$file"
    done
    if [[ -d "/etc/systemd/system/$OLD_NAME.service.d" ]]; then
        cp -a "/etc/systemd/system/$OLD_NAME.service.d" /etc/systemd/system/reverse-proxy-manager.service.d
        find /etc/systemd/system/reverse-proxy-manager.service.d -type f -name '*.conf' \
            -exec python3 -I "$INSTALL_DIR/app/legacy.py" settings {} +
        systemctl daemon-reload
    fi
    ((${#files[@]})) || return 0
    python3 -I "$INSTALL_DIR/app/legacy.py" servers "$INSTALL_DIR/data" "${files[@]}"
    for file in "${files[@]}"; do
        # Readable for the manager as before; the files of Caddy keep their group.
        [[ "$(stat -c %G "$file")" != "$OLD_NAME" ]] || chgrp "$SERVICE_GROUP" "$file"
        case "$file" in
            /etc/haproxy/*) ! systemctl is-active --quiet haproxy || haproxy -c -q -f "$file" ;;
            */nginx/active.conf) ! systemctl is-active --quiet reverse-proxy-nginx || nginx -q -t -c "$file" ;;
            */udp/active.conf) ! systemctl is-active --quiet reverse-proxy-udp || nginx -q -t -c "$file" ;;
        esac
    done
    reload_servers
}

# The new service answers: what is left of the old one goes away. Nothing here may
# undo a finished update, so a leftover is only reported.
remove_old_name() {
    set +e
    rm -f -- "$MOVING_MARK"
    systemctl disable --quiet "$OLD_NAME" 2>/dev/null
    # Not part of the archive, and somebody may have work of their own in it.
    [[ ! -e "$OLD_DIR/.git" ]] || mv "$OLD_DIR/.git" "$BACKUP_DIR/git"
    rm -rf -- "/etc/systemd/system/$OLD_NAME.service" "/etc/systemd/system/$OLD_NAME.service.d" \
        "/etc/sudoers.d/$OLD_NAME" "/usr/local/sbin/$OLD_NAME-privileged" "/usr/local/sbin/${OLD_NAME}ctl" \
        "/etc/letsencrypt/renewal-hooks/deploy/$OLD_NAME" "/etc/letsencrypt/$OLD_NAME" \
        "/run/$OLD_NAME.lock" "/run/haproxy/$OLD_NAME.sock" "$OLD_ENV" "$OLD_DIR"
    systemctl daemon-reload
    systemctl reset-failed "$OLD_NAME" 2>/dev/null
    if [[ -d "$OLD_BACKUPS" ]]; then
        find "$OLD_BACKUPS" -mindepth 1 -maxdepth 1 -exec mv -n -t "$BACKUP_ROOT" {} +
        rmdir "$OLD_BACKUPS"
    fi
    # A program that still ends its last connections does not matter.
    ! id "$OLD_NAME" >/dev/null 2>&1 || userdel --force "$OLD_NAME" 2>/dev/null
    ! getent group "$OLD_NAME" >/dev/null || groupdel "$OLD_NAME"
    set -e
}

# The other way round: the old installation was not touched, so only what was put
# beside it and the shared files have to be undone.
return_to_old_name() {
    local failed=0
    systemctl disable --quiet --now reverse-proxy-manager >/dev/null 2>&1
    ! id "$SERVICE_USER" >/dev/null 2>&1 || own_files "$SERVICE_GROUP" "$OLD_NAME"
    # First the files in use, and only then what they no longer need.
    tar -xpzf "$BACKUP_DIR/system.tar.gz" -C / || return 1
    systemctl disable --quiet --now reverse-proxy-containers.path reverse-proxy-containers.service >/dev/null 2>&1
    rm -f -- /etc/systemd/system/reverse-proxy-containers.{path,service}
    systemctl daemon-reload
    reload_servers || failed=1
    if ((failed == 0)); then
        rm -rf -- /etc/letsencrypt/reverse-proxy-manager "$INSTALL_DIR"
    fi
    rm -rf -- /etc/systemd/system/reverse-proxy-manager.service{,.d} \
        /etc/sudoers.d/reverse-proxy-manager /usr/local/sbin/reverse-proxy-manager{-privileged,ctl} \
        /etc/letsencrypt/renewal-hooks/deploy/reverse-proxy-manager "$ENV_FILE"
    systemctl daemon-reload
    ! id "$SERVICE_USER" >/dev/null 2>&1 || userdel --force "$SERVICE_USER" 2>/dev/null
    if [[ "$WAS_ACTIVE" == true ]]; then
        systemctl start "$OLD_NAME" && service_answers "$OLD_ENV" || failed=1
    fi
    return "$failed"
}

restore_previous() {
    if [[ "$MOVING" == true ]]; then
        # Inside a trap a bare "return" would give the status from before it.
        return_to_old_name && return 0
        return 1
    fi
    # Files of the project, the database and the settings, exactly as they were.
    systemctl stop reverse-proxy-manager >/dev/null 2>&1
    local files="$BACKUP_DIR/restore"
    mkdir -p "$files" &&
        tar -xzf "$BACKUP_DIR/project.tar.gz" -C "$files" --exclude=./data &&
        rsync -a --chown=root:root --delete --exclude '/data/' --exclude '/venv/' --exclude '/venv.*' \
            --exclude '/.git' --exclude '/.env' --exclude '/.updating' "$files/" "$INSTALL_DIR/" || return 1
    rm -rf -- "$files"
    if [[ -d "$INSTALL_DIR/venv.old" ]]; then
        rm -rf -- "$INSTALL_DIR/venv"
        mv "$INSTALL_DIR/venv.old" "$INSTALL_DIR/venv" || return 1
    fi
    if [[ -f "$BACKUP_DIR/reverse_proxy_manager.db" ]]; then
        rm -f -- "$INSTALL_DIR"/data/reverse_proxy_manager.db-{wal,shm,journal}
        install -T -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0600 \
            "$BACKUP_DIR/reverse_proxy_manager.db" "$INSTALL_DIR/data/reverse_proxy_manager.db" || return 1
    fi
    if [[ -f "$BACKUP_DIR/environment" ]]; then
        install -o root -g root -m 0644 "$BACKUP_DIR/environment" "$ENV_FILE" || return 1
    fi
    install_system_files || return 1
    rm -f -- "$UPDATE_MARK"
    [[ "$WAS_ACTIVE" == true ]] || return 0
    systemctl restart reverse-proxy-manager || return 1
    service_answers
}

on_exit() {
    local status=$?
    # A second Ctrl-C must not leave this half done.
    trap '' INT TERM HUP
    [[ -z "$ENV_TMP" ]] || rm -f -- "$ENV_TMP"
    rm -rf -- "$INSTALL_DIR/venv.new"
    [[ "$FINISHED" == false ]] || return 0
    trap - EXIT
    set +e
    (( status != 0 )) || status=1
    echo >&2
    echo "$ACTION failed." >&2
    if [[ "$CHANGED" == true ]]; then
        echo "Putting the previous version back..." >&2
        if restore_previous; then
            echo "The previous version is installed again; nothing was lost." >&2
        else
            echo "That did not work either. The previous version is in $BACKUP_DIR" >&2
        fi
    elif [[ "$WAS_ACTIVE" == true ]]; then
        systemctl start "$PREVIOUS_SERVICE"
        echo "The installed version was not changed." >&2
    fi
    # It was empty before, or the installer would have refused to start.
    [[ -f "$INSTALL_DIR/app/main.py" ]] || rm -rf -- "$INSTALL_DIR"
    exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# An update that was killed left a mixture of two versions. The previous one comes
# back, unless the program was started since then and has newer data.
finish_interrupted_update() {
    local was_active="" database="$INSTALL_DIR/data/reverse_proxy_manager.db"
    { read -r BACKUP_DIR && read -r was_active; } < "$UPDATE_MARK" || true
    if [[ -f "$BACKUP_DIR/project.tar.gz" &&
          ! "$database" -nt "$UPDATE_MARK" && ! "$database-wal" -nt "$UPDATE_MARK" ]]; then
        echo "The last update was interrupted; putting the previous version back first..."
        restore_previous || die "that did not work; the previous version is in $BACKUP_DIR"
        if [[ "$was_active" == true ]]; then
            WAS_ACTIVE=true
            systemctl start reverse-proxy-manager || true
        fi
    fi
    rm -f -- "$UPDATE_MARK"
    BACKUP_DIR=""
}

older_than() {
    [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" != "$2" ]]
}

if [[ -f "$MOVING_MARK" ]]; then
    echo "The last move was interrupted; putting the old version back first..."
    BACKUP_DIR="$(cat "$MOVING_MARK")"
    [[ -f "$BACKUP_DIR/system.tar.gz" ]] || die "the backup $BACKUP_DIR is not complete"
    ! systemctl is-enabled --quiet "$OLD_NAME" || WAS_ACTIVE=true
    return_to_old_name || die "that did not work; the previous version is in $BACKUP_DIR"
    WAS_ACTIVE=false
    BACKUP_DIR=""
elif [[ -f "$UPDATE_MARK" ]]; then
    finish_interrupted_update
fi

echo "[1/9] Checking system packages..."
export DEBIAN_FRONTEND=noninteractive
packages=(
    ca-certificates curl python3 python3-venv openssl openssh-client certbot
    python3-certbot-dns-cloudflare sudo rsync iproute2 procps
)
# Whoever runs another server already does not need HAProxy.
[[ "$ACTION" == "Update" || "${SERVER_ARG:-haproxy}" != haproxy ]] || packages+=(haproxy)
missing=()
for package in "${packages[@]}"; do
    dpkg-query -W -f '${db:Status-Status}\n' "$package" 2>/dev/null | grep -qx installed ||
        missing+=("$package")
done
# Installed packages are left alone: upgrading HAProxy here would restart it.
if ((${#missing[@]})); then
    echo "      Installing: ${missing[*]}"
    apt-get update -qq
    apt-get install -y -qq "${missing[@]}" > /dev/null
fi
certbot plugins 2>/dev/null | grep -q 'dns-cloudflare' ||
    die "Certbot Cloudflare plugin was installed but is not available"
uses_haproxy() {
    [[ "${SERVER_ARG:-haproxy}" == haproxy ]] &&
        ! systemctl is-enabled --quiet reverse-proxy-nginx 2>/dev/null &&
        ! systemctl is-enabled --quiet reverse-proxy-caddy 2>/dev/null
}
if uses_haproxy && command -v haproxy >/dev/null; then
    HAPROXY_VERSION="$(haproxy -v | sed -nE 's/^HA-?Proxy version ([0-9]+\.[0-9]+).*/\1/p' | head -n 1)"
    [[ -n "$HAPROXY_VERSION" ]] || die "cannot tell the version of HAProxy"
    ! older_than "$HAPROXY_VERSION" "$MIN_HAPROXY" ||
        die "HAProxy $MIN_HAPROXY or newer is needed, this system has $HAPROXY_VERSION (see https://haproxy.debian.net)"
fi
PYTHON_VERSION="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
! older_than "$PYTHON_VERSION" "$MIN_PYTHON" ||
    die "Python $MIN_PYTHON or newer is needed, this system has $PYTHON_VERSION"

echo "[2/9] Creating service account and directories..."
if ! getent group "$SERVICE_GROUP" >/dev/null; then
    groupadd --system "$SERVICE_GROUP"
fi
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --gid "$SERVICE_GROUP" --home-dir "$INSTALL_DIR" \
        --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

# Caddy runs as an account of its own. The manager reads what Caddy was given.
if ! id "$SERVER_USER" >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "/var/lib/$SERVER_USER" \
        --no-create-home --shell /usr/sbin/nologin "$SERVER_USER"
fi
usermod --append --groups "$SERVER_USER" "$SERVICE_USER"

install -d -m 0755 -o root -g root "$INSTALL_DIR" "$SERVER_ETC" "$SERVER_ETC/nginx" "$SERVER_ETC/caddy" "$SERVER_ETC/udp"
# Tells a first installation that was cut off from a folder of somebody else.
[[ "$ACTION" == Update ]] || touch "$INSTALL_DIR/.installing"
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_GROUP" "$INSTALL_DIR/data"
# In there the service decides what a name is, so root would follow its symlinks.
runuser -u "$SERVICE_USER" -- mkdir -p -m 0750 \
    "$INSTALL_DIR/data/certs" \
    "$INSTALL_DIR/data/backups" \
    "$INSTALL_DIR/data/tmp"
# Also without HAProxy: the service may write there once somebody installs it.
install -d -m 0755 /run/haproxy /etc/haproxy
# Written by Certbot (root), only read by the service.
# While a move may still fail they stay with the old account.
[[ "$MOVING" == true && -d /var/www/acme ]] || install -d -m 0750 -o root -g "$SERVICE_GROUP" \
    /var/www/acme /var/www/acme/.well-known /var/www/acme/.well-known/acme-challenge
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy

if systemctl is-active --quiet "$PREVIOUS_SERVICE" 2>/dev/null; then
    WAS_ACTIVE=true
fi

echo "[3/9] Preparing the Python environment..."
VENV="$INSTALL_DIR/venv"
# An update that was cut off between two renames: this is the only one that works.
[[ -d "$VENV" || ! -d "$VENV.old" ]] || mv "$VENV.old" "$VENV"
rm -rf -- "$INSTALL_DIR/venv.new" "$INSTALL_DIR/venv.old"
if cmp -s "$SOURCE_DIR/requirements.lock" "$VENV/requirements.lock" &&
   "$VENV/bin/python" -c 'import fastapi, pwdlib, sqlalchemy, uvicorn' 2>/dev/null; then
    echo "      Already up to date."
else
    # Built beside the current one, so the manager keeps running meanwhile.
    python3 -m venv "$VENV.new"
    "$VENV.new/bin/python" -m pip install -q --disable-pip-version-check --require-hashes -r "$SOURCE_DIR/requirements.lock"
    cp "$SOURCE_DIR/requirements.lock" "$VENV.new/requirements.lock"
    chmod -R go+rX "$VENV.new"
fi

# Also one that keeps failing and is about to be started again.
! systemctl cat "$PREVIOUS_SERVICE" >/dev/null 2>&1 || systemctl stop "$PREVIOUS_SERVICE"
if [[ "$ACTION" == "Update" ]]; then
    install -d -m 0700 -o root -g root "$BACKUP_ROOT"
    BACKUP_DIR="$(mktemp -d "$BACKUP_ROOT/pre-update-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")"
    echo "[4/9] Backing up the existing installation to $BACKUP_DIR..."
    tar --exclude='./venv' --exclude='./venv.*' --exclude='./data/tmp' --exclude='./.git' \
        -czf "$BACKUP_DIR/project.tar.gz" -C "$PREVIOUS_DIR" .
    chmod 0600 "$BACKUP_DIR/project.tar.gz"
    if [[ -f "$PREVIOUS_DIR/data/$PREVIOUS_DATABASE" ]]; then
        python3 - \
            "$PREVIOUS_DIR/data/$PREVIOUS_DATABASE" \
            "$BACKUP_DIR/$PREVIOUS_DATABASE" <<'PY'
import sqlite3
import sys

source = sqlite3.connect(sys.argv[1])
target = sqlite3.connect(sys.argv[2])
with target:
    source.backup(target)
target.close()
source.close()
PY
        chmod 0600 "$BACKUP_DIR/$PREVIOUS_DATABASE"
    fi
    [[ ! -f "$PREVIOUS_ENV" ]] || install -m 0600 "$PREVIOUS_ENV" "$BACKUP_DIR/environment"
    if [[ "$MOVING" == true ]]; then
        shared=()
        while IFS= read -r file; do
            shared+=("${file#/}")
        done < <(server_configs; find /etc/letsencrypt/renewal /etc/systemd/system -maxdepth 1 -type f \
            \( -name '*.conf' -o -name 'reverse-proxy-*' \) 2>/dev/null)
        (umask 0077; tar -czf "$BACKUP_DIR/system.tar.gz" -C / --files-from <(printf '%s\n' "${shared[@]}"))
    fi
    CHANGED=true
    if [[ "$MOVING" == true ]]; then
        printf '%s\n' "$BACKUP_DIR" > "$MOVING_MARK"
    else
        sync -- "$BACKUP_DIR"/*
        printf '%s\n' "$BACKUP_DIR" "$WAS_ACTIVE" > "$UPDATE_MARK"
    fi
else
    echo "[4/9] No previous installation to back up."
fi

if [[ "$SOURCE_DIR" != "$INSTALL_DIR" ]]; then
    echo "[5/9] Copying application files..."
    rsync -a --chown=root:root --delete \
        --exclude '/data/' \
        --exclude '/venv/' \
        --exclude '/venv.*' \
        --exclude '/.git' \
        --exclude '/.env' \
        --exclude '/.moving' \
        --exclude '/.updating' \
        --exclude '/.installing' \
        --exclude '__pycache__/' \
        "$SOURCE_DIR/" "$INSTALL_DIR/"
    chmod 0755 "$INSTALL_DIR"  # rsync gave it the mode of the source
else
    echo "[5/9] Application files are already in $INSTALL_DIR."
fi
if [[ "$MOVING" == true ]]; then
    cp -a "$OLD_DIR/data/." "$INSTALL_DIR/data/"
    rm -rf -- "$INSTALL_DIR/data/tmp"
    install -d "$INSTALL_DIR/data/tmp"
    chown -R "$SERVICE_USER:$SERVICE_GROUP" "$INSTALL_DIR/data"
    runuser -u "$SERVICE_USER" -- python3 -I - data "$INSTALL_DIR/data" < "$INSTALL_DIR/app/legacy.py"
    if [[ -f "$OLD_ENV" ]]; then
        install -o root -g root -m 0644 "$OLD_ENV" "$ENV_FILE"
        python3 -I "$INSTALL_DIR/app/legacy.py" settings "$ENV_FILE"
    fi
fi
if [[ -d "$VENV.new" ]]; then
    [[ ! -d "$VENV" ]] || mv "$VENV" "$VENV.old"
    mv "$VENV.new" "$VENV"
    # Its scripts, such as bin/pip, name the directory they were made in.
    grep -rlIF "$VENV.new" "$VENV/bin" "$VENV/pyvenv.cfg" | xargs -r sed -i "s|$VENV\.new|$VENV|g"
fi

echo "[6/9] Installing the privileged helper and the systemd service..."
install_system_files

echo "[7/9] Applying file permissions..."
chown -R root:root \
    "$INSTALL_DIR/app" \
    "$INSTALL_DIR/static" \
    "$INSTALL_DIR/scripts" \
    "$INSTALL_DIR/deploy" \
    "$INSTALL_DIR/docs"
find \
    "$INSTALL_DIR/app" \
    "$INSTALL_DIR/static" \
    "$INSTALL_DIR/scripts" \
    "$INSTALL_DIR/deploy" \
    "$INSTALL_DIR/docs" \
    -type d -exec chmod 0755 {} +
find \
    "$INSTALL_DIR/app" \
    "$INSTALL_DIR/static" \
    "$INSTALL_DIR/scripts" \
    "$INSTALL_DIR/deploy" \
    "$INSTALL_DIR/docs" \
    -type f -exec chmod 0644 {} +
chmod 0755 "$INSTALL_DIR/scripts/reverse-proxy-manager-privileged"
chmod 0755 "$INSTALL_DIR/scripts/reverse-proxy-managerctl"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$INSTALL_DIR/data"
find "$INSTALL_DIR/data" -type d -exec chmod 0750 {} +
find "$INSTALL_DIR/data" -maxdepth 1 -type f -name reverse_proxy_manager.db -exec chmod 0600 {} +
for private in backups tls portal offsite; do
    if [[ -d "$INSTALL_DIR/data/$private" ]]; then
        find "$INSTALL_DIR/data/$private" -type f -exec chmod 0600 {} +
    fi
done
find "$INSTALL_DIR/data/certs" -type f -name 'privkey.pem' -exec chmod 0600 {} +
find "$INSTALL_DIR/data/certs" -type f -name 'combined.pem' -exec chmod 0600 {} +
find "$INSTALL_DIR/data/certs" -type f -name 'fullchain.pem' -exec chmod 0644 {} +
if [[ -f /etc/haproxy/haproxy.cfg ]]; then
    chown root:"$SERVICE_GROUP" /etc/haproxy/haproxy.cfg
    chmod 0640 /etc/haproxy/haproxy.cfg
fi

echo "[8/9] Saving the settings of the service..."
ENV_TMP="$(mktemp /tmp/reverse-proxy-manager-env.XXXXXX)"
if [[ -f "$ENV_FILE" ]]; then
    grep -vE '^(PORT|RPM_TLS)=' "$ENV_FILE" > "$ENV_TMP" || true
fi
printf 'PORT=%s\nRPM_TLS=%s\n' "$PORT" "$TLS" >> "$ENV_TMP"
install -o root -g root -m 0644 "$ENV_TMP" "$ENV_FILE"
rm -f -- "$ENV_TMP"
ENV_TMP=""
/usr/local/sbin/reverse-proxy-manager-privileged install-hook
[[ "$MOVING" == false ]] || take_over
# From before the helper kept a list of its own; Certbot's own files prove what belongs there.
/usr/local/sbin/reverse-proxy-manager-privileged enrol-lineages ||
    echo "WARNING: not every certificate could be entered; look at the renewals under Certificates." >&2

AUTH_CONFIGURED=true
if ! /usr/local/sbin/reverse-proxy-managerctl user exists; then
    AUTH_CONFIGURED=false
    if [[ "$NON_INTERACTIVE" == false ]] &&
       { [[ -t 0 ]] || [[ -t 1 ]] || [[ -t 2 ]]; }; then
        echo
        echo "No owner account exists. Create it now."
        if /usr/local/sbin/reverse-proxy-managerctl user create < /dev/tty > /dev/tty; then
            AUTH_CONFIGURED=true
        fi
    fi
fi

systemctl enable reverse-proxy-manager >/dev/null

echo "[9/9] Starting service and checking the API..."
systemctl restart reverse-proxy-manager
if ! service_answers; then
    systemctl --no-pager --full status reverse-proxy-manager >&2 || true
    journalctl -u reverse-proxy-manager -n 50 --no-pager >&2 || true
    die "service did not become ready on port $PORT"
fi

FINISHED=true
rm -f -- "$INSTALL_DIR/.installing" "$UPDATE_MARK"
[[ "$MOVING" == false ]] || remove_old_name
if [[ -n "$SERVER_ARG" && "$SERVER_ARG" != haproxy ]]; then
    /usr/local/sbin/reverse-proxy-managerctl server use "$SERVER_ARG" ||
        echo "WARNING: $SERVER_ARG is not in use yet; choose it in the Web UI under Settings." >&2
fi
rm -rf -- "$VENV.old"
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
SERVER_IP="${SERVER_IP:-127.0.0.1}"

echo
echo "=== $ACTION complete ==="
echo "Reverse Proxy Manager: $SCHEME://$SERVER_IP:$PORT"
if [[ "$TLS" == true && -n "$(setting RPM_TLS_CERT)" ]]; then
    echo "Certificate: $(setting RPM_TLS_CERT)"
elif [[ "$TLS" == true ]]; then
    echo "The certificate is self-signed; its fingerprint:"
    openssl x509 -noout -fingerprint -sha256 -in "$INSTALL_DIR/data/tls/cert.pem" 2>/dev/null || true
else
    echo "WARNING: passwords are sent unencrypted. Re-run with --tls to enable HTTPS." >&2
fi
echo "Service account: $SERVICE_USER"
if [[ "$ACTION" == "Update" ]]; then
    echo "Pre-update backup: $BACKUP_DIR"
    echo "All backups in $BACKUP_ROOT use $(du -sh "$BACKUP_ROOT" | cut -f1); remove the ones you no longer need."
    echo
    if [[ "$MOVING" == true ]]; then
        echo
        echo "Everything is called reverse-proxy-manager now: the service, the folders in /opt and"
        echo "/var/backups, and the command, which is sudo reverse-proxy-managerctl. Please sign in again."
    fi
    echo "The web server still runs its previous configuration. Open Changes in the Web UI:"
    echo "if this version generates something new, it is shown there and waits for Apply."
fi
if [[ "$AUTH_CONFIGURED" == false && "$MANAGED" == true ]]; then
    echo
    echo "There is no owner account here, and the other manager does not need one."
    echo "To sign in on this server as well, create it:"
    echo "  sudo reverse-proxy-managerctl user create"
elif [[ "$AUTH_CONFIGURED" == false ]]; then
    echo
    echo "Authentication is not configured; Web UI access is locked."
    echo "Create the owner account on the server:"
    echo "  sudo reverse-proxy-managerctl user create"
fi
echo
echo "Commands:"
echo "  systemctl status reverse-proxy-manager"
echo "  systemctl restart reverse-proxy-manager"
echo "  journalctl -u reverse-proxy-manager -f"
echo "  sudo reverse-proxy-managerctl --help"
echo
echo "Documentation: $INSTALL_DIR/README.md and $INSTALL_DIR/docs/"
if [[ "$MANAGED" == true ]]; then
    echo
    echo "=== Joining code ==="
    # The command explains the code by itself, outside of what is caught here.
    if JOIN_CODE="$(/usr/local/sbin/reverse-proxy-managerctl join-code)"; then
        echo "The other server must be able to reach port $PORT of this one."
        printf '\n%s\n\n' "$JOIN_CODE"
    else
        echo "WARNING: the manager is installed, but there is no joining code yet. Make one with:" >&2
        echo "  sudo reverse-proxy-managerctl join-code" >&2
    fi
fi
