#!/usr/bin/env bash
set -Eeuo pipefail

INSTALL_DIR="/opt/haproxy-manager"
SERVICE_USER="haproxy-manager"
SERVICE_GROUP="haproxy-manager"
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PORT_ARG=""
NON_INTERACTIVE=false
ASSUME_YES=false
SERVER_ARG=""
WAS_ACTIVE=false
ENV_TMP=""
TLS_ARG=""
BACKUP_DIR=""
CHANGED=false
FINISHED=false
BACKUP_ROOT="/var/backups/haproxy-manager"
ENV_FILE="/etc/default/haproxy-manager"
SERVER_USER="reverse-proxy-caddy"
SERVER_LIBRARY="/usr/local/lib/reverse-proxy-manager"
SERVER_ETC="/etc/reverse-proxy-manager"
MIN_HAPROXY="2.6"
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
  --non-interactive    Do not read from the terminal
  --yes, -y            Confirm installation/update
  --help, -h           Show this help

The installer always uses /opt/haproxy-manager. On updates it creates a backup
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

(( EUID == 0 )) || die "run this installer as root (for example: sudo bash install.sh)"

required_files=(
    app/main.py app/models.py app/schemas.py app/haproxy.py app/ssl_manager.py
    app/database.py app/migrations.py app/auth.py app/auth_routes.py app/cli.py
    app/config_parser.py app/certificate_sets.py app/privileged.py app/__init__.py
    app/restore.py app/server.py app/acme_server.py app/locks.py app/routes/__init__.py
    static/index.html static/css/app.css static/js/app.js static/js/core.js static/vendor/preact-htm.js
    static/css/portal.css static/js/map.js static/js/timebar.js static/fonts/onest-latin.woff2 static/fonts/onest-cyrillic.woff2
    app/changes.py app/conditions.py app/metrics.py app/journal.py requirements.lock scripts/haproxy-manager-privileged
    scripts/haproxy-managerctl
    deploy/haproxy-manager.service deploy/haproxy-manager.sudoers
    README.md docs/AUTHENTICATION.md docs/CLI.md docs/LOGGING.md docs/CERTIFICATES.md
    docs/STORAGE.md docs/SERVERS.md docs/MONITORING.md docs/ACCESS.md
)
for file in "${required_files[@]}"; do
    [[ -f "$SOURCE_DIR/$file" ]] || die "installation source is incomplete: missing $SOURCE_DIR/$file"
done

if [[ "$SOURCE_DIR" != "$INSTALL_DIR" &&
      -d "$INSTALL_DIR" &&
      -n "$(find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 -print -quit)" &&
      ! -f "$INSTALL_DIR/app/main.py" ]]; then
    die "$INSTALL_DIR is not empty and is not a recognized installation of this manager"
fi

EXISTING_PORT=""
if [[ -r /etc/default/haproxy-manager ]]; then
    EXISTING_PORT="$(sed -n 's/^PORT=\([0-9]\{1,5\}\)$/\1/p' /etc/default/haproxy-manager | head -n 1)"
fi
DEFAULT_PORT="${EXISTING_PORT:-8888}"
PORT="${PORT_ARG:-$DEFAULT_PORT}"
ACTION="Install"
[[ -f "$INSTALL_DIR/app/main.py" ]] && ACTION="Update"
EXISTING_TLS=""
if [[ -r /etc/default/haproxy-manager ]]; then
    EXISTING_TLS="$(sed -n 's/^HPM_TLS=\(true\|false\)$/\1/p' /etc/default/haproxy-manager | head -n 1)"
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

if [[ "$ACTION" == "Update" && -n "$SERVER_ARG" ]]; then
    die "--server is for new installations; use the Web UI or: haproxy-managerctl server use $SERVER_ARG"
fi
if [[ -z "$TLS" ]]; then
    # An unattended update must not change the URL behind the administrator's back.
    [[ "$ACTION" == "Update" ]] && TLS=false || TLS=true
fi
SCHEME=http
[[ "$TLS" == false ]] || SCHEME=https

CURRENT_MANAGER_PORT=false
if [[ "$PORT" == "$EXISTING_PORT" ]] &&
   systemctl is-active --quiet haproxy-manager 2>/dev/null; then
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

if [[ "$ASSUME_YES" == false ]]; then
    printf '\nContinue? [Y/n] ' > /dev/tty
    IFS= read -r answer < /dev/tty || true
    case "${answer:-y}" in
        y|Y|yes|YES) ;;
        *) echo "Cancelled."; exit 0 ;;
    esac
fi

setting() {
    [[ ! -r "$ENV_FILE" ]] || sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1 | tr -d "\"'"
}

service_answers() {
    # Where the service listens, according to its settings file.
    local host port scheme=http attempt
    host="$(setting HPM_HOST)"
    port="$(setting PORT)"
    [[ "$(setting HPM_TLS)" == false ]] || scheme=https
    case "$host" in
        ""|0.0.0.0|::) host=127.0.0.1 ;;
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
        "$INSTALL_DIR/scripts/haproxy-manager-privileged" \
        /usr/local/sbin/haproxy-manager-privileged
    visudo -cqf "$INSTALL_DIR/deploy/haproxy-manager.sudoers"
    install -o root -g root -m 0440 \
        "$INSTALL_DIR/deploy/haproxy-manager.sudoers" \
        /etc/sudoers.d/haproxy-manager
    install -o root -g root -m 0755 \
        "$INSTALL_DIR/scripts/haproxy-managerctl" \
        /usr/local/sbin/haproxy-managerctl
    install -o root -g root -m 0644 \
        "$INSTALL_DIR/deploy/haproxy-manager.service" \
        /etc/systemd/system/haproxy-manager.service
    # Before systemd 254 these options also forbid sudo, and with it the helper.
    if systemd-run --quiet --collect --wait --pipe -p User="$SERVICE_USER" -p LockPersonality=yes \
        grep -Eq '^NoNewPrivs:\s+1' /proc/self/status 2>/dev/null; then
        sed -Ei '/^(PrivateDevices|ProtectHostname|ProtectClock|ProtectKernel[A-Za-z]*|RestrictRealtime|LockPersonality|MemoryDenyWriteExecute|RestrictAddressFamilies|SystemCallArchitectures)=/d' \
            /etc/systemd/system/haproxy-manager.service
    fi
    # Older versions, which an unsuccessful update puts back, do not have these.
    if [[ -d "$INSTALL_DIR/deploy/units" ]]; then
        install -o root -g root -m 0644 "$INSTALL_DIR"/deploy/units/*.service /etc/systemd/system/
        if [[ -f "$INSTALL_DIR/deploy/units/reverse-proxy-rdp.socket" ]]; then
            install -o root -g root -m 0644 "$INSTALL_DIR/deploy/units/reverse-proxy-rdp.socket" /etc/systemd/system/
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

restore_previous() {
    # Files of the project, the database and the settings, exactly as they were.
    systemctl stop haproxy-manager >/dev/null 2>&1
    local files="$BACKUP_DIR/restore"
    mkdir -p "$files" &&
        tar -xzf "$BACKUP_DIR/project.tar.gz" -C "$files" --exclude=./data &&
        rsync -a --delete --exclude '/data/' --exclude '/venv/' --exclude '/venv.*' \
            --exclude '/.git' --exclude '/.env' "$files/" "$INSTALL_DIR/" || return 1
    rm -rf -- "$files"
    if [[ -d "$INSTALL_DIR/venv.old" ]]; then
        rm -rf -- "$INSTALL_DIR/venv"
        mv "$INSTALL_DIR/venv.old" "$INSTALL_DIR/venv" || return 1
    fi
    if [[ -f "$BACKUP_DIR/haproxy_manager.db" ]]; then
        rm -f -- "$INSTALL_DIR"/data/haproxy_manager.db-{wal,shm,journal}
        install -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0600 \
            "$BACKUP_DIR/haproxy_manager.db" "$INSTALL_DIR/data/haproxy_manager.db" || return 1
    fi
    if [[ -f "$BACKUP_DIR/environment" ]]; then
        install -o root -g root -m 0644 "$BACKUP_DIR/environment" "$ENV_FILE" || return 1
    fi
    install_system_files || return 1
    [[ "$WAS_ACTIVE" == true ]] || return 0
    systemctl restart haproxy-manager || return 1
    service_answers
}

on_exit() {
    local status=$?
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
        systemctl start haproxy-manager
        echo "The installed version was not changed." >&2
    fi
    exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

older_than() {
    [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" != "$2" ]]
}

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
if command -v haproxy >/dev/null; then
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
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_GROUP" \
    "$INSTALL_DIR/data" \
    "$INSTALL_DIR/data/certs" \
    "$INSTALL_DIR/data/backups" \
    "$INSTALL_DIR/data/tmp"
install -d -m 0755 /run/haproxy
# Written by Certbot (root), only read by the service.
install -d -m 0750 -o root -g "$SERVICE_GROUP" \
    /var/www/acme /var/www/acme/.well-known /var/www/acme/.well-known/acme-challenge
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy

if systemctl is-active --quiet haproxy-manager 2>/dev/null; then
    WAS_ACTIVE=true
fi

echo "[3/9] Preparing the Python environment..."
VENV="$INSTALL_DIR/venv"
rm -rf -- "$INSTALL_DIR/venv.new" "$INSTALL_DIR/venv.old"
if cmp -s "$SOURCE_DIR/requirements.lock" "$VENV/requirements.lock" &&
   "$VENV/bin/python" -c 'import fastapi, pwdlib, sqlalchemy, uvicorn' 2>/dev/null; then
    echo "      Already up to date."
else
    # Built beside the current one, so the manager keeps running meanwhile.
    python3 -m venv "$VENV.new"
    "$VENV.new/bin/python" -m pip install -q --disable-pip-version-check -r "$SOURCE_DIR/requirements.lock"
    cp "$SOURCE_DIR/requirements.lock" "$VENV.new/requirements.lock"
    chmod -R go+rX "$VENV.new"
fi

[[ "$WAS_ACTIVE" == false ]] || systemctl stop haproxy-manager
if [[ "$ACTION" == "Update" ]]; then
    install -d -m 0700 -o root -g root "$BACKUP_ROOT"
    BACKUP_DIR="$(mktemp -d "$BACKUP_ROOT/pre-update-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")"
    echo "[4/9] Backing up the existing installation to $BACKUP_DIR..."
    tar --exclude='./venv' --exclude='./venv.*' --exclude='./data/tmp' --exclude='./.git' \
        -czf "$BACKUP_DIR/project.tar.gz" -C "$INSTALL_DIR" .
    chmod 0600 "$BACKUP_DIR/project.tar.gz"
    if [[ -f "$INSTALL_DIR/data/haproxy_manager.db" ]]; then
        python3 - \
            "$INSTALL_DIR/data/haproxy_manager.db" \
            "$BACKUP_DIR/haproxy_manager.db" <<'PY'
import sqlite3
import sys

source = sqlite3.connect(sys.argv[1])
target = sqlite3.connect(sys.argv[2])
with target:
    source.backup(target)
target.close()
source.close()
PY
        chmod 0600 "$BACKUP_DIR/haproxy_manager.db"
    fi
    [[ ! -f "$ENV_FILE" ]] || install -m 0600 "$ENV_FILE" "$BACKUP_DIR/environment"
    CHANGED=true
else
    echo "[4/9] No previous installation to back up."
fi

if [[ "$SOURCE_DIR" != "$INSTALL_DIR" ]]; then
    echo "[5/9] Copying application files..."
    rsync -a --delete \
        --exclude '/data/' \
        --exclude '/venv/' \
        --exclude '/venv.*' \
        --exclude '/.git' \
        --exclude '/.env' \
        --exclude '__pycache__/' \
        "$SOURCE_DIR/" "$INSTALL_DIR/"
else
    echo "[5/9] Application files are already in $INSTALL_DIR."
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
chmod 0755 "$INSTALL_DIR/scripts/haproxy-manager-privileged"
chmod 0755 "$INSTALL_DIR/scripts/haproxy-managerctl"
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$INSTALL_DIR/data"
find "$INSTALL_DIR/data" -type d -exec chmod 0750 {} +
if [[ -f "$INSTALL_DIR/data/haproxy_manager.db" ]]; then
    chmod 0600 "$INSTALL_DIR/data/haproxy_manager.db"
fi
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
ENV_TMP="$(mktemp /tmp/haproxy-manager-env.XXXXXX)"
if [[ -f "$ENV_FILE" ]]; then
    grep -vE '^(PORT|HPM_TLS)=' "$ENV_FILE" > "$ENV_TMP" || true
fi
printf 'PORT=%s\nHPM_TLS=%s\n' "$PORT" "$TLS" >> "$ENV_TMP"
install -o root -g root -m 0644 "$ENV_TMP" "$ENV_FILE"
rm -f -- "$ENV_TMP"
ENV_TMP=""
/usr/local/sbin/haproxy-manager-privileged install-hook

AUTH_CONFIGURED=true
if ! /usr/local/sbin/haproxy-managerctl user exists; then
    AUTH_CONFIGURED=false
    if [[ "$NON_INTERACTIVE" == false ]] &&
       { [[ -t 0 ]] || [[ -t 1 ]] || [[ -t 2 ]]; }; then
        echo
        echo "No owner account exists. Create it now."
        if /usr/local/sbin/haproxy-managerctl user create < /dev/tty > /dev/tty; then
            AUTH_CONFIGURED=true
        fi
    fi
fi

systemctl enable haproxy-manager >/dev/null

echo "[9/9] Starting service and checking the API..."
systemctl restart haproxy-manager
if ! service_answers; then
    systemctl --no-pager --full status haproxy-manager >&2 || true
    journalctl -u haproxy-manager -n 50 --no-pager >&2 || true
    die "service did not become ready on port $PORT"
fi

FINISHED=true
if [[ -n "$SERVER_ARG" && "$SERVER_ARG" != haproxy ]]; then
    /usr/local/sbin/haproxy-managerctl server use "$SERVER_ARG" ||
        echo "WARNING: $SERVER_ARG is not in use yet; choose it in the Web UI under Settings." >&2
fi
rm -rf -- "$VENV.old"
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
SERVER_IP="${SERVER_IP:-127.0.0.1}"

echo
echo "=== $ACTION complete ==="
echo "Reverse Proxy Manager: $SCHEME://$SERVER_IP:$PORT"
if [[ "$TLS" == true && -n "$(setting HPM_TLS_CERT)" ]]; then
    echo "Certificate: $(setting HPM_TLS_CERT)"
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
    echo "The web server still runs its previous configuration. Open Changes in the Web UI:"
    echo "if this version generates something new, it is shown there and waits for Apply."
fi
if [[ "$AUTH_CONFIGURED" == false ]]; then
    echo
    echo "Authentication is not configured; Web UI access is locked."
    echo "Create the owner account on the server:"
    echo "  sudo haproxy-managerctl user create"
fi
echo
echo "Commands:"
echo "  systemctl status haproxy-manager"
echo "  systemctl restart haproxy-manager"
echo "  journalctl -u haproxy-manager -f"
echo "  sudo haproxy-managerctl --help"
echo
echo "Documentation: $INSTALL_DIR/README.md and $INSTALL_DIR/docs/"
