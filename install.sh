#!/usr/bin/env bash
set -Eeuo pipefail

INSTALL_DIR="/opt/haproxy-manager"
SERVICE_USER="haproxy-manager"
SERVICE_GROUP="haproxy-manager"
SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PORT_ARG=""
NON_INTERACTIVE=false
ASSUME_YES=false
WAS_ACTIVE=false
ENV_TMP=""
TLS_ARG=""

usage() {
    cat <<'EOF'
HAProxy Manager installer

Usage:
  sudo bash install.sh [PORT]
  sudo bash install.sh [--port PORT] [--non-interactive] [--yes]

Options:
  --port PORT          Web UI port (default: existing value or 8888)
  --tls                Serve the Web UI over HTTPS (default for new installations)
  --no-tls             Serve the Web UI over plain HTTP
  --non-interactive    Do not read from the terminal
  --yes, -y            Confirm installation/update
  --help, -h           Show this help

The installer always uses /opt/haproxy-manager. On updates it creates a backup
and preserves data/, including the SQLite database, certificates and backups.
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
    docs/STORAGE.md docs/MONITORING.md docs/ACCESS.md
)
for file in "${required_files[@]}"; do
    [[ -f "$SOURCE_DIR/$file" ]] || die "installation source is incomplete: missing $SOURCE_DIR/$file"
done

if [[ "$SOURCE_DIR" != "$INSTALL_DIR" &&
      -d "$INSTALL_DIR" &&
      -n "$(find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 -print -quit)" &&
      ! -f "$INSTALL_DIR/app/main.py" ]]; then
    die "$INSTALL_DIR is not empty and is not a recognized HAProxy Manager installation"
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
    printf 'HAProxy Manager %s\n\n' "${ACTION,,}" > /dev/tty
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

echo "=== HAProxy Manager Installer ==="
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

on_error() {
    status=$?
    [[ -z "$ENV_TMP" ]] || rm -f -- "$ENV_TMP"
    echo "Installation failed (exit $status)." >&2
    if [[ "$WAS_ACTIVE" == true ]]; then
        echo "Attempting to start the previous HAProxy Manager service..." >&2
        systemctl restart haproxy-manager >/dev/null 2>&1 || true
    fi
    exit "$status"
}
trap on_error ERR

echo "[1/9] Installing system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
    ca-certificates curl haproxy python3 python3-venv openssl certbot \
    python3-certbot-dns-cloudflare sudo rsync \
    > /dev/null
certbot plugins 2>/dev/null | grep -q 'dns-cloudflare' ||
    die "Certbot Cloudflare plugin was installed but is not available"

echo "[2/9] Creating service account and directories..."
if ! getent group "$SERVICE_GROUP" >/dev/null; then
    groupadd --system "$SERVICE_GROUP"
fi
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --gid "$SERVICE_GROUP" --home-dir "$INSTALL_DIR" \
        --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

install -d -m 0755 -o root -g root "$INSTALL_DIR"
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

if [[ "$ACTION" == "Update" ]]; then
    BACKUP_ROOT="/var/backups/haproxy-manager"
    install -d -m 0700 -o root -g root "$BACKUP_ROOT"
    BACKUP_DIR="$(mktemp -d "$BACKUP_ROOT/pre-update-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")"
    echo "[3/9] Backing up the existing installation to $BACKUP_DIR..."
    tar --exclude='./venv' --exclude='./data/tmp' --exclude='./.git' \
        -czf "$BACKUP_DIR/project.tar.gz" -C "$INSTALL_DIR" .
    chmod 0600 "$BACKUP_DIR/project.tar.gz"
    if [[ -f "$INSTALL_DIR/data/haproxy_manager.db" && -x "$INSTALL_DIR/venv/bin/python" ]]; then
        "$INSTALL_DIR/venv/bin/python" - \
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
else
    echo "[3/9] No previous installation to back up."
fi

if [[ "$SOURCE_DIR" != "$INSTALL_DIR" ]]; then
    [[ "$WAS_ACTIVE" == false ]] || systemctl stop haproxy-manager
    echo "[4/9] Copying application files..."
    rsync -a --delete \
        --exclude '/data/' \
        --exclude '/venv/' \
        --exclude '/.git' \
        --exclude '/.env' \
        "$SOURCE_DIR/" "$INSTALL_DIR/"
else
    echo "[4/9] Application files are already in $INSTALL_DIR."
fi

echo "[5/9] Creating Python environment..."
if [[ ! -x "$INSTALL_DIR/venv/bin/python" ]]; then
    python3 -m venv "$INSTALL_DIR/venv"
fi
"$INSTALL_DIR/venv/bin/pip" install -q -r "$INSTALL_DIR/requirements.lock"

echo "[6/9] Installing privileged helper..."
install -o root -g root -m 0755 \
    "$INSTALL_DIR/scripts/haproxy-manager-privileged" \
    /usr/local/sbin/haproxy-manager-privileged
install -o root -g root -m 0440 \
    "$INSTALL_DIR/deploy/haproxy-manager.sudoers" \
    /etc/sudoers.d/haproxy-manager
install -o root -g root -m 0755 \
    "$INSTALL_DIR/scripts/haproxy-managerctl" \
    /usr/local/sbin/haproxy-managerctl
visudo -cf /etc/sudoers.d/haproxy-manager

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
find "$INSTALL_DIR/data/backups" -type f -exec chmod 0600 {} +
if [[ -d "$INSTALL_DIR/data/tls" ]]; then
    find "$INSTALL_DIR/data/tls" -type f -exec chmod 0600 {} +
fi
find "$INSTALL_DIR/data/certs" -type f -name 'privkey.pem' -exec chmod 0600 {} +
find "$INSTALL_DIR/data/certs" -type f -name 'combined.pem' -exec chmod 0600 {} +
find "$INSTALL_DIR/data/certs" -type f -name 'fullchain.pem' -exec chmod 0644 {} +
if [[ -f /etc/haproxy/haproxy.cfg ]]; then
    chown root:"$SERVICE_GROUP" /etc/haproxy/haproxy.cfg
    chmod 0640 /etc/haproxy/haproxy.cfg
fi

echo "[8/9] Installing systemd service..."
install -o root -g root -m 0644 \
    "$INSTALL_DIR/deploy/haproxy-manager.service" \
    /etc/systemd/system/haproxy-manager.service
ENV_FILE="/etc/default/haproxy-manager"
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
        /usr/local/sbin/haproxy-managerctl user create < /dev/tty > /dev/tty
        AUTH_CONFIGURED=true
    fi
fi

systemctl daemon-reload
systemctl enable haproxy-manager >/dev/null

echo "[9/9] Starting service and checking the API..."
systemctl restart haproxy-manager
READY=false
for _ in {1..20}; do
    if curl -fsSk --max-time 2 "$SCHEME://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
        READY=true
        break
    fi
    sleep 1
done
if [[ "$READY" == false ]]; then
    systemctl --no-pager --full status haproxy-manager >&2 || true
    journalctl -u haproxy-manager -n 50 --no-pager >&2 || true
    die "service did not become ready on port $PORT"
fi

trap - ERR
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
SERVER_IP="${SERVER_IP:-127.0.0.1}"

echo
echo "=== Installation complete ==="
echo "HAProxy Manager: $SCHEME://$SERVER_IP:$PORT"
if [[ "$TLS" == true ]]; then
    echo "The certificate is self-signed unless HPM_TLS_CERT is set; its fingerprint:"
    openssl x509 -noout -fingerprint -sha256 -in "$INSTALL_DIR/data/tls/cert.pem" 2>/dev/null || true
else
    echo "WARNING: passwords are sent unencrypted. Re-run with --tls to enable HTTPS." >&2
fi
echo "Service account: $SERVICE_USER"
[[ -z "${BACKUP_DIR:-}" ]] || echo "Pre-update backup: $BACKUP_DIR"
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
echo "Documentation:"
echo "  $INSTALL_DIR/docs/AUTHENTICATION.md"
echo "  $INSTALL_DIR/docs/CLI.md"
echo "  $INSTALL_DIR/docs/LOGGING.md"
echo "  $INSTALL_DIR/docs/CERTIFICATES.md"
echo "  $INSTALL_DIR/docs/STORAGE.md"
