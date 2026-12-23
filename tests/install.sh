#!/usr/bin/env bash
# Installs an old release, updates it and breaks an update on purpose.
# Only for a machine that is thrown away afterwards:
#   sudo HPM_DISPOSABLE=yes bash tests/install.sh [OLD_RELEASE]
set -Eeuo pipefail
[[ "${HPM_DISPOSABLE:-}" == yes && ! -e /opt/haproxy-manager ]] || {
    echo "This changes the whole system; run it on a disposable machine" >&2
    exit 1
}
OLD="${1:-v2.0.0}"
SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/haproxy-manager
PASSWORD="Install-test-1!"
WORK="$(mktemp -d)"
trap 'echo "FAILED at line $LINENO" >&2; journalctl -u haproxy-manager -n 40 --no-pager >&2' ERR

step() { printf '\n##### %s %s\n' "$(date +%T)" "$*"; }
version() { sed -n 's/^app = FastAPI(.*version="\([^"]*\)".*/\1/p' "$1/app/main.py"; }
healthy() { curl -fsSk --max-time 5 "$1://127.0.0.1:8888/healthz" | grep -q ok; }
sign_in() {
    rm -f "$WORK/jar"
    curl -fsSk -c "$WORK/jar" -H 'Content-Type: application/json' \
        -d "{\"username\":\"owner\",\"password\":\"$PASSWORD\"}" "$1://127.0.0.1:8888/api/auth/login" >/dev/null
}
# Runs a command and answers its questions the way a person at the terminal would.
at_terminal() {
    timeout 240 python3 - "$@" <<'PY'
import os, pty, sys

pid, terminal = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", "-c", sys.argv[1]])
seen = b""
for question, answer in zip(sys.argv[2::2], sys.argv[3::2]):
    while question.encode() not in seen:
        seen += os.read(terminal, 1024)
    seen = seen.split(question.encode(), 1)[1]
    os.write(terminal, answer.encode() + b"\n")
try:
    while os.read(terminal, 1024):
        pass
except OSError:
    pass
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PY
}
# The service added before the update is still there and the interface works.
data_kept() {
    sign_in "$1"
    curl -fsSk -b "$WORK/jar" "$1://127.0.0.1:8888/api/backends" | grep -q '"name":"kept-service"'
}

step "One-line installation of $OLD"
HPM_REF="$OLD" bash -s -- --non-interactive --yes < "$SOURCE/bootstrap.sh"
healthy https
[[ "$(version $APP)" == "${OLD#v}" ]]
at_terminal 'haproxy-managerctl user create --username owner --display-name Owner' \
    'New password: ' "$PASSWORD" 'Confirm password: ' "$PASSWORD"
sign_in https
CSRF="$(awk '$6 == "hpm_csrf" {print $7}' "$WORK/jar")"
curl -fsSk -b "$WORK/jar" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
    -d '{"name":"kept-service","mode":"http","balance":"roundrobin","servers":[{"name":"one","address":"192.0.2.1","port":80}]}' \
    https://127.0.0.1:8888/api/backends >/dev/null
data_kept https
echo 'HPM_HSTS=false' >> /etc/default/haproxy-manager
haproxy_started="$(systemctl show -p ActiveEnterTimestampMonotonic --value haproxy)"

step "Update to this version"
bash "$SOURCE/install.sh" --non-interactive --yes
healthy https
[[ "$(version $APP)" == "$(version "$SOURCE")" ]]
data_kept https
grep -qx 'HPM_HSTS=false' /etc/default/haproxy-manager
[[ "$(systemctl show -p User --value haproxy-manager)" == haproxy-manager ]]
[[ "$(systemctl show -p ActiveEnterTimestampMonotonic --value haproxy)" == "$haproxy_started" ]]
[[ ! -e $APP/venv.old && ! -e $APP/venv.new ]]
$APP/venv/bin/pip --version > /dev/null
systemctl is-active --quiet reverse-proxy-rdp.socket

step "The privileged helper works and refuses foreign directives"
runuser -u haproxy-manager -- sudo -n /usr/local/sbin/haproxy-manager-privileged check < /etc/haproxy/haproxy.cfg
if printf 'global\n lua-load /tmp/x.lua\n' |
   runuser -u haproxy-manager -- sudo -n /usr/local/sbin/haproxy-manager-privileged check; then
    false
fi

step "The documented way back to the older version, and forward again"
BACKUP="$(ls -d /var/backups/haproxy-manager/pre-update-* | head -n 1)"
mkdir "$WORK/previous"
tar -xzf "$BACKUP/project.tar.gz" -C "$WORK/previous" --exclude=./data
bash "$WORK/previous/install.sh" --non-interactive --yes > /dev/null
systemctl stop haproxy-manager
install -o haproxy-manager -g haproxy-manager -m 0600 \
    "$BACKUP/haproxy_manager.db" $APP/data/haproxy_manager.db
systemctl start haproxy-manager
for _ in {1..20}; do ! healthy https 2>/dev/null || break; sleep 1; done
[[ "$(version $APP)" == "${OLD#v}" ]]
data_kept https
bash "$SOURCE/install.sh" --non-interactive --yes > /dev/null
data_kept https

step "An update that does not start is undone"
cp -r "$SOURCE" "$WORK/broken"
sed -i 's/^app = FastAPI(.*/raise RuntimeError("broken on purpose")/' "$WORK/broken/app/main.py"
echo '# changed' >> "$WORK/broken/requirements.lock"
sed -i 's/{1\.\.30}/{1..8}/' "$WORK/broken/install.sh"
if bash "$WORK/broken/install.sh" --non-interactive --yes > "$WORK/log" 2>&1; then false; fi
tail -n 4 "$WORK/log"
grep -q "previous version is installed again" "$WORK/log"
healthy https
[[ "$(version $APP)" == "$(version "$SOURCE")" ]]
data_kept https
[[ ! -e $APP/venv.old && ! -e $APP/venv.new ]]

step "An update that cannot get its packages changes nothing"
echo 'no-such-package-hpm==1.0' >> "$WORK/broken/requirements.lock"
running="$(systemctl show -p MainPID --value haproxy-manager)"
if bash "$WORK/broken/install.sh" --non-interactive --yes > "$WORK/log" 2>&1; then false; fi
tail -n 2 "$WORK/log"
[[ "$(systemctl show -p MainPID --value haproxy-manager)" == "$running" ]]
healthy https

step "Switch to plain HTTP, then keep it"
bash "$SOURCE/install.sh" --non-interactive --yes --no-tls > /dev/null
healthy http
bash "$SOURCE/install.sh" --non-interactive --yes > /dev/null
healthy http
data_kept http

step "A listen address of its own is not mistaken for a failure"
echo 'HPM_HOST=127.0.0.2' >> /etc/default/haproxy-manager
bash "$SOURCE/install.sh" --non-interactive --yes > /dev/null
curl -fsS http://127.0.0.2:8888/healthz

step "A new installation of this version, answering its questions"
systemctl disable -q --now haproxy-manager
rm -rf "$APP" /etc/default/haproxy-manager
at_terminal "bash $SOURCE/install.sh" 'port [8888]: ' '' 'Continue? [Y/n] ' '' \
    'Username [admin]: ' owner 'Display name [Administrator]: ' '' \
    'New password: ' "$PASSWORD" 'Confirm password: ' "$PASSWORD"
healthy https
sign_in https

step "Hand the sites to nginx, to Caddy and back, update every server in use"
timeout 900 python3 -u "$SOURCE/tests/servers.py" owner "$PASSWORD"
haproxy-managerctl server status

step "The three servers answer the same way"
systemctl stop haproxy-manager haproxy
# A network and data of its own; nothing of the machine is touched.
timeout 200 unshare --net --mount bash -c "
    mount -t tmpfs tmpfs $APP/data
    HPM_DISPOSABLE=yes HPM_DISABLE_COLLECTORS=1 $APP/venv/bin/python -B $SOURCE/tests/engines.py"
systemctl start haproxy haproxy-manager

printf '\n\nInstallation and updates work.\n'
