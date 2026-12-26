#!/usr/bin/env bash
# Installs an old release, updates it and breaks an update on purpose.
# Only for a machine that is thrown away afterwards:
#   sudo RPM_DISPOSABLE=yes bash tests/install.sh [OLD_RELEASE]
set -Eeuo pipefail
[[ "${RPM_DISPOSABLE:-}" == yes && ! -e /opt/reverse-proxy-manager && ! -e /opt/haproxy-manager ]] || {
    echo "This changes the whole system; run it on a disposable machine" >&2
    exit 1
}
OLD="${1:-v2.0.0}"
SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/reverse-proxy-manager
# Releases before 4.0 had another name, which an update takes away.
WAS=haproxy-manager
PASSWORD="Install-test-1!"
WORK="$(mktemp -d)"
trap 'echo "FAILED at line $LINENO" >&2; journalctl -u reverse-proxy-manager -n 40 --no-pager >&2' ERR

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
RPM_REF="$OLD" bash -s -- --non-interactive --yes < "$SOURCE/bootstrap.sh"
healthy https
[[ "$(version /opt/$WAS)" == "${OLD#v}" ]]
at_terminal "${WAS}ctl user create --username owner --display-name Owner" \
    'New password: ' "$PASSWORD" 'Confirm password: ' "$PASSWORD"
sign_in https
CSRF="$(awk '$6 == "hpm_csrf" {print $7}' "$WORK/jar")"
call() {
    curl --fail-with-body -sSk -b "$WORK/jar" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
        "${@:3}" -X "$1" "https://127.0.0.1:8888/api/$2" -o "$WORK/answer" || { cat "$WORK/answer" >&2; return 1; }
    cat "$WORK/answer"
}
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=old.example.com \
    -addext subjectAltName=DNS:old.example.com -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
# Releases before 4.0 lost the line break between the two, hence the comment signs.
python3 -c 'import json, sys; print(json.dumps({"domain": "old.example.com", "cert_pem": open(sys.argv[1]).read() + "#", "key_pem": "#\n" + open(sys.argv[2]).read()}))' \
    "$WORK/cert.pem" "$WORK/key.pem" > "$WORK/upload"
call POST certificates/upload -d "@$WORK/upload" > "$WORK/certificate"
python3 -m http.server 8099 --bind 127.0.0.1 --directory "$WORK/" > /dev/null 2>&1 &
call POST backends -d '{"name":"kept-service","mode":"http","balance":"roundrobin","rate_limit":600,"servers":[{"name":"one","address":"127.0.0.1","port":8099}]}' > "$WORK/service"
number() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["id"])' "$1"; }
call POST frontends -d "{\"name\":\"kept-entry\",\"bind_port\":443,\"mode\":\"http\",\"ssl_enabled\":true,\"ssl_crt_list\":true,\"ssl_certificate_ids\":[$(number "$WORK/certificate")],\"ssl_default_certificate_id\":$(number "$WORK/certificate"),\"default_backend_id\":$(number "$WORK/service")}" > /dev/null
call POST config/apply -d '{}' > /dev/null
# The first releases could only reload a server that was running already.
systemctl restart haproxy
site_opens() { curl -fsSk --max-time 5 --resolve old.example.com:443:127.0.0.1 https://old.example.com/cert.pem | cmp - "$WORK/cert.pem"; }
waits_for_apply() {
    sign_in https
    curl -fsSk -b "$WORK/jar" https://127.0.0.1:8888/api/changes |
        python3 -c 'import json, sys; changes = json.load(sys.stdin); print(changes["diff"] or changes["error"] or ""); sys.exit(not changes["dirty"])'
}
sleep 1
site_opens
data_kept https
echo 'HPM_HSTS=false' >> /etc/default/$WAS
mkdir -p /etc/letsencrypt/$WAS/cloudflare /etc/letsencrypt/renewal /var/backups/$WAS/by-hand
echo secret > /etc/letsencrypt/$WAS/cloudflare/one.ini
printf 'renew_hook = /etc/letsencrypt/renewal-hooks/deploy/%s\ndns_cloudflare_credentials = /etc/letsencrypt/%s/cloudflare/one.ini\n' \
    $WAS $WAS > /etc/letsencrypt/renewal/old.example.com.conf
haproxy_started="$(systemctl show -p ActiveEnterTimestampMonotonic --value haproxy)"
shared() { { find /var/www/acme -exec stat -c "%n %U %G %a" {} +; find /etc/haproxy /etc/letsencrypt /etc/default/$WAS /etc/sudoers.d /opt/$WAS/app -type f -exec sha256sum {} + -exec stat -c '%n %U %G %a' {} +; } | sort; }

step "A failed move to the new name leaves the old version as it was"
shared > "$WORK/before"
cp -r "$SOURCE" "$WORK/broken"
sed -i 's/^app = FastAPI(.*/raise RuntimeError("broken on purpose")/' "$WORK/broken/app/main.py"
sed -i 's/{1\.\.30}/{1..8}/' "$WORK/broken/install.sh"
if bash "$WORK/broken/install.sh" --non-interactive --yes > "$WORK/log" 2>&1; then false; fi
tail -n 4 "$WORK/log"
grep -q "previous version is installed again" "$WORK/log"
shared | diff "$WORK/before" -
[[ ! -e $APP && ! -e /etc/default/reverse-proxy-manager ]]
data_kept https
site_opens
rm -r "$WORK/broken"

step "A move that is killed half-way is put back and done again"
bash "$SOURCE/install.sh" --non-interactive --yes > "$WORK/log" 2>&1 &
until [[ -e $APP/data/reverse_proxy_manager.db ]]; do sleep 0.05; done
kill -9 $!
wait $! || true
site_opens

step "Update to this version, which moves everything to the new name"
git -c init.defaultBranch=x init -q /opt/$WAS 2>/dev/null || mkdir /opt/$WAS/.git
mkdir -p /etc/systemd/system/$WAS.service.d
echo "$(printf '[Service]\nEnvironment=HPM_COOKIE_SECURE=auto\n')" > /etc/systemd/system/$WAS.service.d/own.conf
(while sleep 0.2; do site_opens || echo; done) > "$WORK/gaps" 2>&1 &
watcher=$!
bash "$SOURCE/install.sh" --non-interactive --yes
kill $watcher
[[ ! -s "$WORK/gaps" ]] || { cat "$WORK/gaps"; false; }
healthy https
[[ "$(version $APP)" == "$(version "$SOURCE")" ]]
data_kept https
site_opens
grep -qx 'RPM_HSTS=false' /etc/default/reverse-proxy-manager
[[ "$(systemctl show -p User --value reverse-proxy-manager)" == reverse-proxy-manager ]]
[[ "$(systemctl show -p ActiveEnterTimestampMonotonic --value haproxy)" == "$haproxy_started" ]]
[[ ! -e $APP/venv.old && ! -e $APP/venv.new ]]
$APP/venv/bin/pip --version > /dev/null
systemctl is-active --quiet reverse-proxy-rdp.socket reverse-proxy-containers.path
[[ "$(cat /etc/letsencrypt/reverse-proxy-manager/cloudflare/one.ini)" == secret && -d /var/backups/reverse-proxy-manager/by-hand ]]
# Not a file, account or setting is left with the old name.
leftovers="$(find / -xdev \( -path /proc -o -path /sys -o -path "$SOURCE" -o -path "$WORK" -o -path /var/log -o -path /tmp \) -prune \
    -o -name "*${WAS}*" -print -o -name '*haproxy_manager*' ! -path '/var/backups/*' -print)"
[[ -z "$leftovers" ]] || { echo "$leftovers"; false; }
if grep -rlE "$WAS|(^|[^p])hpm_|HPM_" /etc /run/systemd "$APP/data" --exclude='*-' 2>/dev/null; then false; fi
if id $WAS 2>/dev/null; then false; fi
grep -qx 'Environment=RPM_COOKIE_SECURE=auto' /etc/systemd/system/reverse-proxy-manager.service.d/own.conf
ls -d /var/backups/reverse-proxy-manager/pre-update-*/git
# Older releases wrote the configuration differently; the last one of version 3 did not.
[[ "$OLD" != v3.2.2 ]] || ! waits_for_apply
rm /etc/letsencrypt/renewal/old.example.com.conf

step "The privileged helper works and refuses foreign directives"
runuser -u reverse-proxy-manager -- sudo -n /usr/local/sbin/reverse-proxy-manager-privileged check < /etc/haproxy/haproxy.cfg
if printf 'global\n lua-load /tmp/x.lua\n' |
   runuser -u reverse-proxy-manager -- sudo -n /usr/local/sbin/reverse-proxy-manager-privileged check; then
    false
fi

step "The documented way back to the older version, and forward again"
cp -r "$SOURCE" "$WORK/newer"
sed -i 's/^\(app = FastAPI(.*version=\)"[^"]*"/\1"99.0.0"/' "$WORK/newer/app/main.py"
bash "$WORK/newer/install.sh" --non-interactive --yes > /dev/null
[[ "$(version $APP)" == 99.0.0 ]]
systemctl is-enabled --quiet reverse-proxy-containers.path
BACKUP="$(ls -td /var/backups/reverse-proxy-manager/pre-update-* | head -n 1)"
mkdir "$WORK/previous"
tar -xzf "$BACKUP/project.tar.gz" -C "$WORK/previous" --exclude=./data
bash "$WORK/previous/install.sh" --non-interactive --yes > /dev/null
systemctl stop reverse-proxy-manager
install -o reverse-proxy-manager -g reverse-proxy-manager -m 0600 \
    "$BACKUP/reverse_proxy_manager.db" $APP/data/reverse_proxy_manager.db
systemctl start reverse-proxy-manager
for _ in {1..20}; do ! healthy https 2>/dev/null || break; sleep 1; done
[[ "$(version $APP)" == "$(version "$SOURCE")" ]]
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
echo 'no-such-package-rpm==1.0' >> "$WORK/broken/requirements.lock"
running="$(systemctl show -p MainPID --value reverse-proxy-manager)"
if bash "$WORK/broken/install.sh" --non-interactive --yes > "$WORK/log" 2>&1; then false; fi
tail -n 2 "$WORK/log"
[[ "$(systemctl show -p MainPID --value reverse-proxy-manager)" == "$running" ]]
healthy https

step "An update that is killed half-way is undone before the next one"
rm -r "$WORK/broken"
cp -r "$SOURCE" "$WORK/broken"
sed -i 's/^app = FastAPI(.*/raise RuntimeError("broken on purpose")/' "$WORK/broken/app/main.py"
sed -i 's/{1\.\.30}/{1..8}/' "$WORK/broken/install.sh"
bash "$WORK/broken/install.sh" --non-interactive --yes > "$WORK/log" 2>&1 &
until grep -q 'broken on purpose' $APP/app/main.py; do sleep 0.05; done
kill -9 $!
wait $! || true
sleep 1
if bash "$WORK/broken/install.sh" --non-interactive --yes > "$WORK/log" 2>&1; then false; fi
grep -q "last update was interrupted" "$WORK/log"
grep -q "previous version is installed again" "$WORK/log"
healthy https
data_kept https
[[ "$(version $APP)" == "$(version "$SOURCE")" && ! -e $APP/.updating ]]

step "Neither a link of the service, nor the owner of a clone, nor the current directory gets rights"
hooks=/etc/letsencrypt/renewal-hooks/deploy
rm -rf $APP/data/tmp
runuser -u reverse-proxy-manager -- ln -s $hooks $APP/data/tmp
cp -r "$SOURCE" "$WORK/clone"
chown -R 1000:1000 "$WORK/clone"
chmod 0700 "$WORK/clone"
mkdir "$WORK/elsewhere"
echo 'raise SystemExit("imported from the current directory")' | tee "$WORK/elsewhere/sqlite3.py" > "$WORK/elsewhere/venv.py"
(cd "$WORK/elsewhere" && bash "$WORK/clone/install.sh" --non-interactive --yes > /dev/null)
[[ "$(stat -c '%U %a' $hooks)" == "root 755" && "$(stat -c '%U:%G %a' $APP)" == "root:root 755" ]]
[[ "$(stat -c %U $APP/install.sh)" == root ]]
rm $APP/data/tmp
healthy https

step "Switch to plain HTTP, then keep it"
bash "$SOURCE/install.sh" --non-interactive --yes --no-tls > /dev/null
healthy http
bash "$SOURCE/install.sh" --non-interactive --yes > /dev/null
healthy http
data_kept http

step "A server for another manager gets HTTPS and a joining code"
bash "$SOURCE/install.sh" --managed > "$WORK/log"
healthy https
data_kept https
grep -q '^rpm1\.' "$WORK/log"
[[ "$(reverse-proxy-managerctl join-code)" == rpm1.* ]]

step "A listen address of its own is not mistaken for a failure"
echo 'RPM_HOST=127.0.0.2' >> /etc/default/reverse-proxy-manager
bash "$SOURCE/install.sh" --non-interactive --yes --no-tls > /dev/null
curl -fsS http://127.0.0.2:8888/healthz
sysctl -qw net.ipv6.conf.lo.disable_ipv6=0 || true
if ip -6 address show dev lo | grep -q '::1/128'; then
    sed -i 's/^RPM_HOST=.*/RPM_HOST=::/' /etc/default/reverse-proxy-manager
    bash "$SOURCE/install.sh" --non-interactive --yes > /dev/null
    curl -fsS 'http://[::1]:8888/healthz'
fi

step "A first installation that was cut off is repeated with the same command"
systemctl disable -q --now reverse-proxy-manager
rm -rf "$APP" /etc/default/reverse-proxy-manager /etc/systemd/system/reverse-proxy-manager.service
systemctl daemon-reload
bash "$SOURCE/install.sh" --non-interactive --yes --server haproxy > "$WORK/log" 2>&1 &
until [[ -e $APP/app/main.py ]]; do sleep 0.05; done
kill -9 $!
wait $! || true
sleep 1
bash "$SOURCE/install.sh" --managed --server haproxy > "$WORK/log"
healthy https
grep -q '^rpm1\.' "$WORK/log"
[[ ! -e $APP/.installing ]]

step "A new installation of this version, answering its questions"
systemctl disable -q --now reverse-proxy-manager
rm -rf "$APP" /etc/default/reverse-proxy-manager
at_terminal "bash $SOURCE/install.sh" 'port [8888]: ' '' 'Continue? [Y/n] ' '' \
    'Username [admin]: ' owner 'Display name [Administrator]: ' '' \
    'New password: ' "$PASSWORD" 'Confirm password: ' "$PASSWORD"
healthy https
sign_in https

step "Hand the sites to nginx, to Caddy and back, update every server in use"
timeout 900 python3 -u "$SOURCE/tests/servers.py" owner "$PASSWORD"
reverse-proxy-managerctl server status

step "The three servers answer the same way"
systemctl stop reverse-proxy-manager haproxy
# Without this package the answers over HTTP/3 are not compared.
$APP/venv/bin/pip install -q --disable-pip-version-check aioquic==1.10.0
# A network and data of its own; nothing of the machine is touched.
timeout 300 unshare --net --mount bash -c "
    mount -t tmpfs tmpfs $APP/data
    RPM_DISPOSABLE=yes RPM_DISABLE_COLLECTORS=1 $APP/venv/bin/python -B $SOURCE/tests/engines.py"
systemctl start haproxy reverse-proxy-manager

printf '\n\nInstallation and updates work.\n'
