#!/usr/bin/env bash
set -Eeuo pipefail

REPOSITORY="${RPM_REPO:-waylndru/reverse-proxy-manager}"
REF="${RPM_REF:-}"
TEMP_DIR=""

usage() {
    cat <<'EOF'
Reverse Proxy Manager bootstrap installer

Usage:
  curl -fsSL https://raw.githubusercontent.com/waylndru/reverse-proxy-manager/main/bootstrap.sh | sudo bash

Installer options may be appended after "bash -s --", for example:
  curl -fsSL URL/bootstrap.sh | sudo bash -s -- --non-interactive --yes --port 8888

A server that will be managed from another one; prints a joining code:
  curl -fsSL URL/bootstrap.sh | sudo bash -s -- --managed

A certain version instead of the latest release:
  curl -fsSL URL/bootstrap.sh | sudo RPM_REF=v4.11.1 bash

Environment:
  RPM_REPO   GitHub owner/repository (default: waylndru/reverse-proxy-manager)
  RPM_REF    branch, tag or commit (default: the latest release)
  GH_TOKEN   optional GitHub token for a private repository
EOF
}

main() {
case "${1:-}" in
    --help|-h)
        usage
        exit 0
        ;;
esac

(( EUID == 0 )) || {
    echo "ERROR: run bootstrap as root (the documented command uses sudo)" >&2
    exit 1
}
command -v curl >/dev/null 2>&1 || {
    echo "ERROR: curl is required" >&2
    exit 1
}
command -v tar >/dev/null 2>&1 || {
    echo "ERROR: tar is required" >&2
    exit 1
}
[[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || {
    echo "ERROR: invalid RPM_REPO value" >&2
    exit 1
}
[[ "$REF" =~ ^[A-Za-z0-9._/-]*$ ]] || {
    echo "ERROR: invalid RPM_REF value" >&2
    exit 1
}

cleanup() {
    [[ -z "$TEMP_DIR" ]] || rm -rf -- "$TEMP_DIR"
}
trap cleanup EXIT

TEMP_DIR="$(mktemp -d)"
ARCHIVE="$TEMP_DIR/source.tar.gz"
CURL_ARGS=(--fail --silent --show-error --location --retry 3)
if [[ -n "${GH_TOKEN:-}" ]]; then
    [[ "$GH_TOKEN" =~ ^[A-Za-z0-9_.-]+$ ]] || {
        echo "ERROR: GH_TOKEN contains unsupported characters" >&2
        exit 1
    }
    AUTH_CONFIG="$TEMP_DIR/curl-auth.conf"
    printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" > "$AUTH_CONFIG"
    chmod 0600 "$AUTH_CONFIG"
    CURL_ARGS+=(--config "$AUTH_CONFIG")
fi

if [[ -z "$REF" ]]; then
    # github.com redirects to the newest release; the API would limit anonymous requests.
    LATEST="$(curl "${CURL_ARGS[@]}" --head --output /dev/null --write-out '%{http_code} %{url_effective}' \
        "https://github.com/$REPOSITORY/releases/latest" || true)"
    case "$LATEST" in
        "200 "*/releases/tag/*) REF="${LATEST##*/}" ;;
        "200 "*|"404 "*) REF=main ;;  # no release yet, or a private repository
        *)
            echo "ERROR: cannot find out the latest release; try again later or name one with RPM_REF" >&2
            exit 1
            ;;
    esac
fi

URL="https://codeload.github.com/$REPOSITORY/tar.gz/$REF"
# Private repositories are only served to a token through the API.
[[ -z "${GH_TOKEN:-}" ]] || URL="https://api.github.com/repos/$REPOSITORY/tarball/$REF"
echo "Downloading $REPOSITORY ($REF)..."
curl "${CURL_ARGS[@]}" "$URL" --output "$ARCHIVE"
tar -xzf "$ARCHIVE" -C "$TEMP_DIR"

SOURCE_DIR="$(find "$TEMP_DIR" -mindepth 1 -maxdepth 1 -type d -print -quit)"
[[ -n "$SOURCE_DIR" && -f "$SOURCE_DIR/install.sh" ]] || {
    echo "ERROR: downloaded archive does not contain install.sh" >&2
    exit 1
}

bash "$SOURCE_DIR/install.sh" "$@"
}

main "$@"
