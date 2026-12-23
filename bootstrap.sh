#!/usr/bin/env bash
set -Eeuo pipefail

REPOSITORY="${HPM_REPO:-waylndru/haproxy-manager-ui}"
REF="${HPM_REF:-main}"
TEMP_DIR=""

usage() {
    cat <<'EOF'
HAProxy Manager bootstrap installer

Usage:
  curl -fsSL https://raw.githubusercontent.com/waylndru/haproxy-manager-ui/main/bootstrap.sh | sudo bash

Installer options may be appended after "bash -s --", for example:
  curl -fsSL URL/bootstrap.sh | sudo bash -s -- --non-interactive --yes --port 8888

Environment:
  HPM_REPO   GitHub owner/repository (default: waylndru/haproxy-manager-ui)
  HPM_REF    branch, tag or commit (default: main)
  GH_TOKEN   optional GitHub token for a private repository
EOF
}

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
    echo "ERROR: invalid HPM_REPO value" >&2
    exit 1
}
[[ "$REF" =~ ^[A-Za-z0-9._/-]+$ ]] || {
    echo "ERROR: invalid HPM_REF value" >&2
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

echo "Downloading $REPOSITORY ($REF)..."
curl "${CURL_ARGS[@]}" \
    "https://api.github.com/repos/$REPOSITORY/tarball/$REF" \
    --output "$ARCHIVE"
tar -xzf "$ARCHIVE" -C "$TEMP_DIR"

SOURCE_DIR="$(find "$TEMP_DIR" -mindepth 1 -maxdepth 1 -type d -print -quit)"
[[ -n "$SOURCE_DIR" && -f "$SOURCE_DIR/install.sh" ]] || {
    echo "ERROR: downloaded archive does not contain install.sh" >&2
    exit 1
}

bash "$SOURCE_DIR/install.sh" "$@"
