#!/bin/sh
set -eu

if [ "${1:-}" = "--icu-test" ]; then
    exec "$APPDIR/bin/DnsServerApp" "$@"
fi

config_dir="${TECHNITIUM_DNS_CONFIG_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/technitium-dns}"
mkdir -p "$config_dir"
export DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES="${DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES:-0.0.0.0}"
exec "$APPDIR/bin/DnsServerApp" --portable-app "$config_dir" "$@"
