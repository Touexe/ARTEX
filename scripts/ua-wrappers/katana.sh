#!/bin/sh
# Add the deployment's declared scanner User-Agent unless the caller supplies one.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/local/bin/katana.real "$@"
fi
for arg in "$@"; do
    case "$arg" in
    *[Uu][Ss][Ee][Rr]-[Aa][Gg][Ee][Nn][Tt]:*) exec /usr/local/bin/katana.real "$@" ;;
    esac
done
exec /usr/local/bin/katana.real -H "User-Agent: $ua" "$@"
