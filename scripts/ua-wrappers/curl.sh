#!/bin/sh
# Add the deployment's declared scanner User-Agent. An explicit later -A or
# -H "User-Agent: ..." wins.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/bin/curl "$@"
fi
# -q/--disable only works as the first argument.
case "${1:-}" in
-q | --disable)
    first="$1"
    shift
    exec /usr/bin/curl "$first" -A "$ua" "$@"
    ;;
esac
exec /usr/bin/curl -A "$ua" "$@"
