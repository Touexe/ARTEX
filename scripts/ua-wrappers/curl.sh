#!/bin/sh
# Add the deployment's declared scanner User-Agent. An explicit later -A or
# -H "User-Agent: ..." wins.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/bin/curl "$@"
fi
exec /usr/bin/curl -A "$ua" "$@"
