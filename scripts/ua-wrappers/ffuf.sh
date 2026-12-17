#!/bin/sh
# Add the deployment's declared scanner User-Agent unless the caller supplies one.
# An explicit later -H "User-Agent: ..." wins.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/local/bin/ffuf.real "$@"
fi
exec /usr/local/bin/ffuf.real -H "User-Agent: $ua" "$@"
