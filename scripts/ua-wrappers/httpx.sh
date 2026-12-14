#!/bin/sh
# Disable httpx's random browser UA and send the declared scanner UA instead.
# The caller can still override with a later -random-agent or -H.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/local/bin/httpx.real "$@"
fi
exec /usr/local/bin/httpx.real -random-agent=false -H "User-Agent: $ua" "$@"
