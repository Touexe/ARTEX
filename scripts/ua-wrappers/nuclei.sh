#!/bin/sh
# Send the declared scanner User-Agent instead of nuclei's random browser UA.
# Templates or a later -H from the caller may still override it.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/local/bin/nuclei.real "$@"
fi
exec /usr/local/bin/nuclei.real -H "User-Agent: $ua" "$@"
