#!/bin/sh
# Send the declared scanner User-Agent instead of bbot's shipped browser UA.
# A later --user-agent from the caller wins.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /opt/bbot/bin/bbot "$@"
fi
exec /opt/bbot/bin/bbot --user-agent "$ua" "$@"
