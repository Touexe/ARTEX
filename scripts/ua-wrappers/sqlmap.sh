#!/bin/sh
# Send the declared scanner User-Agent instead of sqlmap's identifying UA.
# A later --user-agent or --random-agent from the caller wins.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec python3 /opt/sqlmap/sqlmap.py "$@"
fi
exec python3 /opt/sqlmap/sqlmap.py --user-agent="$ua" "$@"
