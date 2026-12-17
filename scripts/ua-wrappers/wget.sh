#!/bin/sh
# Send the declared scanner User-Agent instead of Wget/<version>.
# A later --user-agent from the caller wins.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/bin/wget "$@"
fi
exec /usr/bin/wget --user-agent="$ua" "$@"
