#!/bin/sh
# Set git's HTTP User-Agent for this invocation. A later -c http.userAgent=...
# from the caller wins.
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/bin/git "$@"
fi
exec /usr/bin/git -c "http.userAgent=$ua" "$@"
