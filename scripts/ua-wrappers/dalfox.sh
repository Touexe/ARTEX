#!/bin/sh
# Add the deployment's declared scanner User-Agent unless the caller supplies one.
# dalfox 3 takes --user-agent only after a scan subcommand, and only once, so the
# flag is inserted there; a bare target gets an explicit "scan".
set -eu
ua="${ARTEX_SCANNER_UA:-}"
if [ -z "$ua" ]; then
    exec /usr/local/bin/dalfox.real "$@"
fi
for arg in "$@"; do
    case "$arg" in
    --user-agent | --user-agent=* | *[Uu][Ss][Ee][Rr]-[Aa][Gg][Ee][Nn][Tt]:*)
        exec /usr/local/bin/dalfox.real "$@"
        ;;
    esac
done
# Rotate through the arguments once, inserting at the first non-global one.
left=$#
done_=
value=
while [ "$left" -gt 0 ]; do
    arg="$1"
    shift
    left=$((left - 1))
    if [ -n "$done_" ]; then
        set -- "$@" "$arg"
    elif [ -n "$value" ]; then
        value=
        set -- "$@" "$arg"
    else
        case "$arg" in
        --config)
            value=1
            set -- "$@" "$arg"
            ;;
        --config=* | --debug | --no-color | -S | --silence)
            set -- "$@" "$arg"
            ;;
        scan | url | file | pipe)
            done_=1
            set -- "$@" "$arg" --user-agent "$ua"
            ;;
        server | payload | mcp | completion | man | help | -*)
            done_=1
            set -- "$@" "$arg"
            ;;
        *)
            done_=1
            set -- "$@" scan --user-agent "$ua" "$arg"
            ;;
        esac
    fi
done
exec /usr/local/bin/dalfox.real "$@"
