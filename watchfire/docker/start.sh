#!/bin/sh
# Migrates, then runs the scheduler (a sync every minute, alerts, the daily
# verify) beside the server. Either stopping by itself stops the container
# with an error, so the platform restarts both rather than leaving pages
# served from a copy that no longer syncs. Asked to stop, it passes the
# signal on at once, waits for both to finish, and exits cleanly.
set -eu

certigniter-watchfire migrate --force

certigniter-watchfire schedule:work &
scheduler=$!

certigniter-watchfire serve --host 0.0.0.0 --port "${PORT:-8080}" &
server=$!

asked=0
stop() {
    asked=1
    kill -TERM "$scheduler" "$server" 2>/dev/null || true
}
trap stop TERM INT

# The sleep runs in the background: a shell only handles a signal between
# commands, and `wait` is the one it can be woken from.
while [ "$asked" = 0 ] && kill -0 "$scheduler" 2>/dev/null && kill -0 "$server" 2>/dev/null; do
    sleep 1 &
    wait $! || true
done

if [ "$asked" = 1 ]; then
    wait "$scheduler" "$server" 2>/dev/null || true
    exit 0
fi

kill -TERM "$scheduler" "$server" 2>/dev/null || true
wait
exit 1
