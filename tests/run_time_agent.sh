#!/bin/sh
set -eu

if ./bin/cyberlogic-time --port 19104 > /dev/null 2>&1; then
    echo '[run_time_agent] missing development flag was accepted' >&2
    exit 1
fi
if ./bin/cyberlogic-time --dev-stub --bind 0.0.0.0 > /dev/null 2>&1; then
    echo '[run_time_agent] non-loopback bind was accepted' >&2
    exit 1
fi

LOG=$(mktemp)
./bin/cyberlogic-time --dev-stub --id time_demo --bind 127.0.0.1 \
    --port 19104 --run-ms 5000 >"$LOG" 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; rm -f "$LOG"' EXIT

./bin/test_time_wire --connect 19104
kill -TERM "$PID"
wait "$PID"
grep -q 'cyberlogic-time dev-stub listening on 127.0.0.1:19104 as time_demo' "$LOG"
echo '[run_time_agent] loopback time service lifecycle OK'
