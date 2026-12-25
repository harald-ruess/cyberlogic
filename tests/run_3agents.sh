#!/bin/sh
set -eu

./bin/cyberlogic-signer --id notary --self-test

LOG1=$(mktemp)
LOG2=$(mktemp)
LOG3=$(mktemp)
trap 'rm -f "$LOG1" "$LOG2" "$LOG3"' EXIT

./bin/cyberlogicd --id notary --port 19101 --seed-port 19102 --seed-port 19103 --run-ms 1200 >"$LOG1" 2>&1 &
P1=$!
./bin/cyberlogicd --id bank_b --port 19102 --seed-port 19101 --seed-port 19103 --run-ms 1200 >"$LOG2" 2>&1 &
P2=$!
./bin/cyberlogicd --id alice  --port 19103 --seed-port 19101 --seed-port 19102 --run-ms 1200 >"$LOG3" 2>&1 &
P3=$!

status=0
wait "$P1" || status=1
wait "$P2" || status=1
wait "$P3" || status=1

if [ "$status" -ne 0 ]; then
    cat "$LOG1" "$LOG2" "$LOG3"
    exit 1
fi

cat "$LOG1" "$LOG2" "$LOG3"

grep -q "discovered peer 'bank_b'" "$LOG1"
grep -q "discovered peer 'alice'"  "$LOG1"
grep -q "discovered peer 'notary'" "$LOG3"
echo "[run_3agents] 3-agent port discovery + SWIM heartbeat loop OK"
