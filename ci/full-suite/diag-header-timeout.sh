#!/usr/bin/env bash
# Diagnose the intermittent e2e failure "header-read-timeout 1s closes a client ... (0s)":
# run only traffic_shaping many times with the half-sent request instrumented.
set -u
N=${1:-60}
cp scripts/e2e-features.sh scripts/.e2e-diag.sh
perl -0pi -e 's|timeout 6 cat <&3 >/dev/null 2>&1 \) ; closed=\$\(\(SECONDS - t0\)\)|timeout 6 cat <&3 >"\$W/half.out" 2>"\$W/half.err"; echo "rc=\$?" >>"\$W/half.err" ) 2>>"\$W/half.sub" ; closed=\$((SECONDS - t0))\n  if [ "\$closed" -lt 1 ]; then echo "DIAG closed=\$closed t0=\$t0 now=\$SECONDS"; echo "DIAG reply: \$(head -c 600 "\$W/half.out")"; echo "DIAG stderr: \$(cat "\$W/half.err" "\$W/half.sub" 2>/dev/null)"; H "\$(A /metrics)" \| grep -E "conn_limit\|client_errors\|downstream" ; echo "DIAG type timeout: \$(command -v timeout) bash \$BASH_VERSION"; fi >&2|' scripts/.e2e-diag.sh
grep -q 'DIAG closed' scripts/.e2e-diag.sh || { echo "instrumentation did not apply"; exit 2; }
fails=0
for i in $(seq 1 "$N"); do
  if ! SETURA=bin/setura bash scripts/.e2e-diag.sh --only traffic_shaping >diag.log 2>&1; then
    fails=$((fails + 1)); echo "== run $i failed"; grep -E 'FAIL|DIAG|setura_gateway' diag.log | head -30
  fi
done
echo "traffic_shaping failed $fails of $N runs"
[ "$fails" = 0 ]
