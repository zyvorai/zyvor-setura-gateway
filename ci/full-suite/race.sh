#!/usr/bin/env bash
# Repeated race-detector runs. Usage: race.sh COUNT [extra go test flags...]
set -u
count=$1; shift
echo "go test -race -count=$count $* ./...  ($(go version), $(getconf _NPROCESSORS_ONLN) cpus)"
go test -race -count="$count" -timeout 150m "$@" ./... > race.log 2>&1
rc=$?
grep -E '^(ok|FAIL)' race.log || true
echo "--- failing tests (name, times)"
grep -E '^ *--- FAIL' race.log | sed -E 's/ \([0-9.]+s\)//' | sort | uniq -c || true
echo "--- data race reports: $(grep -c 'WARNING: DATA RACE' race.log)"
echo "--- panics"; grep -m5 -E '^panic:' race.log || true
if [ "$rc" != 0 ]; then
  echo "--- context"; grep -B15 -A5 -E '^ *--- FAIL|WARNING: DATA RACE|^panic:' race.log | head -600
fi
{ echo "### race -count=$count $*: exit $rc"; echo '```'; grep -E '^ *--- FAIL' race.log | sed -E 's/ \([0-9.]+s\)//' | sort | uniq -c; echo '```'; } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
exit $rc
