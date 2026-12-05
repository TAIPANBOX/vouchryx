#!/usr/bin/env bash
# CLAUDE.md invariant 33: the agent registry has one reading, and the running
# service reads its file again with it. The registry a request is checked
# against is the one in config.Config.Agents, which a reload replaces in every
# copy; a registry parsed anywhere else would neither follow a reload nor share
# the checks the start applies (a workload issuer nobody configured, the
# file's mode and size). So:
#
#   1. nothing outside internal/config and internal/agents calls
#      agents.ParseRegistry;
#   2. inside internal/config it is called exactly once, in parseAgents, and
#      ReloadAgents goes through parseAgents, so the start and the reload cannot
#      disagree about what a usable list is;
#   3. cmd/vouchryx reloads the agents (ReloadAgents) and listens for SIGHUP, so
#      enrolling an agent never needs the restart that, in keyryx mode, issued
#      no token to any agent for 2 min 10 s (home lab, 2026-12-05).
#
# The subjects are discovered: every non-test Go file under cmd/ and internal/.
# A comment naming a call is not a call.
set -euo pipefail
cd "$(dirname "$0")/.."

for d in internal/config internal/agents cmd/vouchryx; do
  [ -d "$d" ] || { echo "FAIL: $d is gone; this gate measures nothing" >&2; exit 1; }
done

calls() { # print file:line:code with comments stripped, for files on stdin; $1 = a regex
  while IFS= read -r f; do
    awk -v f="$f" -v re="$1" '{ line=$0; sub(/\/\/.*$/, "", line); if (line ~ re) print f ":" NR ":" line }' "$f"
  done
}

inside=$(find internal/config -name '*.go' ! -name '*_test.go' | calls 'ParseRegistry[(]')
n=$(printf '%s' "$inside" | grep -c . || true)
if [ "$n" -eq 0 ]; then
  echo "FAIL: nothing in internal/config calls ParseRegistry, so this gate's pattern matches nothing; measured nothing" >&2
  exit 1
fi
if [ "$n" -ne 1 ]; then
  echo "FAIL: internal/config parses an agent table in $n places; one reading (parseAgents) serves the start and the reload:" >&2
  echo "$inside" >&2
  exit 1
fi
if ! printf '%s' "$inside" | grep -q 'agents.ParseRegistry(spec)'; then
  echo "FAIL: the one ParseRegistry call in internal/config is not parseAgents' own:" >&2
  echo "$inside" >&2
  exit 1
fi

reload=$(find internal/config -name '*.go' ! -name '*_test.go' -print0 | xargs -0 awk '
  /^func \(c Config\) ReloadAgents\(/ { in_f=1; found=1 }
  in_f { line=$0; sub(/\/\/.*$/, "", line); if (line ~ /c\.parseAgents\(/) calls=1 }
  in_f && /^}/ { in_f=0 }
  END { if (!found) print "missing"; else if (!calls) print "bypassed"; else print "ok" }')
case "$reload" in
  missing) echo "FAIL: internal/config has no ReloadAgents; the agents file is never read again" >&2; exit 1 ;;
  bypassed) echo "FAIL: ReloadAgents does not go through parseAgents, so a reload can take a list the start would refuse" >&2; exit 1 ;;
esac

outside=$(find cmd internal -name '*.go' ! -name '*_test.go' ! -path 'internal/config/*' ! -path 'internal/agents/*' | calls 'ParseRegistry[(]')
if [ -n "$outside" ]; then
  echo "FAIL: code outside internal/config builds its own agent registry, which no reload replaces:" >&2
  echo "$outside" >&2
  exit 1
fi

main=$(find cmd/vouchryx -name '*.go' ! -name '*_test.go')
if [ -z "$(printf '%s\n' "$main" | calls '[.]ReloadAgents[(][)]')" ]; then
  echo "FAIL: cmd/vouchryx never calls ReloadAgents, so an agent is enrolled only by a restart" >&2
  exit 1
fi
if [ -z "$(printf '%s\n' "$main" | calls 'signal[.]Notify[(].*syscall[.]SIGHUP')" ]; then
  echo "FAIL: cmd/vouchryx does not listen for SIGHUP, so a hang-up ends the process instead of reading the files again" >&2
  exit 1
fi
echo "agents: one reading in internal/config, used by the start and the reload; main reloads on its interval and on SIGHUP"
