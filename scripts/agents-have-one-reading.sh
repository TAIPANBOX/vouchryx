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
#      RereadAgents goes through parseAgents, so the start and the reload cannot
#      disagree about what a usable list is;
#   3. cmd/vouchryx reloads the agents (ReloadAgents) and listens for SIGHUP, so
#      enrolling an agent never needs the restart that, in keyryx mode, issued
#      no token to any agent for 2 min 10 s (home lab, 2026-12-05);
#   4. a verified workload assertion names an agent only through the registry's
#      workload bindings (invariant 34): every function under internal/api that
#      calls VerifyWorkloadAssertion maps the result with
#      `.ForWorkload(<v>.Issuer, <v>.Subject)`, the issuer that verified it
#      beside the subject, and Registry.ForWorkload looks the binding up keyed
#      by both and reads byID only with the id that binding gave. So a peer
#      site, or a cluster, names only an agent bound to IT: never one enrolled
#      here by key, never one bound to another issuer;
#   5. the agents file is read again only through the server, which revokes
#      every token an agent it removed still holds (invariant 35): nothing
#      outside internal/config calls a Config's RereadAgents, through any
#      name and as a method value too, except
#      api.Server.ReloadAgents, and that one hands what the reload removed to
#      RevokeRemovedAgents. A reload that skipped the server would stop a
#      removed agent's new tokens and leave the ones it holds working at every
#      door until they expire, which is what stack-k8s measured on 2026-12-10.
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
  /^func \(c Config\) RereadAgents\(/ { in_f=1; found=1 }
  in_f { line=$0; sub(/\/\/.*$/, "", line); if (line ~ /c\.parseAgents\(/) calls=1 }
  in_f && /^}/ { in_f=0 }
  END { if (!found) print "missing"; else if (!calls) print "bypassed"; else print "ok" }')
case "$reload" in
  missing) echo "FAIL: internal/config has no RereadAgents; the agents file is never read again" >&2; exit 1 ;;
  bypassed) echo "FAIL: RereadAgents does not go through parseAgents, so a reload can take a list the start would refuse" >&2; exit 1 ;;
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
python3 - <<'PY2'
import re, sys, pathlib

def code(line):
    return line.split("//", 1)[0]

def functions(path):
    """(name, [(lineno, code)]) for every top-level func in a Go file."""
    out, name, body = [], None, []
    for i, line in enumerate(path.read_text().split("\n"), 1):
        m = re.match(r"^func (?:\([^)]*\) )?([A-Za-z_][A-Za-z0-9_]*)", line)
        if m:
            if name:
                out.append((name, body))
            name, body = m.group(1), []
            continue
        if name:
            body.append((i, code(line)))
    if name:
        out.append((name, body))
    return out

bad, subjects = [], 0
mapped = re.compile(r"\.ForWorkload\(\s*(\w+)\.Issuer\s*,\s*\1\.Subject\s*\)")
for src in sorted(pathlib.Path("internal/api").glob("*.go")):
    if src.name.endswith("_test.go"):
        continue
    for name, body in functions(src):
        verify = [i for i, c in body if "VerifyWorkloadAssertion(" in c]
        if not verify:
            continue
        subjects += 1
        if not any(i > verify[0] and mapped.search(c) for i, c in body):
            bad.append(f"{src}: {name} verifies a workload assertion and never maps it with "
                       f".ForWorkload(<v>.Issuer, <v>.Subject), so the issuer that vouched is not part of the lookup")
if subjects == 0:
    print("FAIL: nothing under internal/api verifies a workload assertion, so rule 4 measured nothing", file=sys.stderr)
    sys.exit(1)

reg = [b for n, b in functions(pathlib.Path("internal/agents/agents.go")) if n == "ForWorkload"]
if not reg:
    print("FAIL: internal/agents has no ForWorkload, so rule 4 measured nothing", file=sys.stderr)
    sys.exit(1)
lines = [c for _, c in reg[0]]
if not any(re.search(r"byWorkload\[\[2\]string\{iss, sub\}\]", c) for c in lines):
    bad.append("internal/agents/agents.go: ForWorkload does not look the binding up keyed by both the issuer and the subject")
for c in lines:
    if re.search(r"byID\[(?!id\])", c):
        bad.append("internal/agents/agents.go: ForWorkload reads byID with something other than the id a binding gave: " + c.strip())
if bad:
    print("FAIL:\n" + "\n".join(bad), file=sys.stderr)
    sys.exit(1)
PY2
python3 - <<'PY5'
import re, sys, pathlib

def code(line):
    return line.split("//", 1)[0]

def functions(path):
    out, name, body = [], None, []
    for i, line in enumerate(path.read_text().split("\n"), 1):
        m = re.match(r"^func (?:\([^)]*\) )?([A-Za-z_][A-Za-z0-9_]*)", line)
        if m:
            if name:
                out.append((name, body))
            name, body = m.group(1), []
            continue
        if name:
            body.append((i, code(line)))
    if name:
        out.append((name, body))
    return out

direct = re.compile(r"\.RereadAgents\b")
bad, server_reload = [], None
for root in ("cmd", "internal"):
    for src in sorted(pathlib.Path(root).rglob("*.go")):
        if src.name.endswith("_test.go") or src.parts[:2] == ("internal", "config"):
            continue
        for name, body in functions(src):
            hits = [i for i, c in body if direct.search(c)]
            if src.parts[:2] == ("internal", "api") and name == "ReloadAgents":
                server_reload = (src, body)
                continue
            for i in hits:
                bad.append(f"{src}:{i}: {name} reads the agents file again without the server, "
                           f"so an agent it removes keeps every token it holds")
if server_reload is None:
    print("FAIL: internal/api has no Server.ReloadAgents, so rule 5 measured nothing", file=sys.stderr)
    sys.exit(1)
src, body = server_reload
calls = [i for i, c in body if direct.search(c)]
revokes = [i for i, c in body if re.search(r"RevokeRemovedAgents\(\s*\w+\.Removed\s*\)", c)]
if not calls:
    bad.append(f"{src}: Server.ReloadAgents does not read the agents file (Cfg.RereadAgents), so rule 5 measured nothing")
elif not revokes or revokes[0] < calls[0]:
    bad.append(f"{src}: Server.ReloadAgents never hands what the reload removed to RevokeRemovedAgents(<r>.Removed)")
if bad:
    print("FAIL:\n" + "\n".join(bad), file=sys.stderr)
    sys.exit(1)
PY5
echo "agents: one reading in internal/config, used by the start and the reload; main reloads on its interval and on SIGHUP; a workload names only the agent bound to its issuer; a reload revokes what a removed agent holds"
