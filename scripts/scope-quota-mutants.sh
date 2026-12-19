#!/usr/bin/env bash
# Two rules as named mutants: a scoped revoke key's share of the revocation
# list (invariant 30), and an ID-JAG spent only when a token is issued for it
# (invariant 18). Each planted alone and each required to be caught by the
# test named beside it, failing on its assertions (a build failure or a panic
# does not count). The named tests are run first against the unchanged tree
# and must pass there, so a red result means the mutant and not the tree.
#
#   scripts/scope-quota-mutants.sh             every mutant
#   scripts/scope-quota-mutants.sh Q3 X2       the ones named
#   SCOPE_MUTANTS="Q3 X2" scripts/scope-quota-mutants.sh   the same
#
# A mutant replaces one exact piece of source text; the text must occur exactly
# once, so a refactor that moves it makes this script fail loudly instead of
# measuring nothing. Every file is restored from memory after each mutant,
# whatever happens. The runner is scripts/clock-mutants.sh's.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import os, subprocess, sys

R = "internal/revoke/revoke.go"
S = "internal/api/store.go"
A = "internal/api/api.go"
XA = "internal/api/xaa.go"
AG = "internal/api/agents.go"
REV = "internal/revoke"
API = "internal/api"
SHARE = ["TestAScopedKeyHoldsAtMostItsShareOfTheList"]
RESERVE = ["TestScopedKeysTogetherLeaveRoomForTheUnscoped"]
REPEAT = ["TestARepeatedScopedRevocationAtTheShareIsNotRefused"]
NOPREFIX = ["TestAScopedAddWithNoPrefixIsRefused"]
DOOR = ["TestAScopedKeyThatFilledItsShareLeavesTheListToOtherKeys"]
RES = ["TestARefusedResourceDoesNotSpendTheIdJag"]
BAN = ["TestARefusalForABannedPartyDoesNotSpendTheIdJag"]
REPLAY = ["TestAReplayedIdJagIsRefused"]
BANRES = ["TestScopedBansTogetherLeaveRoomForTheUnscoped"]
BANLIFE = ["TestAScopedKeysStandingBansAreNotCappedByItsShare"]
SIGN = ["TestASigningThatFailedDoesNotSpendTheIdJag"]
PSIGN = ["TestASigningThatFailedDoesNotSpendThePeerToken"]
BANCAP = ["TestOnePrefixCannotTakeEveryScopedBan"]
BANLOG = ["TestAScopedKeyAtItsPrefixsBansIsToldApartFromTheHourlyShare"]
M = [
 # id, what the mutant does, file, text, replacement, package, killing tests
 ("Q1", "the per-scope share is not checked for an entry", R,
  "\tif prefix != \"\" && l.entriesUnder(prefix) >= MaxEntriesPerScope {\n\t\treturn ErrScopeFull",
  "\tif false && l.entriesUnder(prefix) >= MaxEntriesPerScope {\n\t\treturn ErrScopeFull",
  REV, SHARE),
 ("Q2", "the share allows one entry more", R,
  "l.entriesUnder(prefix) >= MaxEntriesPerScope", "l.entriesUnder(prefix) > MaxEntriesPerScope",
  REV, SHARE),
 ("Q3", "the reserve for unscoped keys is not kept", R,
  "\tif len(l.entries) >= MaxEntries || prefix != \"\" && len(l.entries) >= MaxEntries-ReservedForUnscoped {",
  "\tif len(l.entries) >= MaxEntries {",
  REV, RESERVE),
 ("Q4", "the reserve is held against unscoped keys too", R,
  "\tif len(l.entries) >= MaxEntries || prefix != \"\" && len(l.entries) >= MaxEntries-ReservedForUnscoped {",
  "\tif len(l.entries) >= MaxEntries-ReservedForUnscoped {",
  REV, RESERVE),
 ("Q5", "the share counts every subject, not the scope's", R,
  "\t\tif strings.HasPrefix(x.Subject, prefix) {\n\t\t\tn++", "\t\tif strings.HasPrefix(x.Subject, \"\") {\n\t\t\tn++",
  REV, SHARE),
 ("Q6", "the scoped keys' bans may take the reserve", R,
  "len(l.bans) >= MaxEntries || prefix != \"\" && len(l.bans) >= MaxEntries-ReservedForUnscoped",
  "len(l.bans) >= MaxEntries",
  REV, BANRES),
 ("Q7", "the quota is asked before a repeat is recognised", R,
  "\tfor i, x := range l.entries {\n\t\tif !sameRevocation(x, e) {",
  "\tif prefix != \"\" && l.entriesUnder(prefix) >= MaxEntriesPerScope {\n\t\treturn ErrScopeFull\n\t}\n\tfor i, x := range l.entries {\n\t\tif !sameRevocation(x, e) {",
  REV, REPEAT),
 ("Q8", "an empty prefix is taken as no scope", R,
  "\tif prefix == \"\" {\n\t\treturn ErrNoScope\n\t}", "",
  REV, NOPREFIX),
 ("Q9", "the revoke route hands the zero key to the list", A,
  "s.recordRevocation(e, rec, key)", "s.recordRevocation(e, rec, config.RevokeKey{})",
  API, DOOR),
 ("Q10", "recordRevocation ignores the key's scope", S,
  "\tif key.Scoped {\n\t\terr = s.Revs.AddScoped", "\tif false {\n\t\terr = s.Revs.AddScoped",
  API, DOOR),
 ("Q11", "a full share is answered as success", A,
  "\t\trefused(http.StatusServiceUnavailable, \"temporarily_unavailable\", \"revocation_scope_full\"",
  "\t\tw.WriteHeader(http.StatusOK)\n\t\t_ = refused\n\t\t_ = keyActor\n\t\treturn\n\t\trefused(http.StatusServiceUnavailable, \"temporarily_unavailable\", \"revocation_scope_full\"",
  API, DOOR),
 ("Q12", "standing bans are held to the live share", R,
  "\t\tif _, standing := l.bans[e.Subject]; !standing {\n",
  "\t\tif _, standing := l.bans[e.Subject]; !standing && prefix != \"\" && len(l.bans) >= MaxEntriesPerScope {\n\t\t\treturn ErrScopeFull\n\t\t}\n\t\tif _, standing := l.bans[e.Subject]; !standing {\n",
  REV, BANLIFE),
 ("Q13", "one prefix's standing bans are not capped", R,
  "\t\t\tif prefix != \"\" && l.bansUnder(prefix) >= MaxBansPerScope {",
  "\t\t\tif false && l.bansUnder(prefix) >= MaxBansPerScope {",
  REV, BANCAP),
 ("Q14", "a prefix at its bans is logged as the hourly share", A,
  "\t\trefused(http.StatusServiceUnavailable, \"temporarily_unavailable\", \"revocation_scope_bans_full\"",
  "\t\trefused(http.StatusServiceUnavailable, \"temporarily_unavailable\", \"revocation_scope_full\"",
  API, BANLOG),
 ("X1", "the jti is spent before the resource is selected", XA,
  "\teffectiveResource, err := xaa.SelectResource(",
  "\tif err := s.Replay.Spend(result, now); err != nil {\n\t\tdeny(\"invalid_grant\", xaaReasonFor(err), nil)\n\t\treturn\n\t}\n\teffectiveResource, err := xaa.SelectResource(",
  API, RES),
 ("X2", "the jti is spent before the ban list is asked", XA,
  "\tif e, ok := s.Revs.Banned([]string{mappedSub, client.Agent}); ok {",
  "\tif err := s.Replay.Spend(result, now); err != nil {\n\t\tdeny(\"invalid_grant\", xaaReasonFor(err), nil)\n\t\treturn\n\t}\n\tif e, ok := s.Revs.Banned([]string{mappedSub, client.Agent}); ok {",
  API, BAN),
 ("X3", "the jti is never spent", XA,
  "\tif err := s.Replay.Spend(result, now); err != nil {", "\tif err := error(nil); err != nil {",
  API, REPLAY + RES),
 ("X4", "the jti is spent before the token is signed", XA,
  "\tsigned, ok := s.signOrRefuse(w, \"JWT\", claims)\n\tif !ok {\n\t\treturn\n\t}\n",
  "\tif err := s.Replay.Spend(result, now); err != nil {\n\t\tdeny(\"invalid_grant\", xaaReasonFor(err), nil)\n\t\treturn\n\t}\n\tsigned, ok := s.signOrRefuse(w, \"JWT\", claims)\n\tif !ok {\n\t\treturn\n\t}\n",
  API, SIGN),
 ("X5", "a peer's jti is spent before the token is signed", AG,
  "\tsigned, ok := s.signOrRefuse(w, \"at+jwt\", claims)\n\tif !ok {\n\t\treturn\n\t}\n",
  "\tif cred.peer != nil {\n\t\t_ = s.PeerReplay.CheckAndRemember(cred.peer.Issuer, cred.peer.JTI, cred.peer.Expires, now)\n\t}\n\tsigned, ok := s.signOrRefuse(w, \"at+jwt\", claims)\n\tif !ok {\n\t\treturn\n\t}\n",
  API, PSIGN),
]

only = set(sys.argv[1:]) or set(os.environ.get("SCOPE_MUTANTS", "").split())
chosen = [m for m in M if not only or m[0] in only]
if only - {m[0] for m in M}:
    sys.exit(f"unknown mutant(s): {sorted(only - {m[0] for m in M})}")

def run(pkg, tests):
    pattern = "^(" + "|".join(tests) + ")$"
    p = subprocess.run(["go", "test", "-count=1", "-run", pattern, "./" + pkg + "/"],
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr

def failed(out):
    return sorted({l.split()[2] for l in out.splitlines() if l.startswith("--- FAIL: ")})

# The named tests exist and pass on the unchanged tree.
bad = []
for pkg in sorted({m[5] for m in chosen}):
    tests = sorted({t for m in chosen if m[5] == pkg for t in m[6]})
    p = subprocess.run(["go", "test", "-count=1", "-v", "-run", "^(" + "|".join(tests) + ")$", "./" + pkg + "/"],
                       capture_output=True, text=True)
    passed = {l.split()[2] for l in p.stdout.splitlines() if l.startswith("--- PASS: ")}
    for t in tests:
        if t not in passed:
            bad.append(f"{pkg}: {t} does not pass on the unchanged tree")
if bad:
    print("FAIL:\n" + "\n".join(bad), file=sys.stderr)
    sys.exit(1)

survivors = []
for mid, what, path, old, new, pkg, tests in chosen:
    src = open(path).read()
    n = src.count(old)
    if n != 1:
        survivors.append(f"{mid} ({what}): its text occurs {n} times in {path}, so it measured nothing")
        print(f"{mid} STALE  {what}")
        continue
    try:
        with open(path, "w") as f:
            f.write(src.replace(old, new))
        code, out = run(pkg, tests)
    finally:
        with open(path, "w") as f:
            f.write(src)
    caught = [t for t in failed(out) if t in tests]
    if "build failed" in out or "[setup failed]" in out:
        verdict = "BUILD"
    elif "panic:" in out and not caught:
        verdict = "PANIC"
    elif code != 0 and caught:
        verdict = "KILLED"
    else:
        verdict = "SURVIVED"
    print(f"{mid} {verdict:8} {what} -> {', '.join(caught) or '-'}", flush=True)
    if verdict != "KILLED":
        survivors.append(f"{mid} ({what}): {verdict}")
        if verdict == "BUILD":
            print("   " + "\n   ".join([l for l in out.splitlines() if ".go:" in l][:3]))

print(f"{len(chosen) - len(survivors)} of {len(chosen)} killed by their named tests")
if survivors:
    print("FAIL:\n" + "\n".join(survivors), file=sys.stderr)
    sys.exit(1)
PY
