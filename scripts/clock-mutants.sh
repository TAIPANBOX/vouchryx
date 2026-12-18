#!/usr/bin/env bash
# Invariant 14's clock rule, as named mutants: each planted alone and each
# required to be caught by the test named beside it, failing on its assertions
# (a build failure or a panic does not count). The named tests are run first
# against the unchanged tree and must pass there, so a red result means the
# mutant and not the tree.
#
#   scripts/clock-mutants.sh              every mutant
#   scripts/clock-mutants.sh C3 C18       the ones named
#   CLOCK_MUTANTS="C3 C18" scripts/clock-mutants.sh   the same
#
# A mutant replaces one exact piece of source text; the text must occur exactly
# once, so a refactor that moves it makes this script fail loudly instead of
# measuring nothing. Every file is restored from memory after each mutant,
# whatever happens. The runner is scripts/quarantine-mutants.sh's.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import os, subprocess, sys

A = "internal/api/api.go"
X = "internal/xaa/idjag.go"
G = "internal/agents/agents.go"
API = "internal/api"
AHEAD = ["TestATokenDatedAheadOfThisClockIsStillCoveredByARevocation"]
WITHIN = ["TestAForeignTokenIssuedWithinTheSkewAfterARevocationIsRefused"]
OWN = ["TestAnOwnTokenIssuedAfterARevocationIsExchangedAtOnce"]
FUTURE = ["TestAnInputTokenFromTheFutureIsRefused"]
NBF = ["TestAnInputNotYetValidIsRefused"]
EDGE = ["TestAnInputDatedUpToTheSkewAheadIsStillExchanged"]
XAHEAD = ["TestAnIdJagDatedAheadOfThisClockIsStillCoveredByARevocation"]
XNBF = ["TestAnIdJagNotYetValidIsRefused"]
WL = ["TestAWorkloadTokenNotYetValidIsRefused"]
M = [
 # id, what the mutant does, file, text, replacement, package, killing tests
 ("C1", "the subject token is asked about with its own iat", A,
  "\tsubIAT := s.askedIssuedAt(subject, subIss, now)", "\tsubIAT, _ := asUnix(subject[\"iat\"])",
  API, AHEAD),
 ("C2", "the actor token is asked about with its own iat", A,
  "\tactorIAT := s.askedIssuedAt(actor, actorIss, now)", "\tactorIAT, _ := asUnix(actor[\"iat\"])",
  API, AHEAD),
 ("C3", "the iat asked about is not clamped to now", A,
  "\tiat = min(iat, now.Unix())\n", "",
  API, WITHIN),
 ("C4", "a foreign token is asked about without the skew taken off", A,
  "\tif iss != s.Cfg.Issuer {\n\t\tiat -= int64(InputMaxSkew / time.Second)", "\tif false {\n\t\tiat -= int64(InputMaxSkew / time.Second)",
  API, AHEAD),
 ("C5", "this service's own tokens have the skew taken off too", A,
  "\tif iss != s.Cfg.Issuer {\n\t\tiat -=", "\tif true {\n\t\tiat -=",
  API, OWN),
 ("C6", "half the skew is taken off", A,
  "\t\tiat -= int64(InputMaxSkew / time.Second)", "\t\tiat -= int64(InputMaxSkew / time.Second / 2)",
  API, WITHIN),
 ("C7", "a date beyond the skew is not refused", A,
  "if v, ok := asUnix(raw); !ok || v > latest {", "if v, ok := asUnix(raw); !ok || v > latest+1000000 {",
  API, FUTURE + NBF),
 ("C8", "a date exactly at the skew is refused", A,
  "if v, ok := asUnix(raw); !ok || v > latest {", "if v, ok := asUnix(raw); !ok || v >= latest {",
  API, EDGE),
 ("C9", "the skew is zero", A,
  "const InputMaxSkew = 60 * time.Second", "const InputMaxSkew = 0 * time.Second",
  API, EDGE),
 ("C10", "a date that cannot be read is accepted", A,
  "if v, ok := asUnix(raw); !ok || v > latest {", "if v, ok := asUnix(raw); ok && v > latest {",
  API, FUTURE + NBF),
 ("C11", "an input's nbf is not read", A,
  "\tfor _, claim := range []string{\"iat\", \"nbf\"} {", "\tfor _, claim := range []string{\"iat\"} {",
  API, NBF),
 ("C12", "an input's iat is not bounded", A,
  "\tfor _, claim := range []string{\"iat\", \"nbf\"} {", "\tfor _, claim := range []string{\"nbf\"} {",
  API, FUTURE),
 ("C13", "a subject not yet valid is logged as any bad subject token", A,
  "\tif errors.Is(err, errNotYetValid) {\n\t\tdeny(\"\", \"subject_not_yet_valid\"",
  "\tif false {\n\t\tdeny(\"\", \"subject_not_yet_valid\"",
  API, FUTURE),
 ("C14", "an actor not yet valid is logged as any bad actor token", A,
  "\tif errors.Is(err, errNotYetValid) {\n\t\tdeny(holder, \"actor_not_yet_valid\"",
  "\tif false {\n\t\tdeny(holder, \"actor_not_yet_valid\"",
  API, FUTURE),
 ("C15", "the NumericDate reader takes any number", "internal/numericdate/numericdate.go",
  "if !ok || math.IsNaN(f) || f < 0 || f > Max {", "if !ok || math.IsNaN(f) {",
  API, FUTURE),
 ("C16", "verifyInput reads the clock again", A,
  "\tif now.Unix() >= exp {", "\tif s.now().Unix() >= exp {",
  API, ["TestAnInputIsJudgedAtTheExchangesOneReadingOfTheClock"]),
 ("C17", "the pending removals are asked about with a later iat", A,
  "s.removalPending([]string{actorSub}, actorIAT)", "s.removalPending([]string{actorSub}, actorIAT+120)",
  API, ["TestAPendingRemovalIsAskedAboutWithTheClampedIat"]),
 ("C18", "Cross App Access does not take the skew off", "internal/api/xaa.go",
  "\tissuedAt := min(result.IssuedAt, now.Unix()) - int64(xaa.MaxSkew/time.Second)", "\tissuedAt := min(result.IssuedAt, now.Unix())",
  API, XAHEAD),
 ("C19", "Cross App Access asks with the assertion's own iat", "internal/api/xaa.go",
  "\tissuedAt := min(result.IssuedAt, now.Unix()) - int64(xaa.MaxSkew/time.Second)", "\tissuedAt := result.IssuedAt",
  API, XAHEAD),
 ("C20", "Cross App Access reads an unreadable date", X,
  "\t\t\tif _, ok := asUnix(raw); !ok {\n\t\t\t\treturn Assertion{}, ErrBadNumericDate", "\t\t\tif _, ok := asUnix(raw); ok && !ok {\n\t\t\t\treturn Assertion{}, ErrBadNumericDate",
  API, XNBF),
 ("C21", "Cross App Access does not compare nbf", X,
  "ok && nbf > latest {", "ok && nbf < 0 {",
  API, XNBF),
 ("C22", "Cross App Access refuses an nbf exactly at the skew", X,
  "ok && nbf > latest {", "ok && nbf >= latest {",
  API, XNBF),
 ("C23", "Cross App Access logs nbf under another reason", "internal/api/xaa.go",
  "\tcase errors.Is(err, xaa.ErrNotYetValid):", "\tcase false && errors.Is(err, xaa.ErrNotYetValid):",
  API, ["TestEachAssertionRefusalReachesTheLogUnderItsOwnReason"]),
 ("C24", "Cross App Access logs an unreadable date under another reason", "internal/api/xaa.go",
  "\tcase errors.Is(err, xaa.ErrBadNumericDate):", "\tcase false && errors.Is(err, xaa.ErrBadNumericDate):",
  API, ["TestEachAssertionRefusalReachesTheLogUnderItsOwnReason"]),
 ("C25", "a workload token's unreadable date is read", G,
  "\t\t\tif _, ok := asUnix(raw); !ok {\n\t\t\t\treturn Workload{}, ErrBadNumericDate", "\t\t\tif _, ok := asUnix(raw); ok && !ok {\n\t\t\t\treturn Workload{}, ErrBadNumericDate",
  "internal/agents", WL),
 ("C26", "a workload token's nbf is not compared", G,
  "ok && nbf > latest {", "ok && nbf < 0 {",
  "internal/agents", WL),
 ("C27", "a workload token's nbf exactly at the skew is refused", G,
  "ok && nbf > latest {", "ok && nbf >= latest {",
  "internal/agents", WL),
]

only = set(sys.argv[1:]) or set(os.environ.get("CLOCK_MUTANTS", "").split())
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
