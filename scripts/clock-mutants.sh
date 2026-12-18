#!/usr/bin/env bash
# Invariant 14's clock rule, as named mutants: each planted alone and each
# required to be caught by the test named beside it, failing on its assertions
# (a build failure or a panic does not count). The named tests are run first
# against the unchanged tree and must pass there, so a red result means the
# mutant and not the tree.
#
#   scripts/clock-mutants.sh              every mutant
#   scripts/clock-mutants.sh C3 C11       the ones named
#   CLOCK_MUTANTS="C3 C11" scripts/clock-mutants.sh   the same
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
API = "internal/api"
AHEAD = ["TestATokenDatedAheadOfThisClockIsStillCoveredByARevocation"]
FUTURE = ["TestAnInputTokenFromTheFutureIsRefused"]
NBF = ["TestAnInputNotYetValidIsRefused"]
EDGE = ["TestAnInputDatedUpToTheSkewAheadIsStillExchanged"]
M = [
 # id, what the mutant does, file, text, replacement, package, killing tests
 ("C1", "the subject token is asked about with its own iat", A,
  "\tsubIAT := issuedNoLaterThan(subject, now)", "\tsubIAT, _ := asUnix(subject[\"iat\"])",
  API, AHEAD),
 ("C2", "the actor token is asked about with its own iat", A,
  "\tactorIAT := issuedNoLaterThan(actor, now)", "\tactorIAT, _ := asUnix(actor[\"iat\"])",
  API, AHEAD),
 ("C3", "the clamp returns the token's iat", A,
  "\treturn min(iat, now.Unix())", "\treturn iat",
  API, AHEAD),
 ("C4", "an iat beyond the skew is not refused", A,
  "ok && time.Unix(iat, 0).After(now.Add(InputMaxSkew)) {", "ok && false {",
  API, FUTURE),
 ("C5", "an iat exactly at the skew is refused", A,
  "ok && time.Unix(iat, 0).After(now.Add(InputMaxSkew)) {", "ok && !time.Unix(iat, 0).Before(now.Add(InputMaxSkew)) {",
  API, EDGE),
 ("C6", "the skew is zero", A,
  "const InputMaxSkew = 60 * time.Second", "const InputMaxSkew = 0 * time.Second",
  API, EDGE),
 ("C7", "an input's nbf is not read", A,
  "\tif raw, present := claims[\"nbf\"]; present {", "\tif raw, present := claims[\"nbf\"]; present && false {",
  API, NBF),
 ("C8", "an nbf that is not a NumericDate is ignored", A,
  "!ok || time.Unix(nbf, 0).After(now.Add(InputMaxSkew)) {", "ok && time.Unix(nbf, 0).After(now.Add(InputMaxSkew)) {",
  API, NBF),
 ("C9", "a subject not yet valid is logged as any bad subject token", A,
  "\tif errors.Is(err, errNotYetValid) {\n\t\tdeny(\"\", \"subject_not_yet_valid\"",
  "\tif false {\n\t\tdeny(\"\", \"subject_not_yet_valid\"",
  API, FUTURE),
 ("C10", "an actor not yet valid is logged as any bad actor token", A,
  "\tif errors.Is(err, errNotYetValid) {\n\t\tdeny(holder, \"actor_not_yet_valid\"",
  "\tif false {\n\t\tdeny(holder, \"actor_not_yet_valid\"",
  API, FUTURE),
 ("C11", "Cross App Access asks the list with the assertion's own iat", "internal/api/xaa.go",
  "\tissuedAt := min(result.IssuedAt, now.Unix())", "\tissuedAt := result.IssuedAt",
  API, ["TestAnIdJagDatedAheadOfThisClockIsStillCoveredByARevocation"]),
 ("C12", "Cross App Access does not read nbf", "internal/xaa/idjag.go",
  "\tif raw, present := claims[\"nbf\"]; present {", "\tif raw, present := claims[\"nbf\"]; present && false {",
  API, ["TestAnIdJagNotYetValidIsRefused"]),
 ("C13", "Cross App Access ignores an nbf that is not a NumericDate", "internal/xaa/idjag.go",
  "!ok || time.Unix(nbf, 0).After(now.Add(MaxSkew)) {", "ok && time.Unix(nbf, 0).After(now.Add(MaxSkew)) {",
  API, ["TestAnIdJagNotYetValidIsRefused"]),
 ("C14", "Cross App Access logs nbf under another reason", "internal/api/xaa.go",
  "\tcase errors.Is(err, xaa.ErrNotYetValid):", "\tcase false && errors.Is(err, xaa.ErrNotYetValid):",
  API, ["TestEachAssertionRefusalReachesTheLogUnderItsOwnReason"]),
 ("C15", "a workload token's nbf is not read", "internal/agents/agents.go",
  "\tif raw, present := claims[\"nbf\"]; present {", "\tif raw, present := claims[\"nbf\"]; present && false {",
  "internal/agents", ["TestAWorkloadTokenNotYetValidIsRefused"]),
 ("C16", "a workload token's nbf that is not a NumericDate is ignored", "internal/agents/agents.go",
  "!ok || time.Unix(nbf, 0).After(now.Add(MaxSkew)) {", "ok && time.Unix(nbf, 0).After(now.Add(MaxSkew)) {",
  "internal/agents", ["TestAWorkloadTokenNotYetValidIsRefused"]),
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
