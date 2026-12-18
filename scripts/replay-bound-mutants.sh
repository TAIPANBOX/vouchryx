#!/usr/bin/env bash
# The jti replay cache's per-issuer bound (invariant 34, and 18 for Cross App
# Access): each mutant planted alone and required to be caught by the test
# named beside it, failing on its assertions (a build failure or a panic does
# not count). The named tests are run first against the unchanged tree and
# must pass there, so a red result means the mutant and not the tree.
#
#   scripts/replay-bound-mutants.sh          every mutant
#   scripts/replay-bound-mutants.sh R3 R7    the ones named
#   REPLAY_MUTANTS="R3 R7" scripts/replay-bound-mutants.sh   the same
#
# A mutant replaces one exact piece of source text; the text must occur exactly
# once, so a refactor that moves it makes this script fail loudly instead of
# measuring nothing. Every file is restored from memory after each mutant.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import os, subprocess, sys

R = "internal/xaa/replay.go"
X = "internal/xaa"
API = "internal/api"
M = [
 # id, what the mutant does, file, text, replacement, package, killing tests
 ("R1", "an issuer is never held to its own bound", R,
  "if c.held[iss] >= c.perIssuer {", "if false && c.held[iss] >= c.perIssuer {",
  X, ["TestOneIssuerAtItsBoundIsRefusedAndOthersAreNot"]),
 ("R2", "the bound is judged before the repeat", R,
  "\tkey := iss + \"\\x00\" + jti\n", "\tkey := iss + \"\\x00\" + jti\n\tif c.held[iss] >= c.perIssuer {\n\t\treturn ErrReplayIssuerFull\n\t}\n",
  X, ["TestAReplayAtTheIssuersBoundIsStillAReplay"]),
 ("R3", "the issuer's bound is applied to the whole cache", R,
  "if c.held[iss] >= c.perIssuer {", "if len(c.seen) >= c.perIssuer {",
  X, ["TestOneIssuerAtItsBoundIsRefusedAndOthersAreNot"]),
 ("R4", "an issuer's count is never given back", R,
  "if c.held[iss]--; c.held[iss] <= 0 {", "if c.held[iss] <= 0 {",
  X, ["TestAnIssuersRoomComesBackAsItsEntriesExpire"]),
 ("R5", "an issuer with nothing left is kept", R,
  "\t\t\t\tdelete(c.held, iss)\n", "\t\t\t\t_ = iss\n",
  X, ["TestAnIssuerWithNothingLeftIsForgotten"]),
 ("R6", "an issuer's count is never raised", R,
  "\tc.held[iss]++\n", "\t_ = iss\n",
  X, ["TestOneIssuerAtItsBoundIsRefusedAndOthersAreNot"]),
 ("R7", "the whole-cache ceiling is dropped", R,
  "if len(c.seen) >= c.total {", "if false && len(c.seen) >= c.total {",
  X, ["TestTheTotalCeilingRefusesAnIssuerUnderItsOwnBound", "TestTheReplayCacheRefusesRatherThanGrowWithoutBound"]),
 ("R8", "the ceiling refuses with the issuer's error", R,
  "\t\treturn ErrReplayCacheFull\n", "\t\treturn ErrReplayIssuerFull\n",
  X, ["TestTheTotalCeilingRefusesAnIssuerUnderItsOwnBound"]),
 ("R9", "an entry still counts in the second it expires", R,
  "c.nextExp <= nowUnix {", "c.nextExp < nowUnix {",
  X, ["TestAnEntryIsGoneAtTheSecondItExpires"]),
 ("R10", "the earliest expiry is not tracked as entries arrive", R,
  "if len(c.seen) == 0 || e < c.nextExp {", "if len(c.seen) == 0 {",
  X, ["TestAnEarlierExpiryRememberedLaterIsStillPruned"]),
 ("R11", "one issuer may hold as much as the whole cache", R,
  "const MaxReplayEntriesPerIssuer = 10_000", "const MaxReplayEntriesPerIssuer = 50_000",
  X, ["TestTheDefaultBoundsLeaveRoomForSeveralIssuers"]),
 ("R12", "the default cache has its two bounds swapped", R,
  "return NewReplayCacheBounded(MaxReplayEntriesPerIssuer, MaxReplayEntries)", "return NewReplayCacheBounded(MaxReplayEntries, MaxReplayEntriesPerIssuer)",
  X, ["TestTheReplayCacheRefusesRatherThanGrowWithoutBound"]),
 ("R13", "the peer door logs an issuer's bound as a replay", "internal/api/agents.go",
  "\t\t\tcase errors.Is(err, xaa.ErrReplayIssuerFull):\n\t\t\t\treason = \"peer_replay_issuer_full\"\n", "",
  API, ["TestAPeerAtItsOwnBoundIsRefusedAndSaysSo"]),
 ("R14", "the peer door logs the whole cache's ceiling as a replay", "internal/api/agents.go",
  "reason = \"peer_replay_cache_full\"", "reason = \"peer_replay_issuer_full\"",
  API, ["TestAFullPeerCacheStillRefusesEveryPeerUnderItsOwnReason"]),
 ("R15", "Cross App Access logs an IdP's bound under no reason of its own", "internal/api/xaa.go",
  "return \"assertion_replay_issuer_full\"", "return \"bad_assertion\"",
  API, ["TestAnIdpAtItsOwnBoundIsRefusedAndSaysSo", "TestEachAssertionRefusalReachesTheLogUnderItsOwnReason"]),
 ("R16", "a prune keeps the LATEST remaining expiry as the next scan", R,
  "if first == 0 || e < first {", "if first == 0 || e > first {",
  X, ["TestAPruneKeepsTheEarliestRemainingExpiry"]),
 ("R17", "the cache is not locked", R,
  "\tc.mu.Lock()\n\tdefer c.mu.Unlock()\n\tnowUnix := now.Unix()\n", "\tnowUnix := now.Unix()\n",
  X, ["TestManyCallersAtOnceLeaveTheCountsTrue"]),
 ("R18", "the issuer's bound is applied to the whole cache (seen through the peer door)", R,
  "if c.held[iss] >= c.perIssuer {", "if len(c.seen) >= c.perIssuer {",
  API, ["TestANoisyPeerDoesNotRefuseAnotherPeer"]),
 ("R19", "an assertion's jti is not held to the rule", "internal/xaa/idjag.go",
  "\tif !usableJTI(jti) {", "\tif false && !usableJTI(jti) {",
  X, ["TestAnIdJagWithAnUnusableJTIIsRefused"]),
 ("R20", "a jti may be one byte over the length bound", "internal/xaa/idjag.go",
  "len(jti) > MaxJTILength", "len(jti) > MaxJTILength+1",
  X, ["TestAnIdJagWithAnUnusableJTIIsRefused"]),
 ("R21", "a jti may carry a space or a control character", "internal/xaa/idjag.go",
  "jti[i] < 0x21 || jti[i] > 0x7e", "jti[i] < 0x00 || jti[i] > 0x7e",
  X, ["TestAnIdJagWithAnUnusableJTIIsRefused"]),
 ("R22", "an unusable jti is logged under no reason of its own", "internal/api/xaa.go",
  "return \"assertion_bad_jti\"", "return \"bad_assertion\"",
  API, ["TestEachAssertionRefusalReachesTheLogUnderItsOwnReason"]),
]

only = set(sys.argv[1:]) or set(os.environ.get("REPLAY_MUTANTS", "").split())
chosen = [m for m in M if not only or m[0] in only]
if only - {m[0] for m in M}:
    sys.exit(f"unknown mutant(s): {sorted(only - {m[0] for m in M})}")

def run(pkg, tests):
    pattern = "^(" + "|".join(tests) + ")$"
    p = subprocess.run(["go", "test", "-race", "-count=1", "-v", "-run", pattern, "./" + pkg + "/"],
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr

def failed(out):
    return sorted({l.split()[2] for l in out.splitlines() if l.startswith("--- FAIL: ")})

# The named tests exist and pass on the unchanged tree.
bad = []
for pkg in sorted({m[5] for m in chosen}):
    tests = sorted({t for m in chosen if m[5] == pkg for t in m[6]})
    p = subprocess.run(["go", "test", "-race", "-count=1", "-v", "-run", "^(" + "|".join(tests) + ")$", "./" + pkg + "/"],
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
    # Go kills the process with a fatal error, not a failed test, when two
    # goroutines write one map at once: that is the lock's absence being caught
    # by the test that was running, so it counts as that test failing.
    if not caught and "fatal error: concurrent map" in out:
        caught = [t for t in tests if "=== RUN   " + t in out]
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
