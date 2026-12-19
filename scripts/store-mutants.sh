#!/usr/bin/env bash
# The revocation store's mutants (invariants 17 and 38): each planted alone and
# each required to be caught by the test named beside it, failing on its
# assertions (a build failure or a panic does not count). The named tests are
# run first against the unchanged tree and must pass there, so a red result
# means the mutant and not the tree.
#
#   scripts/store-mutants.sh            every mutant
#   scripts/store-mutants.sh S3 S7      the ones named
#   STORE_MUTANTS="S3 S7" scripts/store-mutants.sh   the same
#
# A mutant replaces one exact piece of source text; the text must occur exactly
# once, so a refactor that moves it makes this script fail loudly instead of
# measuring nothing. Every file is restored from memory after each mutant,
# whatever happens.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import os, subprocess, sys

ST = "internal/revoke/store.go"
LK = "internal/revoke/lock_unix.go"
RV = "internal/revoke/revoke.go"
SV = "internal/api/store.go"
R = "internal/revoke"
API = "internal/api"
M = [
 # id, what the mutant does, file, text, replacement, package, killing tests
 ("S1", "the snapshot drops a standing ban whose revocation half expired", RV,
  "\t\tif !written[subject] {\n\t\t\tstanding = append(standing, b)",
  "\t\tif false && !written[subject] {\n\t\t\tstanding = append(standing, b)",
  R, ["TestTheSnapshotIsWhatAReopenRestores"]),
 ("S2", "the snapshot keeps the ban flag of a lifted or replaced ban", RV,
  "\t\t\tif b, ok := l.bans[e.Subject]; !ok || b != e || written[e.Subject] {",
  "\t\t\tif b, ok := l.bans[e.Subject]; false && (!ok || b != e || written[e.Subject]) {",
  R, ["TestTheSnapshotIsWhatAReopenRestores"]),
 ("S3", "the compaction takes its snapshot outside the lock", SV,
  "\ts.storeMu.Lock()\n\tdefer s.storeMu.Unlock()\n\tsnapshot := s.Revs.Snapshot(s.now())",
  "\tsnapshot := s.Revs.Snapshot(s.now())",
  API, ["TestACompactionBetweenALiftsWriteAndItsEffectDoesNotBringTheBanBack", "TestARevocationDuringACompactionIsNotLostByIt"]),
 ("S4", "a lift's write and its effect are not one step", SV,
  "func (s *Server) recordLift(e revoke.Entry, a audit.Record) liftOutcome {\n\ts.storeMu.Lock()\n\tdefer s.storeMu.Unlock()\n",
  "func (s *Server) recordLift(e revoke.Entry, a audit.Record) liftOutcome {\n",
  API, ["TestACompactionBetweenALiftsWriteAndItsEffectDoesNotBringTheBanBack"]),
 ("S5", "a revocation's list and store are not one step", SV,
  "func (s *Server) recordRevocation(e revoke.Entry, a audit.Record, key config.RevokeKey) (listErr, storeErr, auditErr error) {\n\ts.storeMu.Lock()\n\tdefer s.storeMu.Unlock()\n",
  "func (s *Server) recordRevocation(e revoke.Entry, a audit.Record, key config.RevokeKey) (listErr, storeErr, auditErr error) {\n",
  API, ["TestARevocationDuringACompactionIsNotLostByIt"]),
 ("S6", "a removal's list and store are not one step", "internal/api/quarantine.go",
  "\ts.storeMu.Lock()\n\tdefer s.storeMu.Unlock()\n\tsrc := s.Cfg.AgentsSource()",
  "\tsrc := s.Cfg.AgentsSource()",
  API, ["TestARevocationDuringACompactionIsNotLostByIt"]),
 ("S7", "the append handle is not reopened after the rename", ST,
  "\tif s.f != nil {\n\t\t_ = s.f.Close()\n\t\ts.f = nil\n\t}\n\terr = s.step(\"reopen\")\n\tvar f *os.File\n\tif err == nil {\n\t\tf, err = openAppend(s.path)\n\t}",
  "\terr = s.step(\"reopen\")\n\tf := s.f",
  R, ["TestAWriteAfterACompactionReachesTheFileThePathNames"]),
 ("S8", "a failed compaction clears the store's refusal", ST,
  "\tif err != nil {\n\t\treturn Compacted{}, err\n\t}\n\tif s.f != nil {",
  "\tif err != nil {\n\t\ts.broken = nil\n\t\treturn Compacted{}, err\n\t}\n\tif s.f != nil {",
  R, ["TestAFailedCompactionDoesNotRecoverABrokenStore"]),
 ("S9", "a successful compaction leaves the store refusing writes", ST,
  "\ts.f, s.broken, s.appended, s.size, s.base = f, nil, 0, size, size",
  "\ts.f, s.appended, s.size, s.base = f, 0, size, size",
  R, ["TestAStoreThatRefusedAWriteRecoversAtTheNextCompaction"]),
 ("S10", "a reopen that failed after the rename leaves the store appending to the replaced file", ST,
  "\tif s.f != nil {\n\t\t_ = s.f.Close()\n\t\ts.f = nil\n\t}\n\terr = s.step(\"reopen\")\n\tvar f *os.File\n\tif err == nil {\n\t\tf, err = openAppend(s.path)\n\t}\n\tif err != nil {\n\t\ts.broken = fmt.Errorf(\"the revocation store stopped taking writes after a compaction could not reopen it: %w\", err)\n\t\treturn Compacted{}, s.broken",
  "\terr = s.step(\"reopen\")\n\tvar f *os.File\n\tif err == nil {\n\t\tf, err = openAppend(s.path)\n\t}\n\tif err != nil {\n\t\treturn Compacted{}, err",
  R, ["TestACompactionThatFailsLeavesTheOldFileAndSaysSo"]),
 ("S11", "the lock is skipped", LK,
  "\tif err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {",
  "\tif err := error(nil); err != nil {",
  R, ["TestASecondOpenOfTheSameStoreIsRefusedAndTouchesNothing"]),
 ("S12", "the lock is taken on the data file the rename replaces", LK,
  "\tlp := path + \".lock\"", "\tlp := path",
  R, ["TestTheLockOutlivesACompaction"]),
 ("S13", "a broken store is not due", ST,
  "\treturn s.broken != nil || s.appended", "\treturn s.appended",
  R, ["TestAFailedCompactionDoesNotRecoverABrokenStore", "TestACompactionIsDueAfterEnoughLinesOrBytesOrAFailedWrite"]),
 ("S14", "the file's size never makes a compaction due", ST,
  " || s.size >= max(CompactAfterBytes, 2*s.base)", "",
  R, ["TestACompactionIsDueAfterEnoughLinesOrBytesOrAFailedWrite"]),
 ("S15", "the bar ignores how many entries are live", ST,
  "s.appended >= max(CompactAfterLines, 2*live)", "s.appended >= CompactAfterLines",
  R, ["TestACompactionIsDueAfterEnoughLinesOrBytesOrAFailedWrite"]),
 ("S16", "a write is not counted", ST,
  "\ts.appended++\n", "",
  R, ["TestACompactionIsDueAfterEnoughLinesOrBytesOrAFailedWrite"]),
 ("S17", "a compaction does not reset the count", ST,
  "\ts.f, s.broken, s.appended, s.size, s.base = f, nil, 0, size, size",
  "\ts.f, s.broken = f, nil\n\t_ = size",
  R, ["TestACompactionIsDueAfterEnoughLinesOrBytesOrAFailedWrite"]),
 ("S18", "the start sweeps nothing", ST,
  "\t\t\t_ = os.Remove(filepath.Join(dir, n.Name()))", "\t\t\t_ = n",
  R, ["TestTheStartSweepsOnlyThisStoresTemporaries", "TestACompactionCutShortAtEveryByteLeavesTheOldFile"]),
 ("S19", "the start sweeps every dotfile in the directory", ST,
  "\t\tif strings.HasPrefix(n.Name(), prefix) {", "\t\tif strings.HasPrefix(n.Name(), \".\") && prefix != \"\" {",
  R, ["TestTheStartSweepsOnlyThisStoresTemporaries"]),
 ("S20", "a pass compacts whether or not the store is due", SV,
  "\tif !force && !c.Due(len(snapshot)) {", "\tif false {",
  API, ["TestAStoreIsCompactedOnlyWhenDue"]),
 ("S21", "a pass never compacts a store that is due", SV,
  "\tif !force && !c.Due(len(snapshot)) {", "\tif !force {",
  API, ["TestACompactionMakesWhatTheStoreRefusedDurable"]),
 ("S22", "the compaction keeps the removals it made durable as undurable", SV,
  "\t\ts.removals.undurable = nil\n", "",
  API, ["TestACompactionMakesWhatTheStoreRefusedDurable"]),
 ("S23", "the watcher never compacts", "cmd/vouchryx/main.go",
  "\tif c, ok := srv.CompactStore(false); ok {", "\tif c, ok := (api.StoreCompaction{}), false; ok {",
  "cmd/vouchryx", ["TestAPassCompactsADueStoreAndSaysSo"]),
 ("S24", "a lift lifts nothing in memory", SV,
  "\ts.Revs.Lift(e.Subject)\n\ta.Outcome", "\ta.Outcome",
  API, ["TestACompactionBetweenALiftsWriteAndItsEffectDoesNotBringTheBanBack"]),
 ("S25", "the snapshot writes a standing ban only once its revocation half expired by the clock", RV,
  "\t\tif !written[subject] {\n\t\t\tstanding = append(standing, b)",
  "\t\tif !written[subject] && b.Expires <= now.Unix() {\n\t\t\tstanding = append(standing, b)",
  R, ["TestASnapshotKeepsABanWhoseEntryAReaderPrunedFirst"]),
 ("S26", "the byte bar ignores what the last rewrite left", ST,
  "s.size >= max(CompactAfterBytes, 2*s.base)", "s.size >= CompactAfterBytes",
  R, ["TestALargeLiveSetIsNotDueAgainRightAfterItsCompaction"]),
 ("S27", "a compaction does not move the byte bar's base", ST,
  "\ts.f, s.broken, s.appended, s.size, s.base = f, nil, 0, size, size",
  "\ts.f, s.broken, s.appended, s.size = f, nil, 0, size",
  R, ["TestALargeLiveSetIsNotDueAgainRightAfterItsCompaction"]),
 ("S28", "closing a broken store keeps it compactable", ST,
  "\tif s.broken == nil || errors.Is(s.broken, errStoreClosed) {",
  "\tif s.broken == nil {\n\t\ts.broken = errStoreClosed\n\t} else if true {\n\t} else if false {",
  R, ["TestAClosedStoreIsNeverCompactedEvenWhenBroken"]),
 ("S29", "a directory that cannot be synced while running is ignored", ST,
  "\tif err != nil && strictDir {", "\tif err != nil && false {",
  R, ["TestACompactionThatFailsLeavesTheOldFileAndSaysSo"]),
 ("S30", "the store does not keep the lock it took", ST,
  "\tst.lock = lock\n", "\t_ = lock\n",
  R, ["TestARemovedLockFileIsNoticed", "TestTheLockOutlivesACompaction"]),
 ("S31", "a removed lock file is not noticed", ST,
  "\tthere, err := os.Stat(lp)", "\tthere, err := held, error(nil)",
  R, ["TestARemovedLockFileIsNoticed"]),
 ("S32", "the signer is built before the store is this process's own", "cmd/vouchryx/main.go",
  "\tif cfg.RevocationsPath != \"\" {\n\t\tst, got, err := revoke.OpenStore(",
  "\tif early, err := buildSigner(cfg); err == nil {\n\t\t_ = early\n\t}\n\tif cfg.RevocationsPath != \"\" {\n\t\tst, got, err := revoke.OpenStore(",
  "cmd/vouchryx", ["TestASecondStartOnAHeldStoreRefusesBeforeItAsksKeyryx"]),
 ("S33", "the watcher's pass never asks whether the lock is in place", "cmd/vouchryx/main.go",
  "\tif err := srv.StoreLockErr(); err != nil {", "\tif err := error(nil); err != nil {",
  "cmd/vouchryx", ["TestAPassSaysWhenTheStoresLockIsNoLongerInPlace"]),
]

only = set(sys.argv[1:]) or set(os.environ.get("STORE_MUTANTS", "").split())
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
