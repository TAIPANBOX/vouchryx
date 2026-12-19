#!/usr/bin/env bash
# The audit journal's mutants (invariant 39): each planted alone and
# each required to be caught by the test named beside it, failing on its
# assertions (a build failure or a panic does not count). The named tests are
# run first against the unchanged tree and must pass there, so a red result
# means the mutant and not the tree.
#
#   scripts/audit-mutants.sh            every mutant
#   scripts/audit-mutants.sh A3 A7      the ones named
#   AUDIT_MUTANTS="A3 A7" scripts/audit-mutants.sh   the same
#
# A mutant replaces one exact piece of source text; the text must occur exactly
# once, so a refactor that moves it makes this script fail loudly instead of
# measuring nothing. Every file is restored from memory after each mutant,
# whatever happens.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import os, subprocess, sys

AU = "internal/audit/audit.go"
AS = "internal/api/store.go"
AA = "internal/api/audit.go"
AP = "internal/api/api.go"
AG = "internal/api/agents.go"
AQ = "internal/api/quarantine.go"
MN = "cmd/vouchryx/main.go"
CF = "internal/config/audit.go"
A = "internal/audit"
API = "internal/api"
M = [
 # id, what the mutant does, file, text, replacement, package, killing tests
 ("A1", "a revocation is not recorded", AS,
  "\treturn nil, storeErr, s.appendAudit(a)", "\treturn nil, storeErr, nil",
  API, ["TestARevocationByJTIIsInTheAuditJournal", "TestABanOfAPersonIsInTheAuditJournalAndSaysItIsDurable"]),
 ("A2", "a revocation the store refused is recorded as durable", AS,
  "\ta.Outcome, a.Durable = audit.Applied, s.Store != nil && storeErr == nil\n\treturn nil, storeErr, s.appendAudit(a)",
  "\ta.Outcome, a.Durable = audit.Applied, s.Store != nil\n\treturn nil, storeErr, s.appendAudit(a)",
  API, ["TestARevocationTheStoreRefusedIsRecordedAsNotDurable"]),
 ("A3", "a lift is not recorded", AS,
  "\treturn liftOutcome{Audit: s.appendAudit(a)}", "\treturn liftOutcome{}",
  API, ["TestALiftIsInTheAuditJournal"]),
 ("A4", "a lift is recorded as not durable on a working store", AS,
  "\ta.Outcome, a.Durable = audit.Applied, s.Store != nil\n\treturn liftOutcome{",
  "\ta.Outcome, a.Durable = audit.Applied, false\n\treturn liftOutcome{",
  API, ["TestALiftIsInTheAuditJournal"]),
 ("A5", "a lift is made while the journal is broken", AS,
  "\tif err := s.auditBroken(); err != nil {", "\tif err := error(nil); err != nil {",
  API, ["TestALiftIsNotMadeWhileTheJournalIsBroken"]),
 ("A6", "a revocation the journal refused is answered 200", AP,
  "\tif auditErr != nil {\n\t\t// In force, and on the store", "\tif false && auditErr != nil {\n\t\t// In force, and on the store",
  API, ["TestARevocationTheJournalRefusedStaysInForceAndAnswers503"]),
 ("A7", "a lift whose own record failed is answered 200", AG,
  "\tcase got.Audit != nil:\n\t\t// The journal broke on this very write", "\tcase false && got.Audit != nil:\n\t\t// The journal broke on this very write",
  API, ["TestALiftWhoseOwnRecordFailedIsInForceAndSaysSo"]),
 ("A8", "a refused action is not recorded", AA,
  "\tif err := s.appendAudit(r); err != nil {\n\t\tlog.Printf(\"vouchryx: the refused",
  "\tif err := error(nil); err != nil {\n\t\tlog.Printf(\"vouchryx: the refused",
  API, ["TestARefusedActionIsRecordedWithWhyAndAnUnauthenticatedOneIsNot"]),
 ("A9", "a refused revocation is not recorded", AP,
  "\t\ts.auditRefused(rec, why)\n", "",
  API, ["TestARefusedActionIsRecordedWithWhyAndAnUnauthenticatedOneIsNot"]),
 ("A10", "a refused lift is not recorded", AG,
  "\t\ts.auditRefused(rec, why)\n", "",
  API, ["TestARefusedActionIsRecordedWithWhyAndAnUnauthenticatedOneIsNot"]),
 ("A11", "a removal is not recorded", AQ,
  "\tif err := s.appendAudit(audit.Record{", "\tif err := (func(audit.Record) error { return nil })(audit.Record{",
  API, ["TestARemovedAgentIsInTheAuditJournal", "TestAPendingRemovalIsRecordedWhenTheListTakesIt"]),
 ("A12", "a removal the journal refused is not reported", AQ,
  "\t}); err != nil && out.AuditErr == nil {", "\t}); false && err != nil && out.AuditErr == nil {",
  API, ["TestARemovalTheJournalRefusedIsInForceAndSaysSo"]),
 ("A13", "a retry's refused record is dropped from the pass", AQ,
  "\tif later.AuditErr != nil && out.AuditErr == nil {", "\tif false {",
  API, ["TestARetriedRemovalTheJournalRefusedIsReportedByThePass"]),
 ("A14", "a revocation's record names no key", AP,
  "Actor: body.Actor, Reason: body.Reason, Key: keyActor,", "Actor: body.Actor, Reason: body.Reason,",
  API, ["TestARevocationByJTIIsInTheAuditJournal"]),
 ("A15", "a lift's record names no key", AG,
  "Reason: body.Reason, Key: keyActor}", "Reason: body.Reason}",
  API, ["TestALiftIsInTheAuditJournal"]),
 ("A16", "a record is stamped at the wall clock rather than the server's", AA,
  "\tr.TS = s.now().UTC().Format(time.RFC3339Nano)", "\tr.TS = time.Now().UTC().Format(time.RFC3339Nano)",
  API, ["TestARevocationByJTIIsInTheAuditJournal"]),
 ("A17", "a failed write does not break the journal", AU,
  "\tif err := j.step(\"write\"); err != nil {\n\t\tj.broken = fmt.Errorf(\"the audit journal stopped taking writes after: %w\", err)\n\t\treturn j.broken",
  "\tif err := j.step(\"write\"); err != nil {\n\t\treturn err",
  A, ["TestAFailedWriteBreaksTheJournalForEveryLaterWrite"]),
 ("A18", "a failed sync does not break the journal", AU,
  "\tif err := j.step(\"sync\"); err != nil {\n\t\tj.broken = fmt.Errorf(\"the audit journal stopped taking writes after: %w\", err)\n\t\treturn j.broken",
  "\tif err := j.step(\"sync\"); err != nil {\n\t\treturn err",
  A, ["TestAFailedWriteBreaksTheJournalForEveryLaterWrite"]),
 ("A19", "a broken journal takes the next write", AU,
  "\tif j.broken != nil {\n\t\treturn j.broken\n\t}\n\tif j.f == nil {\n\t\treturn errClosed\n\t}\n\t// The path still names",
  "\tif j.f == nil {\n\t\treturn errClosed\n\t}\n\t// The path still names",
  A, ["TestAFailedWriteBreaksTheJournalForEveryLaterWrite"]),
 ("A20", "a journal others can reach is opened", AU,
  "\tif perm := fi.Mode().Perm(); perm&0o007 != 0 {", "\tif perm := fi.Mode().Perm(); false && perm&0o007 != 0 {",
  A, ["TestAJournalOthersCanReachIsRefusedAndGroupAccessIsSaid"]),
 ("A21", "a new journal is created readable by others", AU,
  "os.O_RDWR|os.O_APPEND|os.O_CREATE|noFollow, 0o600)", "os.O_RDWR|os.O_APPEND|os.O_CREATE|noFollow, 0o644)",
  A, ["TestANewJournalIsMode600"]),
 ("A22", "a path that is not a regular file is opened", AU,
  "\tif !fi.Mode().IsRegular() {", "\tif false {",
  A, ["TestAPathThatIsNotARegularFileIsRefused"]),
 ("A23", "the journal is not locked", AU,
  "\t\terr = lock(f, path)\n", "\t\t_ = path\n",
  A, ["TestASecondOpenOfTheSameJournalIsRefusedUntilTheFirstCloses"]),
 ("A24", "a torn last line is left in place", AU,
  "\tkeep, err := afterLastNewline(f, size)", "\t_, err := afterLastNewline(f, size)\n\tkeep := size",
  A, ["TestAJournalCutAtEveryByteKeepsExactlyItsWholeLines"]),
 ("A25", "the cut keeps the newline's offset rather than after it", AU,
  "\t\t\t\treturn start + int64(i) + 1, nil", "\t\t\t\treturn start + int64(i), nil",
  A, ["TestAJournalCutAtEveryByteKeepsExactlyItsWholeLines"]),
 ("A26", "the search for the last newline stops at the first window", AU,
  "\t\tend = start\n", "\t\tend = 0\n",
  A, ["TestALongTornLineIsCutToTheLastWholeLine"]),
 ("A27", "a closed journal takes a write", AU,
  "\tif j.f == nil {\n\t\treturn errClosed\n\t}\n\t// The path still names",
  "\t// The path still names",
  A, ["TestAClosedJournalTakesNoWrite"]),
 ("A28", "the journal is opened and never handed to the server", MN,
  "\tsrv.Audit = j\n", "",
  "cmd/vouchryx", ["TestARemovalFoundAtTheStartIsInTheAuditJournal"]),
 ("A29", "an unset journal is not said at startup", MN,
  "\t\tlog.Printf(\"vouchryx: %s is unset, so an operator's", "\t\t_ = fmt.Sprintf(\"vouchryx: %s is unset, so an operator's",
  "cmd/vouchryx", ["TestTheStartupLogSaysOperatorActionsHaveNoDurableRecordWithoutAJournal"]),
 ("A30", "a journal that cannot be opened lets the service start", MN,
  "\t\tfmt.Fprintf(stderr, \"vouchryx: refusing to start: %v\\n\", err)\n\t\treturn nil, false",
  "\t\t_ = err\n\t\treturn nil, true",
  "cmd/vouchryx", ["TestAnAuditJournalThatCannotBeOpenedRefusesTheStart"]),
 ("A31", "a removal's refused record is not logged", MN,
  "\tif r.AuditErr != nil {", "\tif false {",
  "cmd/vouchryx", ["TestAPassWhoseRemovalTheJournalRefusedSaysSo"]),
 ("A32", "a journal on another file this service owns is accepted", CF,
  "\t\tif resolved(other+o.suffix) == mine {", "\t\tif false && resolved(other+o.suffix) == mine {",
  "internal/config", ["TestAnAuditPathThatIsAnotherOwnedFileOrMalformedRefusesToStart", "TestTheAuditPathIsNeverTheSigningKey"]),
 ("A33", "the files beside the store are not compared", CF,
  "resolved(other+o.suffix) == mine", "resolved(other) == mine",
  "internal/config", ["TestAnAuditPathThatIsAnotherOwnedFileOrMalformedRefusesToStart"]),
 ("A34", "a path with spaces around it is accepted", CF,
  "\tif strings.TrimSpace(raw) != raw {", "\tif false {",
  "internal/config", ["TestAnAuditPathThatIsAnotherOwnedFileOrMalformedRefusesToStart"]),
 ("A35", "a path naming a directory is accepted", CF,
  "\tif strings.HasSuffix(raw, \"/\") || filepath.Base(raw) == \".\" || filepath.Base(raw) == \"..\" {", "\tif false {",
  "internal/config", ["TestAnAuditPathThatIsAnotherOwnedFileOrMalformedRefusesToStart"]),
 ("A36", "an agent's removal the store refused is recorded as durable", AQ,
  "Expires: e.Expires, Durable: durable,", "Expires: e.Expires, Durable: true,",
  API, ["TestARemovalTheStoreRefusedIsRecordedAsNotDurable"]),
 ("A37", "a journal no longer at its path takes the next write", AU,
  "\tif err == nil {\n\t\terr = sameAsPath(held, j.path)\n\t}", "\t_ = held",
  A, ["TestAJournalNoLongerAtItsPathBreaksAtTheNextWrite"]),
 ("A38", "a file swapped in after the open is taken", AU,
  "\t\t// between the check and the open.\n\t\terr = sameAsPath(held, path)", "\t\t// between the check and the open.\n\t\t_ = path",
  A, ["TestAFileSwappedInAfterTheOpenIsRefused"]),
 ("A39", "a journal that is another owned file by another name is opened", AU,
  "\t\terr = notOwned(path, held, owned)", "\t\t_ = owned",
  A, ["TestAJournalThatIsAnotherOwnedFileUnderAnyNameIsRefused"]),
 ("A40", "the setting's paths are compared as written", CF,
  "\t\tif resolved(other+o.suffix) == mine {", "\t\tif filepath.Clean(other+o.suffix) == filepath.Clean(raw) && mine != \"\" {",
  "internal/config", ["TestAnAuditPathThatIsTheStoreUnderAnotherSpellingRefusesToStart"]),
 ("A41", "a journal its group can reach is refused", AU,
  "perm&0o007 != 0 {", "perm&0o077 != 0 {",
  A, ["TestAJournalOthersCanReachIsRefusedAndGroupAccessIsSaid"]),
 ("A42", "group access is never said", AU,
  "\t\tgot.GroupAccess = held.Mode().Perm()&0o070 != 0", "\t\tgot.GroupAccess = false",
  A, ["TestAJournalOthersCanReachIsRefusedAndGroupAccessIsSaid"]),
 ("A43", "a journal another user owns is opened", AU,
  "\tif !ownedByThisUser(fi) {", "\tif false {",
  A, ["TestAJournalOfAnotherUserIsRefused"]),
 ("A44", "a directory others can write is accepted", AU,
  "\tif err := dirUsable(filepath.Dir(path)); err != nil {", "\tif err := dirUsable(filepath.Dir(path)); false && err != nil {",
  A, ["TestADirectoryOthersCanWriteIsRefusedUnlessSticky"]),
 ("A45", "a sticky directory others can write is refused", AU,
  "m.Perm()&0o002 != 0 && m&os.ModeSticky == 0 {", "m.Perm()&0o002 != 0 {",
  A, ["TestADirectoryOthersCanWriteIsRefusedUnlessSticky"]),
 ("A46", "the tail is judged by a size read before the lock", AU,
  "\tif err == nil {\n\t\t// The size is read under the lock: a previous owner that appended\n\t\t// between an earlier stat and the lock has finished by now.\n\t\theld, err = f.Stat()\n\t}\n", "",
  A, ["TestTheTailIsJudgedUnderTheLock"]),
 ("A47", "the same revocation repeated is held again", "internal/revoke/revoke.go",
  "\t\tif !sameRevocation(x, e) {", "\t\tif true {",
  "internal/revoke", ["TestTheSameRevocationRepeatedIsHeldOnce", "TestAFullListStillTakesARepeatOfWhatItHolds"]),
 ("A48", "another reason is taken for the same revocation", "internal/revoke/revoke.go",
  " && a.Actor == b.Actor && a.Reason == b.Reason", "",
  "internal/revoke", ["TestTheSameRevocationRepeatedIsHeldOnce"]),
 ("A49", "a plain revocation covers a ban", "internal/revoke/revoke.go",
  " && a.Expires >= b.Expires && (a.Ban || !b.Ban)", " && a.Expires >= b.Expires",
  "internal/revoke", ["TestTheSameRevocationRepeatedIsHeldOnce"]),
 ("A50", "a ban replacing a revocation records no ban", "internal/revoke/revoke.go",
  "\t\t\tl.entries[i] = e\n\t\t\tif e.Ban {\n\t\t\t\tl.recordBan(e)\n\t\t\t}", "\t\t\tl.entries[i] = e",
  "internal/revoke", ["TestTheSameRevocationRepeatedIsHeldOnce"]),
 ("A51", "a revocation not recorded does not say it is in force", AP,
  "map[string]any{\"detail\": auditErr.Error()}, inForce(body.Ban, e, s.Store != nil))", "map[string]any{\"detail\": auditErr.Error()})",
  API, ["TestARevocationNotRecordedSaysItIsInForceAndARepeatIsHeldOnce"]),
 ("A52", "a revocation the store refused does not say it is in force", AP,
  "map[string]any{\"detail\": storeErr.Error()}, inForce(body.Ban, e, false))", "map[string]any{\"detail\": storeErr.Error()})",
  API, ["TestARevocationTheStoreRefusedSaysItIsInForce"]),
 ("A53", "a lift not recorded does not say it was lifted", AG,
  "\t\t\tmap[string]any{\"lifted\": true, \"durable\": s.Store != nil})", "\t\t\tnil)",
  API, ["TestALiftWhoseRecordFailedSaysItWasLifted"]),
 ("A54", "a lift asks whether the subject is banned outside the step", AS,
  "\ts.storeMu.Lock()\n\tdefer s.storeMu.Unlock()\n\tif _, banned := s.Revs.Banned([]string{e.Subject}); !banned {\n\t\treturn liftOutcome{NotBanned: true}\n\t}\n",
  "\tif _, banned := s.Revs.Banned([]string{e.Subject}); !banned {\n\t\treturn liftOutcome{NotBanned: true}\n\t}\n\ts.storeMu.Lock()\n\tdefer s.storeMu.Unlock()\n",
  API, ["TestTwoLiftsAtOnceRecordOneLift"]),
 ("A55", "a refused line keeps its free text whole", AA,
  "\tr.Actor, r.Reason = capField(r.Actor), capField(r.Reason)", "",
  API, ["TestARefusedLineCutsItsFreeText"]),
 ("A56", "a line is stamped to the second", AA,
  "Format(time.RFC3339Nano)", "Format(time.RFC3339)",
  API, ["TestALineIsStampedToTheNanosecond"]),
 ("A57", "the health route says nothing of a broken journal", AP,
  "\t\tif s.auditBroken() != nil {", "\t\tif false {",
  API, ["TestTheHealthRouteSaysTheJournalIsBroken"]),
 ("A58", "the journal is not compared with the other files as files", MN,
  "audit.Open(cfg.AuditPath, config.OwnedPaths())", "audit.Open(cfg.AuditPath, nil)",
  "cmd/vouchryx", ["TestAJournalThatIsAHardLinkToTheStoreRefusesTheStart"]),
 ("A59", "a journal its group can reach is not said at startup", MN,
  "\tif got.GroupAccess {", "\tif false {",
  "cmd/vouchryx", ["TestAJournalItsGroupCanReachStartsAndSaysSo"]),
]

only = set(sys.argv[1:]) or set(os.environ.get("AUDIT_MUTANTS", "").split())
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
