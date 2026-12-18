#!/usr/bin/env bash
# Invariant 35's mutants, each planted alone and each required to be caught by
# the test named beside it, failing on its assertions (a build failure or a
# panic does not count). The named tests are run first against the unchanged
# tree and must pass there, so a red result means the mutant and not the tree.
#
#   scripts/quarantine-mutants.sh            every mutant
#   scripts/quarantine-mutants.sh M3 M41     the ones named
#   QUARANTINE_MUTANTS="M3 M41" scripts/quarantine-mutants.sh   the same
#
# A mutant replaces one exact piece of source text; the text must occur exactly
# once, so a refactor that moves it makes this script fail loudly instead of
# measuring nothing. Every file is restored from memory after each mutant,
# whatever happens.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import os, subprocess, sys

Q = "internal/api/quarantine.go"
API = "internal/api"
M = [
 # id, what the mutant does, file, text, replacement, package, killing tests
 ("M1", "a table with no agent line is refused again", "internal/agents/agents.go",
  "\treg := &Registry{}\n\treg.t.Store(r)",
  "\tif len(r.byID) == 0 {\n\t\treturn nil, errors.New(\"no agent\")\n\t}\n\treg := &Registry{}\n\treg.t.Store(r)",
  "internal/agents", ["TestATableWithNoAgentLineIsARegistryThatAuthenticatesNobody"]),
 ("M2", "VOUCHRYX_AGENTS may name no agent", "internal/config/agentsfile.go",
  "if reg.Len() == 0 && name != AgentsFileVar {", "if false && reg.Len() == 0 && name != AgentsFileVar {",
  "internal/config", ["TestTheVariableNamingNoAgentStillRefusesToStart"]),
 ("M3", "the server reload skips the revocation", Q,
  "\t\tout = s.RevokeRemovedAgents(r.Removed)", "\t\tout = s.RevokeRemovedAgents(nil)",
  "cmd/vouchryx", ["TestAPassThatRemovesAnAgentRevokesWhatItHoldsAndSaysSo"]),
 ("M4", "Removed reports nothing", "internal/agents/agents.go",
  "\t\tif _, kept := nt.byID[id]; !kept {", "\t\tif _, kept := nt.byID[id]; kept && false {",
  "internal/agents", ["TestRemovedNamesWhatTheNextTableNoLongerHolds"]),
 ("M5", "Removed is computed after the swap", "internal/config/agentsfile.go",
  "\tr.Removed = c.Agents.Removed(reg)\n\tc.Agents.Replace(reg)", "\tc.Agents.Replace(reg)\n\tr.Removed = c.Agents.Removed(reg)",
  "internal/config", ["TestAReloadNamesExactlyTheAgentsItRemoved"]),
 ("M6", "the entry covers only tokens strictly before the second", Q,
  "\t\tIssuedBefore: at.Unix(),", "\t\tIssuedBefore: at.Unix() - 1,",
  API, ["TestARemovalRevocationCarriesAnActorAndAReasonToTheStoreAndTheRecord"]),
 ("M7", "the entry is turned into a ban", Q,
  "\t\tIssuedBefore: at.Unix(),", "\t\tIssuedBefore: at.Add(config.MaxTTL).Unix(),",
  API, ["TestAnAgentEnrolledAgainAfterItsRemovalGetsAWorkingToken"]),
 ("M8", "the store write is skipped", Q,
  "\t\tif err := s.Store.Append(e); err != nil {", "\t\tif err := error(nil); err != nil {",
  API, ["TestARemovalRevocationCarriesAnActorAndAReasonToTheStoreAndTheRecord"]),
 ("M9", "the entry expires at once", Q,
  "\t\tExpires:      at.Add(config.MaxTTL).Unix(),", "\t\tExpires:      at.Unix() + 1,",
  API, ["TestARemovalRevocationCarriesAnActorAndAReasonToTheStoreAndTheRecord"]),
 ("M10", "the event is filed under nobody", Q,
  "\ts.emit(\"delegation_revoked\", id, nil,", "\ts.emit(\"delegation_revoked\", \"\", nil,",
  API, ["TestARemovalRevocationCarriesAnActorAndAReasonToTheStoreAndTheRecord"]),
 ("M11", "Replace ignores a table of no agents", "internal/agents/agents.go",
  "\tif nt := next.t.Load(); nt != nil {", "\tif nt := next.t.Load(); nt != nil && len(nt.byID) > 0 {",
  "internal/agents", ["TestReplacingWithARegistryOfNoAgentsEnrolsNobody"]),
 ("M12", "the entry has no actor and no reason", Q,
  "\t\tActor:        RemovalActor(src),\n\t\tReason:       RemovalReason(src),",
  "\t\tActor:        RemovalActor(src)[:0],\n\t\tReason:       RemovalReason(src)[:0],",
  API, ["TestARemovalRevocationCarriesAnActorAndAReasonToTheStoreAndTheRecord"]),
 ("M13", "a write the store refused is called durable", Q,
  "\t\t\tdurable, out.Durable = false, false", "\t\t\t_ = durable",
  API, ["TestARemovalTheDiskRefusedStaysInForceAndSaysSo"]),
 ("M14", "only the first removed agent is revoked", Q,
  "\tfor _, id := range removed {", "\tfor _, id := range removed[:min(1, len(removed))] {",
  API, ["TestRemovingEveryAgentRevokesEveryAgentsTokens"]),
 ("M15", "the list never takes the entry", Q,
  "\tif err := s.Revs.Add(e); err != nil {", "\tif err := error(nil); err != nil {",
  API, ["TestAnAgentRemovedFromTheRegistryHasEveryLiveTokenRevoked"]),
 ("M16", "the exchange reads the clock again for iat", "internal/api/api.go",
  "\t\t\"iat\": now.Unix(),\n\t\t\"exp\": now.Add(s.Cfg.TTL).Unix(),",
  "\t\t\"iat\": s.now().Unix(),\n\t\t\"exp\": s.now().Add(s.Cfg.TTL).Unix(),",
  API, ["TestAnExchangeIsStampedWithTheInstantItAskedTheRevocationList"]),
 ("M17", "a refused removal is not kept pending", Q,
  "\t\t\ts.keepPending(id, now)", "\t\t\t_ = now",
  API, ["TestARemovalTheFullListRefusedIsRetriedUntilItTakes"]),
 ("M18", "a pending removal is never retried", Q,
  "\t\tif s.revokeRemoved(id, since, &out) == nil {", "\t\tif false && s.revokeRemoved(id, since, &out) == nil {",
  API, ["TestARemovalTheFullListRefusedIsRetriedUntilItTakes"]),
 ("M19", "a retry revokes as of now, not as of the removal", Q,
  "\t\tif s.revokeRemoved(id, since, &out) == nil {", "\t\tif s.revokeRemoved(id, now, &out) == nil {",
  API, ["TestAPendingRemovalOfAnAgentEnrolledAgainIsRevokedAsOfTheRemoval"]),
 ("M20", "a pending removal is never given up", Q,
  "\t\tif now.Sub(since) >= config.MaxTTL {", "\t\tif false && now.Sub(since) >= config.MaxTTL {",
  API, ["TestAPendingRemovalIsGivenUpOnceEveryTokenItCouldMatchHasExpired"]),
 ("M21", "the record leaves the pending removals out", Q,
  "\tfor id, at := range s.removals.pending {\n\t\tkeepLater(&moments, id, at)\n\t}\n", "",
  API, ["TestAPendingRemovalIsKeptInTheRecordAcrossARestart"]),
 ("M22", "the start revokes nothing it recorded", Q,
  "\tout := s.RevokeRemovedAgents(removed)", "\tout := s.RevokeRemovedAgents(removed[:0])",
  API, ["TestAnAgentRemovedWhileTheServiceWasDownIsRevokedAtTheStart"]),
 ("M23", "the start never records", Q,
  "\tif err := s.RecordEnrolled(); err != nil {\n\t\treturn out, err\n\t}\n\treturn out, nil",
  "\treturn out, nil",
  API, ["TestTheFirstStartRevokesNobodyAndRecordsWhoIsEnrolled"]),
 ("M24", "main never reconciles at the start", "cmd/vouchryx/main.go",
  "\t\trec, err := srv.ReconcileEnrolled()", "\t\trec, err := api.AgentsReload{}, error(nil)",
  "cmd/vouchryx", ["TestAnEnrolledRecordTheStartCannotReadRefusesIt"]),
 ("M25", "an unreadable record is read as none", "internal/revoke/enrolled.go",
  "\t\treturn EnrolledRecord{}, false, fmt.Errorf(\"the enrolled record %s is not readable: %w\", path, err)",
  "\t\treturn EnrolledRecord{}, false, nil",
  "internal/revoke", ["TestAnEnrolledRecordThatCannotBeReadIsAnError"]),
 ("M26", "a record naming a non-agent is read", "internal/revoke/enrolled.go",
  "\t\tif !strings.HasPrefix(id, \"agent://\") {", "\t\tif false && !strings.HasPrefix(id, \"agent://\") {",
  "internal/revoke", ["TestAnEnrolledRecordThatCannotBeReadIsAnError"]),
 ("M27", "the reread never writes the record", Q,
  "\t\tout.RecordErr = s.RecordEnrolled()", "\t\tout.RecordErr = nil",
  "cmd/vouchryx", ["TestAPassThatRemovesAnAgentWritesTheEnrolledRecord"]),
 ("M28", "the start forgets the recorded pending removals", Q,
  "\t\t\ts.keepPending(id, moment)", "\t\t\t_, _ = id, moment",
  API, ["TestAPendingRemovalInTheRecordIsRevokedAtTheStartAsOfItsMoment"]),
 ("M29", "the start restores a pending removal as of now", Q,
  "\t\t\ts.keepPending(id, moment)", "\t\t\ts.keepPending(id, start)",
  API, ["TestAPendingRemovalInTheRecordIsRevokedAtTheStartAsOfItsMoment"]),
 ("M30", "a second removal keeps the earlier moment", Q,
  "\tif held, ok := (*m)[id]; !ok || at.After(held) {", "\tif _, ok := (*m)[id]; !ok {",
  API, ["TestAnAgentRemovedTwiceWhileTheListIsFullIsPendingAsOfTheLaterRemoval"]),
 ("M31", "a pending removal with no moment is read", "internal/revoke/enrolled.go",
  "\t\tif !strings.HasPrefix(id, \"agent://\") || at <= 0 {", "\t\tif !strings.HasPrefix(id, \"agent://\") {",
  "internal/revoke", ["TestAnEnrolledRecordThatCannotBeReadIsAnError"]),
 ("M32", "the record drops its pending removals on save", "internal/revoke/enrolled.go",
  "enrolledFile{Enrolled: &list, Pending: rec.Pending}", "enrolledFile{Enrolled: &list}",
  "internal/revoke", ["TestTheEnrolledRecordRoundTripsAndLeavesNoTemporaryBehind"]),
 ("M33", "a removal the store refused is not kept for the record", Q,
  "\t\t\tkeepLater(&s.removals.undurable, id, at)", "\t\t\t_ = at",
  API, ["TestARemovalTheStoreRefusedIsRevokedAgainByTheNextStart"]),
 ("M34", "the record leaves the store-refused removals out", Q,
  "\tfor id, at := range s.removals.undurable {\n\t\tkeepLater(&moments, id, at)\n\t}\n", "",
  API, ["TestARemovalTheStoreRefusedIsRevokedAgainByTheNextStart"]),
 ("M35", "the start drops the retry's store failure", Q,
  "\tout.Source = s.Cfg.AgentsSource()\n\tmergeStore(&out, retry)\n\tif err := s.RecordEnrolled(); err != nil {",
  "\tout.Source = s.Cfg.AgentsSource()\n\tif err := s.RecordEnrolled(); err != nil {",
  API, ["TestARemovalTheStoreRefusedIsRevokedAgainByTheNextStart"]),
 ("M36", "the reread drops the retry's store failure", Q,
  "\tmergeStore(&out, retry)\n\tif r.Changed", "\tif r.Changed",
  API, ["TestARereadWhoseRetryTheStoreRefusedSaysItIsNotDurable"]),
 ("M37", "the start reconciles before the events writer is open", "cmd/vouchryx/main.go",
  "\t\trec, err := srv.ReconcileEnrolled()",
  "\t\tev := srv.Events\n\t\tsrv.Events = nil\n\t\trec, err := srv.ReconcileEnrolled()\n\t\tsrv.Events = ev",
  "cmd/vouchryx", ["TestARemovalFoundAtTheStartIsOnTheEventStream"]),
 ("M38", "the exchange does not ask about the actor's pending removal", "internal/api/api.go",
  "s.removalPending([]string{actorSub}, actorIAT)", "s.removalPending(nil, actorIAT)",
  API, ["TestADelegationIsNotMadeForAnAgentWhoseRemovalIsPending"]),
 ("M39", "Cross App Access does not ask about a pending removal", "internal/api/xaa.go",
  "s.removalPending([]string{mappedSub, client.Agent}, issuedAt)", "s.removalPending(nil, issuedAt)",
  API, ["TestAnIdJagForAnAgentWhoseRemovalIsPendingIsRefused"]),
 ("M40", "an agent enrolled again is refused for every token", Q,
  "\t\tif !s.Cfg.Agents.Enrolled(id) || iat <= at.Unix() {", "\t\tif true || at.IsZero() {",
  API, ["TestAnAgentEnrolledAgainWhileItsRemovalIsPendingIsNotRefused"]),
 ("M41", "with no watched file nothing retries a pending removal", "cmd/vouchryx/main.go",
  "\twatchAgents := cfg.AgentsPath() != \"\" || srv.EnrolledPath != \"\"\n", "\twatchAgents := cfg.AgentsPath() != \"\"\n",
  "cmd/vouchryx", ["TestWithNoWatchedFileAPendingRemovalIsStillRetried"]),
 ("M42", "a record behind memory is not written by the next pass", Q,
  " || s.recordStale() {", " {",
  API, ["TestARecordThatCouldNotBeWrittenIsWrittenByTheNextPass"]),
 ("M43", "a failed write never marks the record behind", Q,
  "\ts.removals.recordStale = err != nil", "\ts.removals.recordStale = false",
  API, ["TestARecordThatCouldNotBeWrittenIsWrittenByTheNextPass"]),
 ("M44", "a failed write of the record is never said", "cmd/vouchryx/main.go",
  "\tif r.RecordErr != nil {", "\tif false && r.RecordErr != nil {",
  "cmd/vouchryx", ["TestARecordThatCouldNotBeWrittenIsSaid"]),
 ("M45", "a store-refused removal never ages out", Q,
  "\t\tif now.Sub(at) >= config.MaxTTL {\n\t\t\tdelete(s.removals.undurable, id)",
  "\t\tif false && now.Sub(at) >= config.MaxTTL {\n\t\t\tdelete(s.removals.undurable, id)",
  API, ["TestAnUndurableRemovalThatAgedOutLeavesTheRecord"]),
 ("M46", "an aged-out removal leaves the record behind", Q,
  "\t\t\tdelete(s.removals.undurable, id)\n\t\t\ts.removals.recordStale = true",
  "\t\t\tdelete(s.removals.undurable, id)",
  API, ["TestAnUndurableRemovalThatAgedOutLeavesTheRecord"]),
 ("M47", "a pending moment in the future is kept", Q,
  "\t\t\tif moment.After(start) {", "\t\t\tif false && moment.After(start) {",
  API, ["TestAPendingMomentInTheFutureIsTakenAsTheStart"]),
 ("M48", "a record followed by more data is read", "internal/revoke/enrolled.go",
  "\tif err := dec.Decode(&extra); !errors.Is(err, io.EOF) {", "\tif err := dec.Decode(&extra); false && !errors.Is(err, io.EOF) {",
  "internal/revoke", ["TestAnEnrolledRecordWithTrailingDataIsAnError"]),
 ("M49", "the start never sweeps a crashed write's temporaries", Q,
  "\tif _, err := revoke.SweepEnrolledTemps(s.EnrolledPath); err != nil {", "\tif _, err := 0, error(nil); err != nil {",
  API, ["TestTheStartSweepsTemporariesACrashLeft"]),
 ("M50", "the sweep removes nothing", "internal/revoke/enrolled.go",
  "\t\tif err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {",
  "\t\tif err := error(nil); err != nil && f == \"\" {",
  "internal/revoke", ["TestSweepingRemovesOnlyTheRecordsTemporaries"]),
 ("M51", "a removal names the agents file whatever the source", "internal/config/agentsfile.go",
  "\tif c.AgentsPath() != \"\" {\n\t\treturn AgentsFileVar", "\tif true {\n\t\treturn AgentsFileVar",
  API, ["TestARemovalFromTheVariableNamesTheVariable"]),
 ("M52", "the list prunes on the wall clock whatever it was given", "internal/revoke/revoke.go",
  "\tif l.clock != nil {", "\tif false && l.clock != nil {",
  API, ["TestARemovalTheFullListRefusedIsRetriedUntilItTakes"]),
 ("M53", "an agent enrolled again passes with a token it held at its removal", Q,
  "\t\tif !s.Cfg.Agents.Enrolled(id) || iat <= at.Unix() {", "\t\tif !s.Cfg.Agents.Enrolled(id) || at.IsZero() {",
  API, ["TestAnAgentEnrolledAgainWhileItsRemovalIsPendingIsNotRefused"]),
 ("M54", "the exchange does not ask about the subject chain's pending removals", "internal/api/api.go",
  "s.removalPending(append([]string{sub}, prior...), subIAT)", "s.removalPending(nil, subIAT)",
  API, ["TestAHandOffOfADelegationNamingAPendingRemovalIsRefused"]),
]

only = set(sys.argv[1:]) or set(os.environ.get("QUARANTINE_MUTANTS", "").split())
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
