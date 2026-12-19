#!/usr/bin/env bash
# Peer revocations (invariants 36 and 37): each mutant planted alone and
# required to be caught by the test named beside it, failing on its assertions
# (a build failure or a panic does not count). The named tests are run first
# against the unchanged tree and must pass there, so a red result means the
# mutant and not the tree.
#
#   scripts/peer-revocation-mutants.sh          every mutant
#   scripts/peer-revocation-mutants.sh P3 P7    the ones named
#   PEER_MUTANTS="P3 P7" scripts/peer-revocation-mutants.sh   the same
#
# A mutant replaces one exact piece of source text; the text must occur exactly
# once, so a refactor that moves it makes this script fail loudly instead of
# measuring nothing. Every file is restored from memory after each mutant.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import os, subprocess, sys

AG = "internal/api/agents.go"
PR = "internal/api/peerrevocations.go"
PLF = "internal/peerlist/peerlist.go"
RV = "internal/revoke/revoke.go"
STF = "internal/api/store.go"
QU = "internal/api/quarantine.go"
OPN = "internal/peerlist/open_unix.go"
CFG = "internal/config/config.go"
CFF = "internal/config/peerrevocations.go"
SY = "cmd/vouchryx/peersync.go"
MN = "cmd/vouchryx/main.go"
API, PL, CF, CMD, MF = "internal/api", "internal/peerlist", "internal/config", "cmd/vouchryx", "internal/manifest"
RVP = "internal/revoke"
M = [
 # id, what the mutant does, file, text, replacement, package, killing tests
 # The door (invariant 36).
 ("P1", "the agent grant never asks the peer's list", AG,
  "if reason, detail := s.peerListRefusal(cred.peer, []string{cred.peer.Subject}, now); reason != \"\" {",
  "if reason, detail := \"\", map[string]any(nil); reason != \"\" {",
  API, ["TestAPeerRevokedTokenIsNotExchangedHere"]),
 ("P2", "the jti is spent before the peer's list is asked", AG,
  "\t\tif reason, detail := s.peerListRefusal(",
  "\t\t_ = s.PeerReplay.CheckAndRemember(cred.peer.Issuer, cred.peer.JTI, cred.peer.Expires, now)\n\t\tif reason, detail := s.peerListRefusal(",
  API, ["TestARefusalByThePeersListDoesNotSpendTheToken"]),
 ("P3", "the peer's list is asked about this site's id for the agent too", AG,
  "s.peerListRefusal(cred.peer, []string{cred.peer.Subject}, now)", "s.peerListRefusal(cred.peer, cred.parties(), now)",
  API, ["TestAPeerRevocationOfANameThisSiteUsesForAnotherAgentStopsNobodyHere"]),
 ("P45", "the peer's list is asked about this site's id alone", AG,
  "s.peerListRefusal(cred.peer, []string{cred.peer.Subject}, now)", "s.peerListRefusal(cred.peer, []string{agent.ID}, now)",
  API, ["TestAPeerRevocationUnderThePeersOwnNameStopsTheAgentHere"]),
 ("P4", "a peer with no list wired is let in", PR,
  "return \"peer_revocations_not_configured\", detail", "return \"\", nil",
  API, ["TestWithNoPeerListAPeerExchangeIsRefused"]),
 ("P5", "a peer marked unread is refused anyway", PR,
  "if s.Cfg.PeerUnread(p.Issuer) {", "if false && s.Cfg.PeerUnread(p.Issuer) {",
  API, ["TestAnUnreadPeerIsExchangedWithoutAList"]),
 ("P6", "a miss on a stale list is answered", PR,
  "return \"peer_revocations_stale\", detail", "return \"\", nil",
  API, ["TestAStalePeerListRefusesAMissAndStillHonoursAHit"]),
 ("P7", "a peer whose list never verified is let in", PR,
  "return \"peer_revocations_never_read\", detail", "return \"\", nil",
  API, ["TestWithNoPeerListAPeerExchangeIsRefused"]),
 # The held list (invariant 36).
 ("P8", "a list is aged from its delivery, not its signed moment", PLF,
  "err = l.revs.Install(snap, time.Unix(snap.AsOf, 0))", "err = l.revs.Install(snap, now)",
  PL, ["TestAListIsAgedFromItsSignedMomentNotItsDelivery"]),
 ("P9", "a file that cannot be used empties the held list", PLF,
  "\t\tif msg := err.Error(); msg != l.failure {",
  "\t\tl.revs = delegation.NewRevocations(MaxAge, delegation.FailClosed)\n\t\tif msg := err.Error(); msg != l.failure {",
  PL, ["TestAHostilePeerListFileNeverPanicsAndNeverEmptiesTheHeldList", "TestAFileThatIsGoneLeavesTheListHeld"]),
 ("P10", "a failure is reported on every read", PLF,
  "if msg := err.Error(); msg != l.failure {", "if msg := err.Error(); msg != \"\" {",
  PL, ["TestAFailureIsReportedOnceAndTheRecoveryOnce"]),
 ("P11", "a recovery is never reported", PLF,
  "r.Recovered = l.failure != \"\"", "r.Recovered = false",
  PL, ["TestAFailureIsReportedOnceAndTheRecoveryOnce"]),
 ("P12", "a subject entry is handed on at every read", PLF,
  "if held, ok := l.seen[sub]; ok && held >= e.IssuedBefore {", "if held, ok := l.seen[sub]; ok && held >= e.IssuedBefore && false {",
  PL, ["TestASubjectEntryIsHandedOnOnce"]),
 ("P13", "a token entry is handed on to be mirrored", PLF,
  "if e.Subject == \"\" || e.Expires <= now.Unix() {", "if e.Expires <= now.Unix() {",
  PL, ["TestASubjectEntryIsHandedOnOnce", "TestATokensEntryNamingItsSubjectIsNotHandedOnAsTheSubjects"]),
 ("P14", "a hit on one name but the first is not a hit", PLF,
  "if a.Basis == delegation.BasisListed {", "if i == 0 && a.Basis == delegation.BasisListed {",
  PL, ["TestEveryNameTheCredentialGivesIsAsked"]),
 ("P15", "a FIFO is opened and blocks the reader", PLF,
  "if !fi.Mode().IsRegular() {", "if false && !fi.Mode().IsRegular() {",
  PL, ["TestAnOversizedOrIrregularFileIsRefusedWithoutBlocking"]),
 ("P16", "an oversized file is read", PLF,
  "if len(raw) > MaxFileBytes {", "if false && len(raw) > MaxFileBytes {",
  PL, ["TestAnOversizedOrIrregularFileIsRefusedWithoutBlocking"]),
 # The mirror (invariant 37).
 ("P17", "the mirror is dated at the peer's own moment", PR,
  "if err := s.mirrorOne(iss, a.ID, now, &out); err != nil {",
  "if err := s.mirrorOne(iss, a.ID, time.Unix(e.IssuedBefore, 0), &out); err != nil {",
  API, ["TestAPeerRevocationRevokesTheBoundAgentHereOnce"]),
 ("P18", "the mirror names the peer's id, not the agent bound to it", PR,
  "a, ok := s.Cfg.Agents.ForWorkload(iss, e.Subject)",
  "a, ok := agents.Agent{ID: e.Subject}, s.Cfg.Agents.Enrolled(e.Subject)",
  API, ["TestAMirrorNeverTouchesAnAgentBoundToAnotherIssuer", "TestAPeerRevocationRevokesTheBoundAgentHereOnce"]),
 ("P19", "a mirror the list refused is retried as of the retry", PR,
  "if s.mirrorOne(iss, id, p.at, &out) == nil {", "if s.mirrorOne(iss, id, now, &out) == nil {",
  API, ["TestAMirrorTheFullListRefusedIsRetriedAsOfItsMoment"]),
 ("P20", "a mirror the list refused is dropped", PR,
  "s.mirrors.pending[a.ID] = pendingMirror{iss: iss, at: now}", "_ = a.ID",
  API, ["TestAMirrorTheFullListRefusedIsRetriedAsOfItsMoment"]),
 ("P21", "a mirror never reaches the store", STF,
  "\tif s.Store != nil {\n\t\tstoreErr = s.Store.Append(e)\n\t}\n\ta.Outcome, a.Durable",
  "\tif s.Store != nil {\n\t\tstoreErr = nil\n\t}\n\ta.Outcome, a.Durable",
  API, ["TestAPeerRevocationRevokesTheBoundAgentHereOnce"]),
 ("P22", "a mirror's event says the agents file revoked it", PR,
  "\"revoked_by\": \"peer:\" + iss,", "\"revoked_by\": \"agents_file\",",
  API, ["TestAPeerRevocationRevokesTheBoundAgentHereOnce"]),
 # The signed list (invariant 37).
 ("P23", "two lists are signed for one second", PR,
  "if c.jws != \"\" && asOf <= c.asOf {", "if c.jws != \"\" && asOf < c.asOf {",
  API, ["TestTwoDifferentListsAreNeverSignedForOneSecond"]),
 ("P24", "the first list is dated in the second the process started", PR,
  "if !s.Started.IsZero() && asOf <= s.Started.Unix() {", "if false && !s.Started.IsZero() && asOf <= s.Started.Unix() {",
  API, ["TestTwoDifferentListsAreNeverSignedForOneSecond"]),
 ("P25", "an entry a verifier cannot read is signed", PR,
  "\t\tif ok {\n\t\t\tout = append(out, e)", "\t\tif ok || true {\n\t\t\tout = append(out, e)",
  API, ["TestAnEntryAVerifierCouldNotReadIsLeftOutOfTheSignedList"]),
 ("P26", "a list too large for a peer is served", PR,
  "if len(jws) > delegation.MaxSnapshotBytes {", "if false && len(jws) > delegation.MaxSnapshotBytes {",
  API, ["TestAListTooLargeForAPeerIsRefusedNotCut"]),
 ("P27", "the signed list ends in a newline", PR,
  "_, _ = w.Write([]byte(jws))", "_, _ = w.Write([]byte(jws + \"\\n\"))",
  API, ["TestTheSignedListVerifiesWithThisSitesKeysAndCarriesThePublicList"]),
 # The configuration (invariants 8 and 36).
 ("P28", "a peer with no revocations line starts", CFF,
  "\t\tif !lines[iss] {", "\t\tif false && !lines[iss] {",
  CF, ["TestAPeerIssuerWithNoRevocationsLineRefusesToStart"]),
 ("P29", "a line for an issuer that is not a peer is accepted", CFF,
  "if !peers[iss] {", "if false && !peers[iss] {",
  CF, ["TestAMalformedPeerRevocationsLineRefusesToStart", "TestAPeerRevocationsLineWithNoPeerRefusesToStart"]),
 ("P30", "a relative list path is accepted", CFF,
  "case !filepath.IsAbs(where):", "case false:",
  CF, ["TestAMalformedPeerRevocationsLineRefusesToStart"]),
 ("P31", "a reread interval of zero is accepted", CFF,
  "n < 1 || n > maxPeerListReloadSeconds", "n < 0 || n > maxPeerListReloadSeconds",
  CF, ["TestThePeerListReloadIsReadAndAMalformedOneRefusesToStart"]),
 ("P32", "a reread interval past the bound is accepted", CFF,
  "n > maxPeerListReloadSeconds {", "n > maxPeerListReloadSeconds+1 {",
  CF, ["TestThePeerListReloadIsReadAndAMalformedOneRefusesToStart"]),
 # The carrier and main (invariant 36).
 ("P33", "the carrier follows a redirect", SY,
  "return errors.New(\"a redirect is not followed: the list is fetched from the address given\")", "return nil",
  CMD, ["TestTheCarrierLeavesTheFileAsItWasOnAFailure"]),
 ("P34", "the carrier writes an error page", SY,
  "if resp.StatusCode != http.StatusOK {", "if false {",
  CMD, ["TestTheCarrierLeavesTheFileAsItWasOnAFailure"]),
 ("P35", "the carrier writes a body past the cap", SY,
  "if len(body) > delegation.MaxSnapshotBytes {", "if false && len(body) > delegation.MaxSnapshotBytes {",
  CMD, ["TestTheCarrierLeavesTheFileAsItWasOnAFailure"]),
 ("P36", "the carrier fetches faster than once a second", SY,
  "case every < time.Second || every > 30*time.Second:", "case every > 30*time.Second:",
  CMD, ["TestTheCarrierRefusesArgumentsThatCouldNotMeanWhatTheySay"]),
 ("P37", "the carrier says a lasting failure on every fetch", SY,
  "case err != nil && err.Error() != failure:", "case err != nil:",
  CMD, ["TestTheCarrierFetchesUntilStoppedAndSaysAFailureOnce"]),
 ("P38", "a hang-up does not read the peers' lists", MN,
  "\t\t\tcase <-hup:\n\t\t\t\tlogPeerLists(srv)", "\t\t\tcase <-hup:\n\t\t\t\t_ = srv",
  CMD, ["TestAHangUpReadsThePeersListsAtOnce"]),
 ("P39", "main wires no peer list", MN,
  "\tsrv.PeerLists = peerLists(cfg)", "\t_ = peerLists(cfg)",
  MF, ["TestTwoRealSitesShareOneRevocation"]),
 # A peer cannot fill this site's list (invariant 37).
 ("P40", "a mirror adds a new entry every time", RV,
  "\t\tif covers(e, x) {\n\t\t\tl.entries[i] = e", "\t\tif false && covers(e, x) {\n\t\t\tl.entries[i] = e",
  API, ["TestAPeerCannotFillThisSitesListByRevokingItsAgentAgainAndAgain"]),
 ("P41", "a repeat at an earlier moment replaces a later one", RV,
  "return a.IssuedBefore >= b.IssuedBefore && a.Expires >= b.Expires && (a.Ban || !b.Ban)",
  "return a.Expires >= b.Expires && (a.Ban || !b.Ban)",
  RVP, ["TestARepeatedMirrorIsHeldOnceAndReplacesNothingElse"]),
 ("P42", "a mirror replaces another actor's revocation", RV,
  "a.Subject == b.Subject && a.Actor == b.Actor && a.Reason == b.Reason", "a.Subject == b.Subject && a.Reason == b.Reason",
  RVP, ["TestARepeatedMirrorIsHeldOnceAndReplacesNothingElse"]),
 ("P43", "what is remembered of a peer grows with every list", PLF,
  "\tl.seen = next\n", "\tfor k, v := range next {\n\t\tl.seen[k] = v\n\t}\n",
  PL, ["TestWhatIsRememberedOfAPeerIsBoundedByOneList"]),
 ("P44", "a subject named at many moments is handed on at the last one listed", PLF,
  "ok && held.IssuedBefore >= e.IssuedBefore {", "ok && held.IssuedBefore >= e.IssuedBefore && false {",
  PL, ["TestOneSubjectAtManyMomentsIsHandedOnOnceAtTheLatest"]),
 ("P46", "a mirror is written outside the store's lock", STF,
  "func (s *Server) recordRevocation(e revoke.Entry, a audit.Record, key config.RevokeKey) (listErr, storeErr, auditErr error) {\n\ts.storeMu.Lock()\n\tdefer s.storeMu.Unlock()\n",
  "func (s *Server) recordRevocation(e revoke.Entry, a audit.Record, key config.RevokeKey) (listErr, storeErr, auditErr error) {\n",
  API, ["TestAMirrorWaitsForACompactionInFlight"]),
 ("P47", "the mirror is dated with the instant read before the install", PR,
  "mirroredAt := s.now()", "mirroredAt := verifyAt",
  API, ["TestAMirrorCoversATokenIssuedWhileThePassInstalledTheList"]),
 # The review's second pass.
 ("P48", "a pending mirror is not asked at the doors", QU,
  "if id, ok := s.mirrorPending(parties, iat); ok {", "if id, ok := s.mirrorPending(nil, iat); ok {",
  API, ["TestADelegationIsNotMadeFromATokenAPendingMirrorCovers", "TestAnIdJagForAnAgentWithAPendingMirrorIsRefused"]),
 ("P49", "a pending mirror refuses what the agent is given after it", PR,
  "if p, ok := s.mirrors.pending[id]; ok && iat <= p.at.Unix() {", "if _, ok := s.mirrors.pending[id]; ok {",
  API, ["TestADelegationIsNotMadeFromATokenAPendingMirrorCovers"]),
 ("P50", "a pending mirror is refused under the removal's reason", QU,
  "return id, \"mirror_pending\", true", "return id, \"removal_pending\", true",
  API, ["TestADelegationIsNotMadeFromATokenAPendingMirrorCovers"]),
 ("P51", "the file is opened blocking", OPN,
  "os.O_RDONLY|syscall.O_NONBLOCK", "os.O_RDONLY|syscall.O_NONBLOCK&0",
  PL, ["TestOpeningAFIFOForReadingDoesNotBlock"]),
 ("P52", "a token's entry naming its subject is handed on as the subject's", PLF,
  "\t\tif e.IssuedBefore <= 0 {\n", "\t\tif false && e.IssuedBefore <= 0 {\n",
  PL, ["TestATokensEntryNamingItsSubjectIsNotHandedOnAsTheSubjects"]),
 ("P53", "an expired subject entry is handed on", PLF,
  "if e.Subject == \"\" || e.Expires <= now.Unix() {", "if e.Subject == \"\" {",
  PL, ["TestAnExpiredSubjectEntryIsNotHandedOn"]),
 ("P54", "a pending mirror is never given up", PR,
  "if now.Sub(p.at) >= config.MaxTTL {", "if false && now.Sub(p.at) >= config.MaxTTL {",
  API, ["TestAPendingMirrorOlderThanTheLongestTokenIsGivenUp"]),
 ("P55", "the mirror names another actor", PR,
  "func PeerActor(iss string) string { return \"vouchryx:peer:\" + iss }", "func PeerActor(iss string) string { return \"vouchryx:\" + iss }",
  API, ["TestAPeerRevocationRevokesTheBoundAgentHereOnce"]),
 ("P56", "the mirror gives no reason", PR,
  "const PeerReason = \"revoked at the peer site\"", "const PeerReason = \"\"",
  API, ["TestAPeerRevocationRevokesTheBoundAgentHereOnce"]),
 ("P57", "a peer's list is verified with another issuer's keys", PR,
  "if wl, ok := s.Cfg.FindWorkloadIssuer(iss); ok {", "if wl, ok := s.Cfg.FindWorkloadIssuer(\"\"); ok {",
  API, ["TestAPeerRevocationRevokesTheBoundAgentHereOnce"]),
 ("P58", "two peers may name one file", CFF,
  "if other, taken := files[p.Path]; taken {", "if other, taken := files[p.Path]; taken && false {",
  CF, ["TestTwoPeersNamingOneFileRefuseToStart"]),
 ("P59", "the interval is accepted with every peer unread", CFG,
  "if setReload && read == 0 {", "if setReload && len(c.PeerRevocations) == 0 {",
  CF, ["TestThePeerListReloadWithEveryPeerUnreadRefusesToStart"]),
 ("P60", "the carrier sweeps nothing", SY,
  "\tsweepTemporaries(*to, stderr)\n", "\t_ = sweepTemporaries\n",
  CMD, ["TestTheCarrierSweepsOnlyItsOwnTargetsTemporaries"]),
 ("P61", "the carrier sweeps every carrier's temporaries", SY,
  "globEscape(tempPrefix(to))+\"*\"", "\".*.peer-sync-*\"",
  CMD, ["TestTheCarrierSweepsOnlyItsOwnTargetsTemporaries"]),
 ("P62", "a too-large list is signed again on every request", PR,
  "if c.tooLarge != 0 && asOf <= c.tooLarge {", "if false && c.tooLarge != 0 && asOf <= c.tooLarge {",
  API, ["TestAListTooLargeForAPeerIsRefusedNotCut"]),
 # The audit journal's line for a mirror (invariant 39).
 ("P63", "a mirror is not recorded in the audit journal", STF,
  "\treturn nil, storeErr, s.appendAudit(a)", "\treturn nil, storeErr, nil",
  API, ["TestAPeerMirrorIsInTheAuditJournal"]),
 ("P64", "a mirror is recorded as an operator's revocation", PR,
  "Action: audit.ActionPeerRevoked, Subject: id,", "Action: audit.ActionRevoke, Subject: id,",
  API, ["TestAPeerMirrorIsInTheAuditJournal"]),
 ("P65", "a mirror the journal refused is not reported", PR,
  "\tif auditErr != nil && out.AuditErr == nil {\n\t\tout.AuditErr = auditErr", "\tif false && auditErr != nil && out.AuditErr == nil {\n\t\tout.AuditErr = auditErr",
  API, ["TestAPeerMirrorIsInTheAuditJournal"]),
]

only = set(sys.argv[1:]) or set(os.environ.get("PEER_MUTANTS", "").split())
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
