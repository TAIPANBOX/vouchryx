#!/usr/bin/env bash
# Each gate is shown its own fault and required to fail on it, then shown a
# non-fault and required not to. A gate that cannot go red is a green badge
# over nothing, and eight of them in this estate could not, once.
#
# Needs a clean tree: it edits tracked files and restores with `git checkout`,
# and cannot tell your edits from its own.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || {
  echo "this script mutates tracked files, so it needs a clean tree." >&2
  echo "commit or stash first." >&2
  exit 2
}
cases=0
# fault_all is fault with the single-occurrence assert relaxed to "at least
# one", for a fault whose honest shape is "every one of these is gone". It is
# not a weaker check: the assert exists to catch an anchor that matches nothing
# or matches by accident, and `>= 1` still catches the first. It was added when
# a case meant to blank a gate's whole subject list renamed the DEFINITION of
# `writeJSON` and left every CALL in place, so the gate found its subjects
# anyway and the case reported toothless. Correctly.
fault_all() { # name file from to expect(fail|pass) gate
  python3 - "$2" "$3" "$4" <<'PY'
import io,sys
p,a,b=sys.argv[1],sys.argv[2],sys.argv[3]
s=io.open(p,encoding='utf-8').read()
assert s.count(a) >= 1, f"anchor absent in {p}"
io.open(p,'w',encoding='utf-8').write(s.replace(a,b))
PY
  if "$6" >/dev/null 2>&1; then got=pass; else got=fail; fi
  git checkout -- . >/dev/null 2>&1
  cases=$((cases + 1))
  if [ "$got" != "$5" ]; then
    echo "TOOTHLESS: $1 -> $got, wanted $5" >&2
    exit 1
  fi
  printf "ok  %-56s (%s)\n" "$1" "$5"
}


# fault_all_multi is fault_all spread across more than one file at once, for
# a fault whose honest shape spans every file a gate reads. W3 split the HTTP
# surface across api.go and xaa.go, and every-refusal-reaches-the-operator.sh
# now reads every non-test file under internal/api/; a case that blanked only
# one of them would leave the gate finding the other file's responses and
# reporting a clean surface, which is a case reporting toothless over a gate
# that still works, the opposite failure from the one this file exists to
# catch but just as much a lie about what was tested.
fault_all_multi() { # name "file1 file2 ..." from to expect(fail|pass) gate
  python3 - "$3" "$4" $2 <<'PY'
import io, sys
a, b = sys.argv[1], sys.argv[2]
paths = sys.argv[3:]
total = 0
for p in paths:
    s = io.open(p, encoding='utf-8').read()
    total += s.count(a)
    io.open(p, 'w', encoding='utf-8').write(s.replace(a, b))
assert total >= 1, f"anchor absent in {paths}"
PY
  if "$6" >/dev/null 2>&1; then got=pass; else got=fail; fi
  git checkout -- . >/dev/null 2>&1
  cases=$((cases + 1))
  if [ "$got" != "$5" ]; then
    echo "TOOTHLESS: $1 -> $got, wanted $5" >&2
    exit 1
  fi
  printf "ok  %-56s (%s)\n" "$1" "$5"
}

fault() { # name file from to expect(fail|pass) gate
  python3 - "$2" "$3" "$4" <<'PY'
import io,sys
p,a,b=sys.argv[1],sys.argv[2],sys.argv[3]
s=io.open(p,encoding='utf-8').read()
assert s.count(a)==1, f"anchor x{s.count(a)} in {p}"
io.open(p,'w',encoding='utf-8').write(s.replace(a,b))
PY
  if "$6" >/dev/null 2>&1; then got=pass; else got=fail; fi
  git checkout -- . >/dev/null 2>&1
  cases=$((cases + 1))
  if [ "$got" != "$5" ]; then
    echo "TOOTHLESS: $1 -> $got, wanted $5" >&2
    exit 1
  fi
  printf "ok  %-56s (%s)\n" "$1" "$5"
}

# The three alg-gate cases that were here moved to agent-stack-go with the file
# they mutated. A teeth case for a gate this repository no longer has would be
# a case that could never fail, which is the shape this whole script exists to
# catch one level up.

fault "features: a scenario points at a test that does not exist" \
  features/delegation.feature '# @test:TestNoProofMeansNoToken' '# @test:TestNoSuchTestAnywhere' \
  fail ./scripts/features-are-bound.sh

fault "readme numbers: the stated count drifts from the suite" \
  README.md 'tests-' 'tests-99999-' \
  fail ./scripts/readme-numbers.sh

# The badge and the Testing section's prose are two separate claims about two
# different counts, so each needs its own fault: the badge case above proves
# the badge is checked, this one proves the prose is too. README.md:247 said
# "63 tests." after the suite had shrunk to 41 top-level functions, and the
# badge-only check above would still pass on that fault.
#
# The anchor is READ from README.md rather than pinned as a literal here,
# because the number in it is exactly what this repository's own tests keep
# changing: a literal goes stale on the next legitimate count, which is what
# happened to "63 tests. Tier T3:" the day this line was "71 tests. Tier T3:"
# and the case aborted the whole script instead of running it. If the line is
# gone or reshaped, that is this case's own subject missing, so it says so and
# stops rather than passing on nothing.
prose_anchor=$(grep -oE '^[0-9]+ tests\. Tier T3:' README.md | head -1 || true)
[ -n "$prose_anchor" ] || {
  echo "UNJUDGEABLE: readme numbers: no '<N> tests. Tier T3:' line in README.md; this case measured nothing" >&2
  exit 1
}
fault "readme numbers: the prose test count drifts from the suite" \
  README.md "$prose_anchor" '999 tests. Tier T3:' \
  fail ./scripts/readme-numbers.sh

fault "readme numbers: the runs sentence drifts from the suite" \
  README.md 'runs, subtests included: ' 'runs, subtests included: 9' \
  fail ./scripts/readme-numbers.sh

# The jti replay cache's per-issuer bound: a named test that no longer checks
# what its mutant breaks, and a mutant whose text moved, each fail the script;
# a comment changes nothing. R5 alone, so each case runs one package's tests.
export REPLAY_MUTANTS=R5
fault "replay mutants: the named test stops checking what its mutant breaks" \
  internal/xaa/replay_test.go 'if n := c.issuersHeld(); n != 1 {' 'if n := c.issuersHeld(); n < 0 {' \
  fail ./scripts/replay-bound-mutants.sh

fault "replay mutants: the mutated text moved, so the mutant measures nothing" \
  internal/xaa/replay.go '				delete(c.held, iss)' '				delete(c.held, string(iss))' \
  fail ./scripts/replay-bound-mutants.sh

fault "replay mutants: a comment beside the mutated text" \
  internal/xaa/replay.go '// issuersHeld reports how many issuers' '// issuersHeld (test only) reports how many issuers' \
  pass ./scripts/replay-bound-mutants.sh
unset REPLAY_MUTANTS

# Peer revocations: the same three cases for scripts/peer-revocation-mutants.sh,
# P12 alone, so each case runs one package's tests.
export PEER_MUTANTS=P12
fault "peer mutants: the named test stops checking what its mutant breaks" \
  internal/peerlist/peerlist_test.go 'if r := s.read(); !r.Changed || len(r.New) != 0 {' 'if r := s.read(); !r.Changed {' \
  fail ./scripts/peer-revocation-mutants.sh

fault "peer mutants: the mutated text moved, so the mutant measures nothing" \
  internal/peerlist/peerlist.go 'if held, ok := l.seen[sub]; ok && held >= e.IssuedBefore {' 'if was, ok := l.seen[sub]; ok && was >= e.IssuedBefore {' \
  fail ./scripts/peer-revocation-mutants.sh

fault "peer mutants: a comment beside the mutated text" \
  internal/peerlist/peerlist.go '// New returns the list for one peer issuer' '// New (one per peer) returns the list for one peer issuer' \
  pass ./scripts/peer-revocation-mutants.sh
unset PEER_MUTANTS

fault "refusals: one routed around the funnel, so nobody outside sees it" \
  internal/api/api.go 'refused(http.StatusBadRequest, "invalid_request", "revocation_names_nobody", nil)' 'writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})' \
  fail ./scripts/every-refusal-reaches-the-operator.sh

# The same fault, but in the OTHER file the gate reads: proof that widening
# the scan to every file under internal/api/ actually widened the CHECKING,
# not only the counting. Before that widening this case could not exist at
# all, because xaa.go was invisible to the gate.
fault "refusals: one routed around the funnel in xaa.go specifically" \
  internal/api/xaa.go 'refuse(w, http.StatusBadRequest, "unauthorized_client", "xaa_not_configured", nil)' 'writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unauthorized_client"})' \
  fail ./scripts/every-refusal-reaches-the-operator.sh

# The subject list is DISCOVERED, so a gate that can no longer find a single
# response must say it measured nothing rather than pass over an empty set.
# Every file the gate reads, not only api.go: see fault_all_multi, above.
# agents.go joined the list with the client_credentials grant; without it here
# this case went toothless the day that file started writing responses.
fault_all_multi "refusals: the responses it reads are gone" \
  "internal/api/api.go internal/api/xaa.go internal/api/agents.go" 'writeJSON(' 'writeBody(' \
  fail ./scripts/every-refusal-reaches-the-operator.sh

# And it must not fire on a success, which is most of what the surface writes.
fault "refusals: a success response moved" \
  internal/api/api.go 'writeJSON(w, http.StatusOK, s.Signer.Public())' 'writeJSON(w, http.StatusOK, s.Signer.Public()) //nolint' \
  pass ./scripts/every-refusal-reaches-the-operator.sh

# A ban is only a stop if every path that signs asks first (invariant 25).
# One case per signing function, so dropping the check from any one of the
# three grants is caught, not only from the one a reader happens to look at.
fault "issuance: the agent grant signs without asking the ban list" \
  internal/api/agents.go 'if e, banned := s.Revs.Banned(cred.parties()); banned {' 'if e, banned := (revoke.Entry{}), false; banned {' \
  fail ./scripts/every-issuance-checks-the-ban.sh

fault "issuance: the exchange signs without asking the ban list" \
  internal/api/api.go 'if e, ok := s.Revs.Banned(append(append([]string{sub}, prior...), actorSub)); ok {' 'if e, ok := (revoke.Entry{}), false; ok {' \
  fail ./scripts/every-issuance-checks-the-ban.sh

fault "issuance: Cross App Access signs without asking the ban list" \
  internal/api/xaa.go 'if e, ok := s.Revs.Banned([]string{mappedSub, client.Agent}); ok {' 'if e, ok := (revoke.Entry{}), false; ok {' \
  fail ./scripts/every-issuance-checks-the-ban.sh

# A check that is only mentioned in a comment is not a check.
fault "issuance: the ban check survives only as a comment" \
  internal/api/xaa.go 'if e, ok := s.Revs.Banned([]string{mappedSub, client.Agent}); ok {' 'if e, ok := (revoke.Entry{}), false; ok { // s.Revs.Banned(x)' \
  fail ./scripts/every-issuance-checks-the-ban.sh

# The subjects are discovered: with no signing call left the gate must say it
# measured nothing rather than pass over an empty set.
fault_all_multi "issuance: no signing call is left to judge" \
  "internal/api/api.go internal/api/xaa.go internal/api/agents.go" 's.signOrRefuse(' 'nothingSigns(' \
  fail ./scripts/every-issuance-checks-the-ban.sh

# And it must not fire on an edit that leaves every check in place.
fault "issuance: an unrelated comment beside a ban check" \
  internal/api/agents.go 'if e, banned := s.Revs.Banned(cred.parties()); banned {' 'if e, banned := s.Revs.Banned(cred.parties()); banned { // asked' \
  pass ./scripts/every-issuance-checks-the-ban.sh

# The agent grant asks about every name its credential gives the agent
# (invariant 34): a peer's own name for an agent bound here under another id.
fault "issuance: the agent grant asks about this site's id alone" \
  internal/api/agents.go 's.Revs.Banned(cred.parties())' 's.Revs.Banned([]string{agent.ID})' \
  fail ./scripts/every-issuance-checks-the-ban.sh

fault "issuance: the every-name rule has no agent grant to judge" \
  internal/api/agents.go 'func (s *Server) tokenClientCredentials(w http.ResponseWriter, r *http.Request) {' 'func (s *Server) tokenAgentGrantRenamed(w http.ResponseWriter, r *http.Request) {' \
  fail ./scripts/every-issuance-checks-the-ban.sh

# A scoped revoke key is narrower only if every route that accepts it asks its
# scope (invariant 30): one case per route, a check left only in a comment, no
# route left to judge, and a non-fault.
fault "revoke scope: the revoke route stops asking the key's scope" \
  internal/api/api.go 'if why := key.Refusal(right, body.Subject, body.JTI != ""); why != "" {' 'if why := ""; why != "" {' \
  fail ./scripts/every-revoke-asks-its-scope.sh

fault "revoke scope: the lift route stops asking the key's scope" \
  internal/api/agents.go 'if why := key.Refusal(config.RevokeRightLift, body.Subject, false); why != "" {' 'if why := ""; why != "" {' \
  fail ./scripts/every-revoke-asks-its-scope.sh

fault "revoke scope: the scope check survives only as a comment" \
  internal/api/agents.go 'if why := key.Refusal(config.RevokeRightLift, body.Subject, false); why != "" {' 'if why := ""; why != "" { // key.Refusal(x)' \
  fail ./scripts/every-revoke-asks-its-scope.sh

fault_all_multi "revoke scope: no route accepts a revoke key any more" \
  "internal/api/api.go internal/api/agents.go" 's.authorizeRevoke(' 's.noRevokeKeyRoute(' \
  fail ./scripts/every-revoke-asks-its-scope.sh

fault "revoke scope: an unrelated comment beside a scope check" \
  internal/api/api.go 'if why := key.Refusal(right, body.Subject, body.JTI != ""); why != "" {' 'if why := key.Refusal(right, body.Subject, body.JTI != ""); why != "" { // asked' \
  pass ./scripts/every-revoke-asks-its-scope.sh

# An unbound subject token is exchanged only when its issuer is marked
# (invariant 26). The exchange must ask the marker before it signs.
fault "unbound: the exchange stops asking the marker" \
  internal/api/api.go 'if subjectJKT == "" && !s.Cfg.IssuesUnbound(subIss) {' 'if subjectJKT == "" && !false {' \
  fail ./scripts/every-subject-exchange-asks-the-marker.sh

fault "unbound: the marker survives only as a comment" \
  internal/api/api.go 'if subjectJKT == "" && !s.Cfg.IssuesUnbound(subIss) {' 'if subjectJKT == "" && !false { // s.Cfg.IssuesUnbound(subIss)' \
  fail ./scripts/every-subject-exchange-asks-the-marker.sh

# The subject is discovered by its form field: with that field renamed no
# exchange is left to judge, and the gate must say it measured nothing.
fault "unbound: no subject token is read, so nothing is left to judge" \
  internal/api/api.go 'r.PostForm.Get("subject_token")' 'r.PostForm.Get("subject_tokne")' \
  fail ./scripts/every-subject-exchange-asks-the-marker.sh

# And it must not fire on an edit that leaves the marker in place.
fault "unbound: an unrelated comment beside the marker check" \
  internal/api/api.go 'if subjectJKT == "" && !s.Cfg.IssuesUnbound(subIss) {' 'if subjectJKT == "" && !s.Cfg.IssuesUnbound(subIss) { // asked' \
  pass ./scripts/every-subject-exchange-asks-the-marker.sh

# Every token is signed through internal/signer (invariant 27). A direct call to
# the library's signer, or a private copy of one, bypasses the working key's
# window and the overlap rule, and the signer's own tests would still pass.
fault "one signer: the exchange signs with the library's call" \
  internal/api/api.go 'signed, ok := s.signOrRefuse(w, "JWT", claims)' '_, _ = delegation.SignES256(nil, "", claims); signed, ok := s.signOrRefuse(w, "JWT", claims)' \
  fail ./scripts/one-signer-for-every-token.sh

fault "one signer: the agent grant signs with a private copy of the signing call" \
  internal/api/agents.go 'signed, ok := s.signOrRefuse(w, "at+jwt", claims)' '_, _, _ = ecdsa.Sign(nil, nil, nil); signed, ok := s.signOrRefuse(w, "at+jwt", claims)' \
  fail ./scripts/one-signer-for-every-token.sh

fault_all_multi "one signer: no signing call goes through the seam" \
  "internal/api/api.go internal/api/xaa.go internal/api/agents.go" 's.signOrRefuse(' 'nothingSigns(' \
  fail ./scripts/one-signer-for-every-token.sh

fault "one signer: the library's name in a comment is not a call" \
  internal/api/api.go 'signed, ok := s.signOrRefuse(w, "JWT", claims)' 'signed, ok := s.signOrRefuse(w, "JWT", claims) // delegation.SignES256(key, kid, claims)' \
  pass ./scripts/one-signer-for-every-token.sh

# The signed revocation list is signed apart from every token (invariant 37):
# with its own header, by its own route only.
fault "one signer: the signed list is signed with a token's header" \
  internal/api/peerrevocations.go 'signer.JWS(s.Signer, delegation.RevocationListTyp, map[string]any{' 'signer.JWS(s.Signer, "at+jwt", map[string]any{' \
  fail ./scripts/one-signer-for-every-token.sh

fault "one signer: a grant signs its token through the list's signer" \
  internal/api/agents.go 'signed, ok := s.signOrRefuse(w, "at+jwt", claims)' '_, _ = s.signList(now); signed, ok := s.signOrRefuse(w, "at+jwt", claims)' \
  fail ./scripts/one-signer-for-every-token.sh

fault "one signer: signer.JWS is called outside its two callers" \
  internal/api/agents.go 'signed, ok := s.signOrRefuse(w, "at+jwt", claims)' '_, _ = signer.JWS(nil, "", nil); signed, ok := s.signOrRefuse(w, "at+jwt", claims)' \
  fail ./scripts/one-signer-for-every-token.sh

fault "one signer: no signed list is left to judge" \
  internal/api/peerrevocations.go 'jws, err := signer.JWS(s.Signer, delegation.RevocationListTyp, map[string]any{' 'jws, err := noSigner(s.Signer, delegation.RevocationListTyp, map[string]any{' \
  fail ./scripts/one-signer-for-every-token.sh

# A peer's agent token is exchanged only after the peer's own list was asked,
# and every read of that list mirrors what it found (invariant 36).
fault "peer lists: the agent grant spends a peer jti without asking the list" \
  internal/api/agents.go 'if reason, detail := s.peerListRefusal(cred.peer, []string{cred.peer.Subject}, now); reason != "" {' 'if reason, detail := "", map[string]any(nil); reason != "" {' \
  fail ./scripts/peer-exchange-asks-the-peer-list.sh

fault "peer lists: the list is asked only in a comment" \
  internal/api/agents.go 'if reason, detail := s.peerListRefusal(cred.peer, []string{cred.peer.Subject}, now); reason != "" {' 'if reason, detail := "", map[string]any(nil); reason != "" { // s.peerListRefusal(x)' \
  fail ./scripts/peer-exchange-asks-the-peer-list.sh

fault "peer lists: a read of a peer's list stops mirroring" \
  internal/api/peerrevocations.go 'pass := s.mirrorPeerRevocations(iss, r.New, mirroredAt)' 'pass := PeerListPass{Read: r}' \
  fail ./scripts/peer-exchange-asks-the-peer-list.sh

fault "peer lists: no peer jti is spent any more" \
  internal/api/agents.go 's.PeerReplay.CheckAndRemember(' 's.PeerReplay.Remembered(' \
  fail ./scripts/peer-exchange-asks-the-peer-list.sh

fault "peer lists: nothing reads a peer's list any more" \
  internal/api/peerrevocations.go 'r := s.PeerLists[iss].ReadSignedFile(keys, verifyAt)' 'r := s.PeerLists[iss].Unread(keys, verifyAt)' \
  fail ./scripts/peer-exchange-asks-the-peer-list.sh

fault "peer lists: an unrelated comment beside the list check" \
  internal/api/agents.go 'if reason, detail := s.peerListRefusal(cred.peer, []string{cred.peer.Subject}, now); reason != "" {' 'if reason, detail := s.peerListRefusal(cred.peer, []string{cred.peer.Subject}, now); reason != "" { // asked' \
  pass ./scripts/peer-exchange-asks-the-peer-list.sh

# The 1.0 surface (compat/1.0.json, estate-gates C19). A frozen route renamed
# in the code, a frozen variable the doc stops naming, and a manifest that
# freezes nothing must each go red; an unrelated edit must not.
fault "compat: a frozen route is renamed in the code" \
  internal/api/api.go 'mux.HandleFunc("POST /v1/revoke/lift"' 'mux.HandleFunc("POST /v1/revoke/unban"' \
  fail ./scripts/compat-surface.sh

fault_all "compat: the doc stops naming a frozen variable" \
  COMPATIBILITY.md '`VOUCHRYX_AUDIT_PATH`' '`VOUCHRYX_JOURNAL`' \
  fail ./scripts/compat-surface.sh

fault "compat: the manifest freezes nothing" \
  compat/1.0.json '"frozen": {' '"frozen": {}, "was": {' \
  fail ./scripts/compat-surface.sh

fault "compat: an unrelated status wording changes" \
  compat/1.0.json '"status": "frozen at 1.0.0' '"status": "Frozen at 1.0.0' \
  pass ./scripts/compat-surface.sh

fault "base images: a FROM loses its digest and falls back to a moving tag" \
  Dockerfile 'golang@sha256:6db9523eb7ed8157357b9730693b4f860d7b087b22b3beda68c31f222a90f3c4' 'golang:1.27' \
  fail ./scripts/base-images-pinned-by-digest.sh

# And it must not fire on an unrelated Dockerfile edit that leaves both FROM
# lines pinned exactly as they were.
fault "base images: an unrelated label changes, digests untouched" \
  Dockerfile 'org.opencontainers.image.title="vouchryx"' 'org.opencontainers.image.title="vouchryx" ' \
  pass ./scripts/base-images-pinned-by-digest.sh

# A delegated key is used only once its statement verifies against the pinned
# root (invariant 28). The check must sit in current(), before the served-set test,
# and a signer with no checker must refuse; a read of the key outside the signer
# would skip both.
fault "statement: current() stops asking the statement check" \
  internal/signer/signer.go 'if err := d.verify(k, now); err != nil {' 'if err := error(nil); err != nil {' \
  fail ./scripts/statement-checked-before-use.sh

fault "statement: verify() accepts every key when no checker is configured" \
  internal/signer/signer.go 'if d.statements == nil {' 'if d.statements == nil && false {' \
  fail ./scripts/statement-checked-before-use.sh

fault "statement: the API reads a delegated key outside the checked path" \
  internal/api/api.go 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {' 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) { _, _ = s.Cfg.Keys().Current()' \
  fail ./scripts/statement-checked-before-use.sh

# And it must not fire on a comment that names the read.
fault "statement: a comment naming the read, beside the jwks route" \
  internal/api/api.go 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {' 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) { // the .Current() read is in internal/signer only' \
  pass ./scripts/statement-checked-before-use.sh

# An issuer's key set is the one its file holds now (invariant 29). A reader of
# the lists outside internal/config holds the set as it was at start, and the
# gate must say so.
fault "issuer keys: the exchange reads the trusted list directly" \
  internal/api/api.go 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {' 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) { _ = s.Cfg.Trusted' \
  fail ./scripts/issuer-keys-come-from-the-source.sh

fault "issuer keys: the agent grant reads the workload list directly" \
  internal/api/api.go 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {' 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) { _ = s.Cfg.Workloads[0].Keys' \
  fail ./scripts/issuer-keys-come-from-the-source.sh

# The pattern must be alive: with the lists renamed inside internal/config the
# gate has nothing to compare against and must say it measured nothing.
fault_all_multi "issuer keys: the trusted list is renamed, so nothing is left to judge" \
  "internal/config/config.go internal/config/keysource.go" '.Trusted' '.Trustd' \
  fail ./scripts/issuer-keys-come-from-the-source.sh

fault_all_multi "issuer keys: the workload list is renamed, so nothing is left to judge" \
  "internal/config/config.go internal/config/keysource.go" '.Workloads' '.Wrkloads' \
  fail ./scripts/issuer-keys-come-from-the-source.sh

# And it must not fire on a comment that names the list, or on the accessors.
fault "issuer keys: a comment naming the list beside the jwks route" \
  internal/api/api.go 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {' 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) { // s.Cfg.Trusted is read in internal/config only' \
  pass ./scripts/issuer-keys-come-from-the-source.sh

fault "issuer keys: the exchange asks FindIssuer, as it must" \
  internal/api/api.go 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {' 'func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) { _, _ = s.Cfg.FindIssuer("x")' \
  pass ./scripts/issuer-keys-come-from-the-source.sh

# --- ./scripts/agents-have-one-reading.sh -----------------------------------
# Invariant 33: one reading of an agent table, used by the start and the reload,
# and main reloads on its interval and on SIGHUP.
fault "agents: the agent grant builds its own registry" \
  internal/api/agents.go 'func (s *Server) tokenClientCredentials(w http.ResponseWriter, r *http.Request) {' 'func (s *Server) tokenClientCredentials(w http.ResponseWriter, r *http.Request) { _, _ = agents.ParseRegistry("")' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: the reload parses without the start's checks" \
  internal/config/agentsfile.go 'reg, err = c.parseAgents(AgentsFileVar, string(raw))' 'reg, err = agents.ParseRegistry(string(raw))' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: the reload skips parseAgents and keeps a single parse" \
  internal/config/agentsfile.go 'reg, err = c.parseAgents(AgentsFileVar, string(raw))' 'reg, err = parseQuick(string(raw))' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: main stops listening for SIGHUP" \
  cmd/vouchryx/main.go 'signal.Notify(hup, syscall.SIGHUP)' '_ = syscall.SIGHUP' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: main never reloads the agents" \
  cmd/vouchryx/main.go 'if r, ok := srv.ReloadAgents(); ok {' 'if r, ok := (api.AgentsReload{}), false; ok {' \
  fail ./scripts/agents-have-one-reading.sh

# Rule 5 (invariant 35): the agents file is read again only through the server,
# which revokes what a removed agent holds.
fault "agents: main reloads the agents file around the server" \
  cmd/vouchryx/main.go 'if r, ok := srv.ReloadAgents(); ok {' 'if r, ok := (api.AgentsReload{}), false; ok && cfg.RereadAgents().Changed {' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: main rereads the agents file through another name" \
  cmd/vouchryx/main.go 'if r, ok := srv.ReloadAgents(); ok {' 'c := srv.Cfg; if r, ok := (api.AgentsReload{}), c.RereadAgents().Changed; ok {' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: main takes the reread as a method value" \
  cmd/vouchryx/main.go 'if r, ok := srv.ReloadAgents(); ok {' 'reread := srv.Cfg.RereadAgents; _ = reread; if r, ok := srv.ReloadAgents(); ok {' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: the server reloads and never revokes what was removed" \
  internal/api/quarantine.go '		out = s.RevokeRemovedAgents(r.Removed)' '		out = s.RevokeRemovedAgents(nil)' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: the revocation survives only as a comment" \
  internal/api/quarantine.go '		out = s.RevokeRemovedAgents(r.Removed)' '		out = AgentsReload{} // s.RevokeRemovedAgents(r.Removed)' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: the server reload is gone" \
  internal/api/quarantine.go 'func (s *Server) ReloadAgents() (AgentsReload, bool) {' 'func (s *Server) reloadAgentsGone() (AgentsReload, bool) {' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: a comment beside the server reload" \
  internal/api/quarantine.go '		out = s.RevokeRemovedAgents(r.Removed)' '		out = s.RevokeRemovedAgents(r.Removed) // cfg.RereadAgents() is never called alone' \
  pass ./scripts/agents-have-one-reading.sh

fault "agents: RereadAgents is gone" \
  internal/config/agentsfile.go 'func (c Config) RereadAgents() (AgentReload, bool) {' 'func (c Config) reloadAgentsGone() (AgentReload, bool) {' \
  fail ./scripts/agents-have-one-reading.sh

# Invariant 35's named mutants: a named test that no longer checks what its
# mutant breaks, and a mutant whose text moved, each fail the script; a comment
# changes nothing. M50 alone, so each case runs one package's tests.
export QUARANTINE_MUTANTS=M50
fault "mutants: the named test stops checking what its mutant breaks" \
  internal/revoke/enrolled_test.go '			t.Fatalf("the sweep left %s: %v", gone, err)' '			_ = err' \
  fail ./scripts/quarantine-mutants.sh

fault "mutants: the mutated text moved, so the mutant measures nothing" \
  internal/revoke/enrolled.go '		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {' '		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {' \
  fail ./scripts/quarantine-mutants.sh

fault "mutants: a comment beside the mutated text" \
  internal/revoke/enrolled.go '// SweepEnrolledTemps removes the temporary files' '// SweepEnrolledTemps removes (only) the temporary files' \
  pass ./scripts/quarantine-mutants.sh
unset QUARANTINE_MUTANTS

# Invariant 14's clock mutants, the same three cases: a named test that stops
# checking, a mutant whose text moved, a comment. C26 alone, one package.
export CLOCK_MUTANTS=C26
fault "clock mutants: the named test stops checking what its mutant breaks" \
  internal/agents/agents_test.go '			t.Errorf("an nbf %s was accepted", name)' '			_ = name' \
  fail ./scripts/clock-mutants.sh

fault "clock mutants: the mutated text moved, so the mutant measures nothing" \
  internal/agents/agents.go 'ok && nbf > latest {' 'ok && latest < nbf {' \
  fail ./scripts/clock-mutants.sh

fault "clock mutants: a comment beside the mutated text" \
  internal/agents/agents.go '	// nbf is optional (a kubelet' '	// nbf is optional, held here (a kubelet' \
  pass ./scripts/clock-mutants.sh
unset CLOCK_MUTANTS

# The scoped key's share and the ID-JAG spend (invariants 18 and 30), the same
# three cases. Q6 alone, one package.
export SCOPE_MUTANTS=Q6
fault "scope mutants: the named test stops checking what its mutant breaks" \
  internal/revoke/scope_quota_test.go '		t.Fatalf("a scoped ban into the reserve: %v, want ErrListFull", err)' '		_ = err' \
  fail ./scripts/scope-quota-mutants.sh

fault "scope mutants: the mutated text moved, so the mutant measures nothing" \
  internal/revoke/revoke.go 'prefix != "" && len(l.bans) >= MaxEntries-ReservedForUnscoped' 'prefix != "" && MaxEntries-ReservedForUnscoped <= len(l.bans)' \
  fail ./scripts/scope-quota-mutants.sh

fault "scope mutants: a comment beside the mutated text" \
  internal/revoke/revoke.go '// entriesUnder counts the live entries' '// entriesUnder counts, by prefix, the live entries' \
  pass ./scripts/scope-quota-mutants.sh
unset SCOPE_MUTANTS

# The revocation store's named mutants (invariants 17 and 38), the same three
# cases: S19 alone, so each case runs one package's tests.
export STORE_MUTANTS=S19
fault "store mutants: the named test stops checking what its mutant breaks" \
  internal/revoke/compact_test.go '		t.Fatalf("the start removed another store'"'"'s temporary: %v", err)' '		_ = err' \
  fail ./scripts/store-mutants.sh

fault "store mutants: the mutated text moved, so the mutant measures nothing" \
  internal/revoke/store.go '		if strings.HasPrefix(n.Name(), prefix) {' '		if prefix != "" && strings.HasPrefix(n.Name(), prefix) {' \
  fail ./scripts/store-mutants.sh

fault "store mutants: a comment beside the mutated text" \
  internal/revoke/store.go '// sweepTemps removes what a compaction cut short' '// sweepTemps removes (only) what a compaction cut short' \
  pass ./scripts/store-mutants.sh
unset STORE_MUTANTS

# The audit journal's named mutants (invariant 39), the same three cases: A20
# alone, so each case runs one package's tests.
export AUDIT_MUTANTS=A20
fault "audit mutants: the named test stops checking what its mutant breaks" \
  internal/audit/audit_test.go '			t.Errorf("a journal of mode %o opened: %v", mode, err)' '			_ = mode' \
  fail ./scripts/audit-mutants.sh

fault "audit mutants: the mutated text moved, so the mutant measures nothing" \
  internal/audit/audit.go '	if perm := fi.Mode().Perm(); perm&0o007 != 0 {' '	if perm := fi.Mode().Perm(); 0 != perm&0o007 {' \
  fail ./scripts/audit-mutants.sh

fault "audit mutants: a comment beside the mutated text" \
  internal/audit/audit.go '// usable is the open-time check on what the path names.' '// usable is the open-time check (kind and mode) on what the path names.' \
  pass ./scripts/audit-mutants.sh
unset AUDIT_MUTANTS

# Every change to the revocation list is recorded in the audit journal in the
# same step (invariant 39): one case per function that changes it, a record
# left only in a comment, a change outside storeMu, the list taken into a
# variable of its own, no change left to judge, and a non-fault.
fault "audit: a revocation changes the list and records nothing" \
  internal/api/store.go '	return nil, storeErr, s.appendAudit(a)' '	return nil, storeErr, nil' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: a mutator of the list taken as a method value" \
  internal/api/store.go '		err = s.Revs.Add(e)' '		add := s.Revs.Add
		err = add(e)' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: a lift changes the ban set and records nothing" \
  internal/api/store.go '	return liftOutcome{Audit: s.appendAudit(a)}' '	return liftOutcome{}' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: an agent's removal changes the list and records nothing" \
  internal/api/quarantine.go '	if err := s.appendAudit(audit.Record{' '	if err := s.skipAudit(audit.Record{' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: the record survives only as a comment" \
  internal/api/store.go '	return nil, storeErr, s.appendAudit(a)' '	return nil, storeErr, nil // s.appendAudit(a)' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: a removal changes the list outside storeMu" \
  internal/api/quarantine.go $'\ts.storeMu.Lock()\n\tdefer s.storeMu.Unlock()\n\tsrc := s.Cfg.AgentsSource()' $'\tsrc := s.Cfg.AgentsSource()' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: the list is taken into a variable of its own" \
  internal/api/store.go '	snapshot := s.Revs.Snapshot(s.now())' $'\trevs := s.Revs\n\tsnapshot := revs.Snapshot(s.now())' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: the list is handed to another function" \
  internal/api/store.go '	snapshot := s.Revs.Snapshot(s.now())' '	snapshot := snapshotOf(s.Revs, s.now())' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: another package changes the list and records nothing" \
  cmd/vouchryx/main.go '		logRemovals(rec)' $'\t\tlogRemovals(rec)\n\t\t_ = srv.Revs.Lift("user://acme/bob")' \
  fail ./scripts/every-list-change-is-audited.sh

fault_all_multi "audit: no change to the list is left to judge" \
  "internal/api/api.go internal/api/agents.go internal/api/quarantine.go internal/api/store.go internal/api/xaa.go" 's.Revs.' 's.List.' \
  fail ./scripts/every-list-change-is-audited.sh

fault "audit: an unrelated comment beside a record" \
  internal/api/store.go '	return nil, storeErr, s.appendAudit(a)' '	return nil, storeErr, s.appendAudit(a) // recorded' \
  pass ./scripts/every-list-change-is-audited.sh

# Invariant 40: CLAUDE.md lists the invariants, docs/invariants/ holds their text.
# The planted citation is assembled, so this file never trips the gate it tests.
fault "invariants-are-indexed: a text no line of CLAUDE.md names" \
  CLAUDE.md '- 2 A token is verified with the key it names and no other.
' '' \
  fail ./scripts/invariants-are-indexed.sh

fault "invariants-are-indexed: a line with no text behind it" \
  CLAUDE.md '- 2 A token is verified with the key it names and no other.' '- 2 A token is verified with the key it names and no other.
- 999 A rule nobody wrote down.' \
  fail ./scripts/invariants-are-indexed.sh

fault "invariants-are-indexed: one invariant listed twice" \
  CLAUDE.md '- 2 A token is verified with the key it names and no other.' '- 2 A token is verified with the key it names and no other.
- 2 A token is verified with the key it names and no other.' \
  fail ./scripts/invariants-are-indexed.sh

fault "invariants-are-indexed: the title in the list is not the one in the file" \
  CLAUDE.md '- 2 A token is verified with the key it names and no other.' '- 2 A token is verified with the key it names and nothing else.' \
  fail ./scripts/invariants-are-indexed.sh

fault "invariants-are-indexed: a text that opens with another number" \
  docs/invariants/2.md '2. **' '3. **' \
  fail ./scripts/invariants-are-indexed.sh

fault "invariants-are-indexed: a citation of an invariant nobody wrote" \
  README.md '(CLAUDE.md invariant 37): a' '(CLAUDE.md'' invariant 999): a' \
  fail ./scripts/invariants-are-indexed.sh

fault "invariants-are-indexed: CLAUDE.md over its ceiling" \
  CLAUDE.md '- 2 A token is verified with the key it names and no other.' "$(printf '%s\n\n%041000d' '- 2 A token is verified with the key it names and no other.' 0)" \
  fail ./scripts/invariants-are-indexed.sh

fault "invariants-are-indexed: the list is gone, so nothing is measured" \
  CLAUDE.md '## Invariants' '## Rules' \
  fail ./scripts/invariants-are-indexed.sh

fault_all_multi "invariants-are-indexed: a title reworded in both places" \
  "CLAUDE.md docs/invariants/2.md" 'names and no other' 'names and nothing else' \
  pass ./scripts/invariants-are-indexed.sh

# Rule 4 (invariant 34): a verified workload names only the agent bound to the
# issuer that verified it.
fault "agents: the grant maps a workload by its subject alone" \
  internal/api/agents.go 'a, ok := s.Cfg.Agents.ForWorkload(wl.Issuer, wl.Subject)' 'a, ok := s.Cfg.Agents.ForWorkload("", wl.Subject)' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: the workload mapping survives only as a comment" \
  internal/api/agents.go 'a, ok := s.Cfg.Agents.ForWorkload(wl.Issuer, wl.Subject)' 'a, ok := agents.Agent{}, false // s.Cfg.Agents.ForWorkload(wl.Issuer, wl.Subject)' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: ForWorkload falls back to an agent enrolled here" \
  internal/agents/agents.go 'id, ok := t.byWorkload[[2]string{iss, sub}]' 'id, ok := t.byWorkload[[2]string{iss, sub}]
	if a, local := t.byID[sub]; !ok && local {
		return a, true
	}' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: ForWorkload is keyed without the issuer" \
  internal/agents/agents.go 'id, ok := t.byWorkload[[2]string{iss, sub}]' 'id, ok := t.byWorkload[t.anyIssuer(sub)]' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: no workload verification is left to judge" \
  internal/api/agents.go 'agents.VerifyWorkloadAssertion(assertion, find, now)' 'verifyGone(assertion, find, now)' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: ForWorkload is gone" \
  internal/agents/agents.go 'func (r *Registry) ForWorkload(iss, sub string) (Agent, bool) {' 'func (r *Registry) forWorkloadGone(iss, sub string) (Agent, bool) {' \
  fail ./scripts/agents-have-one-reading.sh

fault "agents: a comment beside the workload mapping" \
  internal/api/agents.go 'a, ok := s.Cfg.Agents.ForWorkload(wl.Issuer, wl.Subject)' 'a, ok := s.Cfg.Agents.ForWorkload(wl.Issuer, wl.Subject) // byID[sub] is never read' \
  pass ./scripts/agents-have-one-reading.sh

# The pattern must be alive: with the parse renamed there is nothing to judge.
fault_all_multi "agents: the parse is renamed, so nothing is left to judge" \
  "internal/config/agentsfile.go internal/agents/agents.go" 'ParseRegistry(' 'ParseTable(' \
  fail ./scripts/agents-have-one-reading.sh

# And it must not fire on a comment that names the call.
fault "agents: a comment naming the parse beside the agent grant" \
  internal/api/agents.go 'func (s *Server) tokenClientCredentials(w http.ResponseWriter, r *http.Request) {' 'func (s *Server) tokenClientCredentials(w http.ResponseWriter, r *http.Request) { // agents.ParseRegistry runs in internal/config only' \
  pass ./scripts/agents-have-one-reading.sh

# --- ./scripts/coverage-floor.sh -------------------------------------------
# The coverage floor reads a report the toolchain wrote, so its cases plant
# reports in a scratch directory instead of mutating a tracked file: one per
# format the gate reads (go, rust, python, js), each below the floor (must
# fail), above it (must pass), and with nothing in it (must say MEASURED
# NOTHING). Then the ratchet: a floor that went down must fail, one that rose
# must pass, and no floor file at all is MEASURED NOTHING.
cov_dir="$(mktemp -d)"
cov_failures=0
cov_case() { # name, expect (fail|pass|nothing), command...
	local name="$1" expect="$2" out rc ok=0 said=0
	shift 2
	cases=$((cases + 1))
	if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
	if grep -q 'MEASURED NOTHING' <<<"$out"; then said=1; fi
	case "$expect" in
	fail) if [ "$rc" -ne 0 ] && [ "$said" -eq 0 ]; then ok=1; fi ;;
	pass) if [ "$rc" -eq 0 ]; then ok=1; fi ;;
	nothing) if [ "$rc" -ne 0 ] && [ "$said" -eq 1 ]; then ok=1; fi ;;
	esac
	if [ "$ok" -eq 1 ]; then
		printf 'ok    coverage-floor: %s\n' "$name"
	else
		printf 'FAIL  coverage-floor: %s (expected %s, exit %s)\n' "$name" "$expect" "$rc"
		printf '%s\n' "$out" | sed 's/^/      /'
		cov_failures=$((cov_failures + 1))
	fi
}
printf '50\n' >"$cov_dir/floor"
printf 'a.go:1:\tF\t40.0%%\ntotal:\t(statements)\t40.0%%\n' >"$cov_dir/go-low"
printf 'a.go:1:\tF\t60.0%%\ntotal:\t(statements)\t60.0%%\n' >"$cov_dir/go-high"
printf 'total:\t(statements)\t0.0%%\n' >"$cov_dir/go-empty"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":4,"percent":40.0}}}]}' >"$cov_dir/rust-low"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":6,"percent":60.0}}}]}' >"$cov_dir/rust-high"
printf '{"data":[{"totals":{"lines":{"count":0,"covered":0,"percent":0}}}]}' >"$cov_dir/rust-empty"
printf '{"totals":{"num_statements":10,"percent_covered":40.0}}' >"$cov_dir/py-low"
printf '{"totals":{"num_statements":10,"percent_covered":60.0}}' >"$cov_dir/py-high"
printf '{"totals":{"num_statements":0,"percent_covered":100.0}}' >"$cov_dir/py-empty"
printf '{"total":{"lines":{"total":10,"covered":4,"pct":40}}}' >"$cov_dir/js-low"
printf '{"total":{"lines":{"total":10,"covered":6,"pct":60}}}' >"$cov_dir/js-high"
printf '{"total":{"lines":{"total":0,"covered":0,"pct":100}}}' >"$cov_dir/js-empty"
for f in go rust py js; do
	cov_case "$f below the floor" fail ./scripts/coverage-floor.sh check "$cov_dir/$f-low" "$cov_dir/floor"
	cov_case "$f above the floor" pass ./scripts/coverage-floor.sh check "$cov_dir/$f-high" "$cov_dir/floor"
	cov_case "$f counting nothing" nothing ./scripts/coverage-floor.sh check "$cov_dir/$f-empty" "$cov_dir/floor"
done
cov_case "no report at all" nothing ./scripts/coverage-floor.sh check "$cov_dir/absent" "$cov_dir/floor"
printf 'not a report\n' >"$cov_dir/garbage"
cov_case "a file that is not a report" nothing ./scripts/coverage-floor.sh check "$cov_dir/garbage" "$cov_dir/floor"
cov_case "no floor recorded" nothing ./scripts/coverage-floor.sh check "$cov_dir/go-high" "$cov_dir/absent"
printf '49.5\n' >"$cov_dir/lower"
printf '# comment\n51\n' >"$cov_dir/higher"
cov_case "ratchet: floor went down" fail ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/lower"
cov_case "ratchet: floor rose" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/higher"
cov_case "ratchet: no floor file" nothing ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/absent"
# The floor this repository actually records must be one the gate can read.
cov_case "the recorded floor parses" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/absent" "${COVERAGE_FLOOR_FILE:-.coverage-floor}"
rm -rf "$cov_dir"
if [ "$cov_failures" -gt 0 ]; then
	if [ -n "${failures+x}" ]; then
		failures=$((failures + cov_failures))
	else
		echo "TOOTHLESS: coverage-floor, $cov_failures case(s) above" >&2
		exit 1
	fi
fi
# ---------------------------------------------------------------------------

# --- every gate in scripts/ has a case here ---------------------------------
#
# This file is a hand-written list of cases, which is the shape that goes stale
# silently: a gate added without a case here looks exactly like a gate with
# nothing to catch, and that is the whole thing this file exists to deny.
uncovered=""
for gate in scripts/*.sh; do
  base="$(basename "$gate")"
  [ "$base" = gates-have-teeth.sh ] && continue
  grep -qF -- "./scripts/$base" "$0" || uncovered="$uncovered $base"
done
if [ -n "$uncovered" ]; then
  echo
  echo "no case in this file exercises:$uncovered" >&2
  echo "A gate with no case here is a gate nothing proves can go red." >&2
  exit 1
fi

echo
echo "$cases cases: every gate fails on its own fault and passes on what it must not catch."
