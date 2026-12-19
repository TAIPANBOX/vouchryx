package api

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/vouchryx/internal/audit"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/peerlist"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
	"github.com/TAIPANBOX/vouchryx/internal/signer"
)

// Invariants 36 and 37: a peer site's revocations reach this site only signed
// by the peer, judged by their own signed moment; a list this site cannot
// vouch for refuses the peer's agents and never its own; a subject the peer
// revoked loses what this site issued it, once per revocation.

// signPeerList is the forge's GET /v1/revocations.jws, signed with k.
func signPeerList(t *testing.T, k *ecdsa.PrivateKey, kid, iss string, asOf int64, entries []revoke.PublicEntry) string {
	t.Helper()
	if entries == nil {
		entries = []revoke.PublicEntry{}
	}
	h, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": kid, "typ": delegation.RevocationListTyp})
	c, _ := json.Marshal(map[string]any{"iss": iss, "as_of": asOf, "revocations": entries})
	signing := enc(h) + "." + enc(c)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + enc(append(pad32(r), pad32(s)...))
}

// publishWith writes a list the forge signed as of asOf to the stand's file
// and runs one pass of the watcher over it.
func (p *peerStand) publishWith(t *testing.T, asOf int64, entries ...revoke.PublicEntry) []PeerListPass {
	t.Helper()
	p.writeList(t, signPeerList(t, p.forge, forgeKid, forgeIss, asOf, entries))
	return p.srv.ReadPeerLists()
}

func (p *peerStand) publish(t *testing.T, asOf int64, entries ...revoke.PublicEntry) {
	t.Helper()
	for _, r := range p.publishWith(t, asOf, entries...) {
		if r.Err != nil {
			t.Fatalf("the forge's signed list was not taken: %v", r.Err)
		}
	}
}

func (p *peerStand) writeList(t *testing.T, raw string) {
	t.Helper()
	if err := os.WriteFile(p.listPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

// at moves the stand's clock, for the server and for the tokens the forge mints.
func (p *peerStand) at(when time.Time) {
	p.now = when
	p.srv.Now = func() time.Time { return when }
}

func TestAPeerRevokedTokenIsNotExchangedHere(t *testing.T) {
	p := newPeerStand(t, false)
	p.publish(t, p.now.Unix(), revoke.PublicEntry{JTI: "forge-lifted", Expires: p.now.Add(time.Hour).Unix()})
	w, _ := p.present(t, p.peerToken(t, "forge-lifted", nil, nil), p.holder, "pr-1")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Fatalf("a token the peer revoked was exchanged here: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "peer_assertion_revoked") {
		t.Fatal("the answer says which check failed")
	}
	if !strings.Contains(p.logs.String(), "peer_assertion_revoked") {
		t.Fatalf("the operator's log does not say the peer revoked it:\n%s", p.logs)
	}
	if rec := p.record(t); !strings.Contains(rec, "peer_assertion_revoked") || !strings.Contains(rec, forgeEdge) {
		t.Fatalf("the refusal is not filed under the agent:\n%s", rec)
	}
	if w, _ := p.present(t, p.peerToken(t, "forge-fresh", nil, nil), p.holder, "pr-2"); w.Code != http.StatusOK {
		t.Fatalf("a token the peer did not revoke was refused: %d %s\n%s", w.Code, w.Body, p.logs)
	}
}

func TestAPeerSubjectRevocationRefusesWhatThePeerIssuedUntilThen(t *testing.T) {
	p := newPeerStand(t, false)
	early := p.peerToken(t, "forge-early", nil, nil)
	p.publish(t, p.now.Unix(), revoke.PublicEntry{Subject: forgeEdge, IssuedBefore: p.now.Unix(), Expires: p.now.Add(time.Hour).Unix()})
	if w, _ := p.present(t, early, p.holder, "ps-1"); w.Code != http.StatusBadRequest {
		t.Fatalf("a token the peer issued in the second it revoked the agent was exchanged: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(p.logs.String(), "peer_assertion_revoked") {
		t.Fatalf("the log does not say the peer revoked it:\n%s", p.logs)
	}
}

// Invariant 7 across two sites: a peer that revoked in order to re-issue does
// not have to wait out a lifetime here either.
func TestAPeerTokenIssuedAfterThePeersRevocationIsExchanged(t *testing.T) {
	p := newPeerStand(t, false)
	revokedAt := p.now.Unix()
	p.at(p.now.Add(2 * time.Second))
	p.publish(t, p.now.Unix(), revoke.PublicEntry{Subject: forgeEdge, IssuedBefore: revokedAt, Expires: p.now.Add(time.Hour).Unix()})
	if w, _ := p.present(t, p.peerToken(t, "forge-reissued", nil, nil), p.holder, "pa-1"); w.Code != http.StatusOK {
		t.Fatalf("a token the peer issued after its revocation was refused: %d %s\n%s", w.Code, w.Body, p.logs)
	}
}

func TestWithNoPeerListAPeerExchangeIsRefused(t *testing.T) {
	p := newPeerStand(t, false)
	// A list file the carrier never wrote: nothing has ever verified.
	p.srv.PeerLists[forgeIss] = peerlist.New(forgeIss, p.listPath+".never")
	p.srv.ReadPeerLists()
	w, _ := p.present(t, p.peerToken(t, "forge-1", nil, nil), p.holder, "pn-1")
	if w.Code != http.StatusBadRequest || !strings.Contains(p.logs.String(), "peer_revocations_never_read") {
		t.Fatalf("a peer agent was let in with no list ever read: %d %s\n%s", w.Code, w.Body, p.logs)
	}
	// And a peer the server holds no list for at all, not marked unread.
	delete(p.srv.PeerLists, forgeIss)
	w, _ = p.present(t, p.peerToken(t, "forge-2", nil, nil), p.holder, "pn-2")
	if w.Code != http.StatusBadRequest || !strings.Contains(p.logs.String(), "peer_revocations_not_configured") {
		t.Fatalf("a peer with no list wired was let in: %d %s\n%s", w.Code, w.Body, p.logs)
	}
}

func TestAnUnreadPeerIsExchangedWithoutAList(t *testing.T) {
	p := newPeerStand(t, false)
	delete(p.srv.PeerLists, forgeIss)
	p.srv.Cfg.PeerRevocations = []config.PeerRevocation{{Iss: forgeIss, Unread: true}}
	if w, _ := p.present(t, p.peerToken(t, "forge-1", nil, nil), p.holder, "pu-1"); w.Code != http.StatusOK {
		t.Fatalf("a peer the operator marked unread was refused: %d %s\n%s", w.Code, w.Body, p.logs)
	}
}

func TestAStalePeerListRefusesAMissAndStillHonoursAHit(t *testing.T) {
	p := newPeerStand(t, false)
	signed := p.now.Unix()
	p.publish(t, signed, revoke.PublicEntry{JTI: "forge-dead", Expires: p.now.Add(time.Hour).Unix()})
	// Exactly the maximum age: still fresh.
	p.at(time.Unix(signed, 0).Add(peerlist.MaxAge))
	if w, _ := p.present(t, p.peerToken(t, "forge-edge-age", nil, nil), p.holder, "pst-0"); w.Code != http.StatusOK {
		t.Fatalf("a list exactly the maximum age old refused a miss: %d %s\n%s", w.Code, w.Body, p.logs)
	}
	p.at(time.Unix(signed, 0).Add(peerlist.MaxAge + time.Second))
	w, _ := p.present(t, p.peerToken(t, "forge-live", nil, nil), p.holder, "pst-1")
	if w.Code != http.StatusBadRequest || !strings.Contains(p.logs.String(), "peer_revocations_stale") {
		t.Fatalf("a miss on a stale list was answered: %d %s\n%s", w.Code, w.Body, p.logs)
	}
	w, _ = p.present(t, p.peerToken(t, "forge-dead", nil, nil), p.holder, "pst-2")
	if w.Code != http.StatusBadRequest || !strings.Contains(p.logs.String(), "peer_assertion_revoked") {
		t.Fatalf("a hit on a stale list was not honoured as a hit: %d %s\n%s", w.Code, w.Body, p.logs)
	}
}

// The jti is spent last, so a refusal by the peer's list leaves the holder its
// token: once the list is fresh again it is exchanged.
func TestARefusalByThePeersListDoesNotSpendTheToken(t *testing.T) {
	p := newPeerStand(t, false)
	signed := p.now.Unix()
	tok := p.peerToken(t, "forge-kept", nil, nil)
	p.at(time.Unix(signed, 0).Add(peerlist.MaxAge + time.Second))
	if w, _ := p.present(t, tok, p.holder, "pk-1"); w.Code != http.StatusBadRequest {
		t.Fatalf("a stale list answered: %d", w.Code)
	}
	p.publish(t, p.now.Unix())
	if w, _ := p.present(t, tok, p.holder, "pk-2"); w.Code != http.StatusOK {
		t.Fatalf("the token was spent by a refusal: %d %s\n%s", w.Code, w.Body, p.logs)
	}
}

func TestAPeerListThatCannotBeVouchedForIsNeverInstalled(t *testing.T) {
	other := key(t)
	cases := map[string]func(p *peerStand) string{
		"signed by another key with the forge's kid": func(p *peerStand) string {
			return signPeerList(t, other, forgeKid, forgeIss, p.now.Unix()+1, nil)
		},
		"naming another issuer": func(p *peerStand) string {
			return signPeerList(t, p.forge, forgeKid, "https://vouchryx.elsewhere.example", p.now.Unix()+1, nil)
		},
		"older than the one held": func(p *peerStand) string {
			return signPeerList(t, p.forge, forgeKid, forgeIss, p.now.Unix()-1, nil)
		},
		"from more than the skew ahead": func(p *peerStand) string {
			return signPeerList(t, p.forge, forgeKid, forgeIss, p.now.Add(delegation.RevocationListMaxSkew+time.Second).Unix(), nil)
		},
		"an agent token, not a list": func(p *peerStand) string {
			return p.peerToken(t, "forge-as-list", nil, nil)
		},
		"a list with a trailing newline": func(p *peerStand) string {
			return signPeerList(t, p.forge, forgeKid, forgeIss, p.now.Unix()+1, nil) + "\n"
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			p := newPeerStand(t, false)
			p.publish(t, p.now.Unix(), revoke.PublicEntry{JTI: "forge-dead", Expires: p.now.Add(time.Hour).Unix()})
			p.writeList(t, build(p))
			passes := p.srv.ReadPeerLists()
			if len(passes) != 1 || passes[0].Err == nil || passes[0].Changed {
				t.Fatalf("the list was taken: %+v", passes)
			}
			// The held list still answers: its entry still refuses.
			if w, _ := p.present(t, p.peerToken(t, "forge-dead", nil, nil), p.holder, "pv-1"); w.Code != http.StatusBadRequest {
				t.Fatalf("the held list was replaced: %d", w.Code)
			}
			// Said once while it lasts.
			if again := p.srv.ReadPeerLists(); len(again) != 0 {
				t.Fatalf("the same failure was reported twice: %+v", again)
			}
		})
	}
}

// A list exactly the skew ahead is the bound, not past it.
func TestAPeerListUpToTheSkewAheadIsTaken(t *testing.T) {
	p := newPeerStand(t, false)
	ahead := p.now.Add(delegation.RevocationListMaxSkew).Unix()
	if passes := p.publishWith(t, ahead); len(passes) != 1 || !passes[0].Changed || passes[0].AsOf != ahead {
		t.Fatalf("a list the skew ahead was not taken: %+v", passes)
	}
}

// The peer's signed list and every token kind, each presented where the other
// is expected: the list's typ and shape are its own, so neither is the other.
func TestASignedListIsNeverAcceptedAsATokenAnywhere(t *testing.T) {
	p := newPeerStand(t, false)
	list := signPeerList(t, p.forge, forgeKid, forgeIss, p.now.Unix(), nil)
	if w, _ := p.present(t, list, p.holder, "pt-1"); w.Code != http.StatusUnauthorized {
		t.Fatalf("the peer's signed list was taken as its agent's assertion: %d %s", w.Code, w.Body)
	}
	// This site's own signed list, offered to a door verifying this site's tokens.
	w := httptest.NewRecorder()
	p.srv.Routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/revocations.jws", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("the signed list was not served: %d", w.Code)
	}
	never := func(string, string, int64) bool { return false }
	if _, err := delegation.VerifyRelayedAccess(w.Body.String(), delegation.AccessOptions{
		Keys: p.srv.Signer.Public(), Issuer: ourIss, Audience: gatewayAud, Now: p.now, Revoked: never}); err == nil {
		t.Fatal("this site's signed list verified as an agent token at a door")
	}
	if _, err := delegation.Verify(w.Body.String(), delegation.Options{
		Keys: p.srv.Signer.Public(), Issuer: ourIss, Audience: gatewayAud, Now: p.now, Revoked: never}); err == nil {
		t.Fatal("this site's signed list verified as a delegation at a door")
	}
	// And this site's own agent token is no list.
	aw, body := p.issue(t, p.triageAsks(t, "pt-agent"))
	tok, _ := body["access_token"].(string)
	if aw.Code != http.StatusOK || tok == "" {
		t.Fatalf("no agent token: %d %s", aw.Code, aw.Body)
	}
	if _, err := delegation.VerifyRevocationList(tok, p.srv.Signer.Public(), ourIss, p.now); err == nil {
		t.Fatal("an agent token verified as a revocation list")
	}
}

// Invariant 37.
// A request that read its clock while a pass was still installing the peer's
// list passed the old list and is stamped with that instant; the mirror is
// dated with a clock read after the install, so it covers that token
// (invariant 37, the rule invariant 35 gives the exchange door).
func TestAMirrorCoversATokenIssuedWhileThePassInstalledTheList(t *testing.T) {
	p := newPeerStand(t, true)
	start := p.now.Add(3 * time.Second)
	p.at(start)
	// The pass reads the clock first in the second start, and the second has
	// turned by the time the list is installed.
	calls := 0
	p.srv.Now = func() time.Time {
		calls++
		if calls == 1 {
			return start
		}
		return start.Add(time.Second)
	}
	entry := revoke.PublicEntry{Subject: mirrorSrc, IssuedBefore: start.Unix(), Expires: start.Add(time.Hour).Unix()}
	if passes := p.publishWith(t, start.Unix(), entry); len(passes) != 1 || len(passes[0].Mirrored) != 1 {
		t.Fatalf("the peer's revocation was not mirrored: %+v", passes)
	}
	inFlight := start.Add(time.Second).Unix()
	if _, revoked := p.srv.Revs.RevokedAny("", []string{mirrorCloud}, inFlight, start.Add(time.Second)); !revoked {
		t.Fatal("a token stamped while the pass installed the list escapes the mirror")
	}
}

func TestAPeerRevocationRevokesTheBoundAgentHereOnce(t *testing.T) {
	p := newPeerStand(t, true)
	st := &recordingStore{}
	p.srv.Store = st
	held := p.mirrorToken(t, "mirror-held")
	seen := p.now.Add(3 * time.Second)
	p.at(seen)
	peerMoment := seen.Add(-2 * time.Second).Unix()
	entry := revoke.PublicEntry{Subject: mirrorSrc, IssuedBefore: peerMoment, Expires: seen.Add(time.Hour).Unix()}
	passes := p.publishWith(t, seen.Unix(), entry)
	if len(passes) != 1 || len(passes[0].Mirrored) != 1 || passes[0].Mirrored[0] != mirrorCloud {
		t.Fatalf("the peer's revocation was not mirrored onto the agent bound to it: %+v", passes)
	}
	e, revoked := p.srv.Revs.RevokedAny("", []string{mirrorCloud}, held, seen)
	if !revoked {
		t.Fatal("what this site issued the agent before the mirror is not revoked")
	}
	// Dated when this site first saw it, never at the peer's own moment, and
	// carrying an actor and a reason (invariant 6).
	if e.IssuedBefore != seen.Unix() || e.Actor != "vouchryx:peer:"+forgeIss || e.Reason != "revoked at the peer site" || e.Expires != seen.Add(config.MaxTTL).Unix() {
		t.Fatalf("the mirror is %+v", e)
	}
	if len(st.got) != 1 || st.got[0].Subject != mirrorCloud || st.got[0].Actor != PeerActor(forgeIss) {
		t.Fatalf("the mirror did not reach the store: %+v", st.got)
	}
	rec := p.record(t)
	if !strings.Contains(rec, `"revoked_by":"peer:`+forgeIss+`"`) || !strings.Contains(rec, `"agent_id":"`+mirrorCloud+`"`) {
		t.Fatalf("the mirror is not on the event stream under the agent:\n%s", rec)
	}
	// The next read of a later list carrying the same entry mirrors nothing,
	// so the moment never moves forward into a ban (invariant 7).
	later := seen.Add(5 * time.Second)
	p.at(later)
	if passes := p.publishWith(t, later.Unix(), entry); len(passes) != 1 || len(passes[0].Mirrored) != 0 {
		t.Fatalf("the same peer revocation was mirrored again: %+v", passes)
	}
	if after := p.mirrorToken(t, "mirror-after"); after <= seen.Unix() {
		t.Fatalf("the token was not issued after the mirror: %d", after)
	} else if _, revoked := p.srv.Revs.RevokedAny("", []string{mirrorCloud}, after, later); revoked {
		t.Fatal("a token issued after the mirror is revoked: the mirror became a ban")
	}
	// A second revocation at the peer, a new moment, is a new mirror.
	if passes := p.publishWith(t, later.Unix()+1, entry, revoke.PublicEntry{Subject: mirrorSrc, IssuedBefore: later.Unix(), Expires: later.Add(time.Hour).Unix()}); len(passes) != 1 || len(passes[0].Mirrored) != 1 {
		t.Fatalf("a second peer revocation of the agent was not mirrored: %+v", passes)
	}
}

// The peer names its agent by its own id, which is not the id it is bound to
// here: the door asks the peer's list about every name the credential gives.
func TestAPeerRevocationUnderThePeersOwnNameStopsTheAgentHere(t *testing.T) {
	p := newPeerStand(t, false)
	early := p.peerToken(t, "mirror-early", map[string]any{"sub": mirrorSrc, "client_id": mirrorSrc}, nil)
	p.publish(t, p.now.Unix(), revoke.PublicEntry{Subject: mirrorSrc, IssuedBefore: p.now.Unix(), Expires: p.now.Add(time.Hour).Unix()})
	if w, _ := p.present(t, early, p.holder, "pon-1"); w.Code != http.StatusBadRequest || !strings.Contains(p.logs.String(), "peer_assertion_revoked") {
		t.Fatalf("a peer revocation under the peer's own name for the agent was not honoured: %d %s\n%s", w.Code, w.Body, p.logs)
	}
}

// mirrorToken issues the mirror agent its token here through the peer, at the
// stand's moment, and returns its iat.
func (p *peerStand) mirrorToken(t *testing.T, jti string) int64 {
	t.Helper()
	w, body := p.present(t, p.peerToken(t, jti, map[string]any{"sub": mirrorSrc, "client_id": mirrorSrc}, nil), p.holder, "mt-"+jti)
	if w.Code != http.StatusOK {
		t.Fatalf("the mirror agent was not issued a token: %d %s\n%s", w.Code, w.Body, p.logs)
	}
	tok, _ := body["access_token"].(string)
	parts := strings.Split(tok, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iat int64 `json:"iat"`
	}
	_ = json.Unmarshal(raw, &c)
	return c.Iat
}

// A peer that revokes its agent again every second, or names it at a hundred
// moments in one list, holds one entry on this site's list and no more, so it
// cannot fill the list this site's own operators revoke on (invariant 37).
func TestAPeerCannotFillThisSitesListByRevokingItsAgentAgainAndAgain(t *testing.T) {
	p := newPeerStand(t, false)
	start := p.now
	p.srv.Revs = revoke.NewWithClock(func() time.Time { return p.now })
	op := revoke.Entry{Subject: mirrorCloud, IssuedBefore: start.Unix(), Expires: start.Add(time.Hour).Unix(), Actor: "user://acme.example/op", Reason: "incident"}
	must(t, p.srv.Revs.Add(op))
	var es []revoke.PublicEntry
	for i := 0; i < 100; i++ {
		es = append(es, revoke.PublicEntry{Subject: mirrorSrc, IssuedBefore: start.Unix() - int64(i), Expires: start.Add(time.Hour).Unix()})
	}
	if passes := p.publishWith(t, start.Unix(), es...); len(passes) != 1 || len(passes[0].Mirrored) != 1 {
		t.Fatalf("one agent at a hundred moments was mirrored as %+v", passes)
	}
	last := start
	for i := 1; i <= 30; i++ {
		last = start.Add(time.Duration(i) * time.Second)
		p.at(last)
		p.publishWith(t, last.Unix(), revoke.PublicEntry{Subject: mirrorSrc, IssuedBefore: last.Unix(), Expires: last.Add(time.Hour).Unix()})
	}
	var mirrors, ops int
	for _, e := range p.srv.Revs.Active(last) {
		switch {
		case e.Subject == mirrorCloud && e.Actor == PeerActor(forgeIss):
			mirrors++
			if e.IssuedBefore != last.Unix() {
				t.Fatalf("the one mirror is not the latest: %+v", e)
			}
		case e.Actor == op.Actor:
			ops++
		}
	}
	if mirrors != 1 || ops != 1 {
		t.Fatalf("this site's list holds %d mirror(s) and %d operator revocation(s); want one of each", mirrors, ops)
	}
}

func TestAMirrorNeverTouchesAnAgentBoundToAnotherIssuer(t *testing.T) {
	p := newPeerStand(t, true)
	passes := p.publishWith(t, p.now.Unix(),
		// The cluster's service account, bound here to another issuer.
		revoke.PublicEntry{Subject: clusterSA, IssuedBefore: p.now.Unix(), Expires: p.now.Add(time.Hour).Unix()},
		// An agent enrolled here by key, named by its own id.
		revoke.PublicEntry{Subject: triage, IssuedBefore: p.now.Unix(), Expires: p.now.Add(time.Hour).Unix()},
		// A token the peer revoked: not mirrored, nothing records its lineage.
		revoke.PublicEntry{JTI: "forge-jti", Expires: p.now.Add(time.Hour).Unix()},
	)
	if len(passes) != 1 || len(passes[0].Mirrored) != 0 {
		t.Fatalf("a peer's list revoked an agent it is not bound to: %+v", passes)
	}
	for _, id := range []string{worker, triage} {
		if _, revoked := p.srv.Revs.RevokedAny("", []string{id}, p.now.Unix(), p.now); revoked {
			t.Fatalf("%s is revoked by a peer it is not bound to", id)
		}
	}
}

// This site's own agents never ask a peer's list: a carrier that stopped is a
// refusal of the peer's agents and nothing else.
func TestThisSitesOwnAgentsNeverWaitForAPeerList(t *testing.T) {
	p := newPeerStand(t, false)
	p.srv.PeerLists[forgeIss] = peerlist.New(forgeIss, p.listPath+".never")
	if w, _ := p.issue(t, p.triageAsks(t, "own-1")); w.Code != http.StatusOK {
		t.Fatalf("an agent enrolled by key waited for a peer's list: %d %s", w.Code, w.Body)
	}
	if w, _ := p.issue(t, ccReq{form: url.Values{
		"client_assertion_type": {ClientAssertionJWTBearer},
		"client_assertion":      {p.workloadToken(t, nil)},
	}, proof: p.proofForHTU(t, p.holder, "own-2", ourIss+"/v1/token")}); w.Code != http.StatusOK {
		t.Fatalf("an agent proved by its cluster waited for a peer's list: %d %s", w.Code, w.Body)
	}
}

// A mirror the full list refused is tried again on every pass, as of the
// moment it was first seen, and never as of the retry.
func TestAMirrorTheFullListRefusedIsRetriedAsOfItsMoment(t *testing.T) {
	p := newPeerStand(t, false)
	clock := p.now
	p.srv.Revs = revoke.NewWithClock(func() time.Time { return clock })
	for i := 0; i < revoke.MaxEntries; i++ {
		if err := p.srv.Revs.Add(revoke.Entry{JTI: "filler-" + string(rune('a'+i%26)) + time.Duration(i).String(), Expires: clock.Add(10 * time.Second).Unix(), Actor: "t", Reason: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	first := clock
	entry := revoke.PublicEntry{Subject: mirrorSrc, IssuedBefore: first.Unix(), Expires: first.Add(time.Hour).Unix()}
	passes := p.publishWith(t, first.Unix(), entry)
	if len(passes) != 1 || passes[0].Failed[mirrorCloud] == nil || len(p.srv.PendingMirrors()) != 1 {
		t.Fatalf("a mirror the full list refused is not pending: %+v", passes)
	}
	clock = first.Add(20 * time.Second)
	p.at(clock)
	passes = p.srv.ReadPeerLists()
	if len(passes) != 1 || len(passes[0].Mirrored) != 1 || len(p.srv.PendingMirrors()) != 0 {
		t.Fatalf("the pending mirror was not taken once the list had room: %+v", passes)
	}
	e, ok := p.srv.Revs.RevokedAny("", []string{mirrorCloud}, first.Unix(), clock)
	if !ok || e.IssuedBefore != first.Unix() {
		t.Fatalf("the retried mirror is not dated at its first sight: %+v %v", e, ok)
	}
}

func TestTheSignedListVerifiesWithThisSitesKeysAndCarriesThePublicList(t *testing.T) {
	s := newStand(t)
	s.srv.Revs = revoke.NewWithClock(func() time.Time { return s.now })
	must(t, s.srv.Revs.Add(revoke.Entry{JTI: "tok-1", Expires: s.now.Add(time.Hour).Unix(), Actor: "ops", Reason: "ticket INC-7, Alice's laptop"}))
	must(t, s.srv.Revs.Add(revoke.Entry{Subject: "agent://acme.example/agents/x", IssuedBefore: s.now.Unix(), Expires: s.now.Add(time.Hour).Unix(), Actor: "ops", Reason: "r"}))
	w := httptest.NewRecorder()
	s.srv.Routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/revocations.jws", nil))
	if w.Code != http.StatusOK || w.Header().Get("content-type") != RevocationListContentType {
		t.Fatalf("GET /v1/revocations.jws = %d %q", w.Code, w.Header().Get("content-type"))
	}
	body := w.Body.String()
	if strings.ContainsAny(body, "\r\n ") {
		t.Fatal("the signed list carries a byte outside the compact form")
	}
	snap, err := delegation.VerifyRevocationList(body, s.srv.Signer.Public(), ourIss, s.now)
	if err != nil {
		t.Fatalf("this site's signed list does not verify with its own key set: %v", err)
	}
	if snap.AsOf != s.now.Unix() || len(snap.Revocations) != 2 {
		t.Fatalf("the signed list is %+v", snap)
	}
	// Invariant 21: the same members as the public list, and nothing about who
	// revoked or why.
	parts := strings.Split(body, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if strings.Contains(string(raw), "Alice") || strings.Contains(string(raw), "actor") || strings.Contains(string(raw), "reason") {
		t.Fatalf("the signed list carries the audit half: %s", raw)
	}
}

// One list per second (agent-stack-go invariant 37): a change inside the
// second a list was signed waits for the next second, and the first list a
// process signs is dated after the second it started in.
func TestTwoDifferentListsAreNeverSignedForOneSecond(t *testing.T) {
	s := newStand(t)
	s.srv.Revs = revoke.NewWithClock(func() time.Time { return s.now })
	clock := s.now
	s.srv.Now = func() time.Time { return clock }
	s.srv.Started = clock
	get := func() delegation.Snapshot {
		t.Helper()
		w := httptest.NewRecorder()
		s.srv.Routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/revocations.jws", nil))
		snap, err := delegation.VerifyRevocationList(w.Body.String(), s.srv.Signer.Public(), ourIss, clock)
		if err != nil {
			t.Fatalf("%d %s: %v", w.Code, w.Body, err)
		}
		return snap
	}
	first := get()
	if first.AsOf != clock.Unix()+1 {
		t.Fatalf("the first list of a process started at %d is dated %d", clock.Unix(), first.AsOf)
	}
	clock = clock.Add(time.Second)
	must(t, s.srv.Revs.Add(revoke.Entry{JTI: "late", Expires: clock.Add(time.Hour).Unix(), Actor: "a", Reason: "r"}))
	if again := get(); again.AsOf != first.AsOf || len(again.Revocations) != 0 {
		t.Fatalf("a different list was signed for the second %d: %+v", first.AsOf, again)
	}
	clock = clock.Add(time.Second)
	if next := get(); next.AsOf != first.AsOf+1 || len(next.Revocations) != 1 {
		t.Fatalf("the change did not reach the next second's list: %+v", next)
	}
	// A clock that steps back signs nothing for a moment already signed.
	clock = clock.Add(-5 * time.Second)
	must(t, s.srv.Revs.Add(revoke.Entry{JTI: "later", Expires: clock.Add(time.Hour).Unix(), Actor: "a", Reason: "r"}))
	if back := get(); back.AsOf != first.AsOf+1 || len(back.Revocations) != 1 {
		t.Fatalf("a clock that stepped back signed another list: %+v", back)
	}
}

type unreadySigner struct{}

func (unreadySigner) Sign(func(string) []byte) (string, []byte, error) {
	return "", nil, signer.ErrNotCertified
}
func (unreadySigner) Public() delegation.Set { return delegation.Set{} }
func (unreadySigner) Ready() error           { return signer.ErrNotCertified }

func TestWithNoCertifiedKeyTheSignedListIsRefused(t *testing.T) {
	s := newStand(t)
	logs := captureLog(t)
	s.srv.Signer = unreadySigner{}
	w := httptest.NewRecorder()
	s.srv.Routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/revocations.jws", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(logs.String(), "no_certified_signing_key") {
		t.Fatalf("an unsigned list was answered: %d %s\n%s", w.Code, w.Body, logs)
	}
}

func TestAnEntryAVerifierCouldNotReadIsLeftOutOfTheSignedList(t *testing.T) {
	s := newStand(t)
	s.srv.Revs = revoke.NewWithClock(func() time.Time { return s.now })
	exp := s.now.Add(time.Hour).Unix()
	must(t, s.srv.Revs.Add(revoke.Entry{JTI: "bell\a", Expires: exp, Actor: "a", Reason: "r"}))
	must(t, s.srv.Revs.Add(revoke.Entry{Subject: "agent://acme.example/agents/nomoment", Expires: exp, Actor: "a", Reason: "r"}))
	must(t, s.srv.Revs.Add(revoke.Entry{JTI: "fine", Expires: exp, Actor: "a", Reason: "r"}))
	jws, err := s.srv.signList(s.now)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := delegation.VerifyRevocationList(jws, s.srv.Signer.Public(), ourIss, s.now)
	if err != nil {
		t.Fatalf("one unreadable entry made the whole list unreadable: %v", err)
	}
	if len(snap.Revocations) != 1 || snap.Revocations[0].JTI != "fine" {
		t.Fatalf("the signed list is %+v", snap.Revocations)
	}
}

func TestAListTooLargeForAPeerIsRefusedNotCut(t *testing.T) {
	s := newStand(t)
	logs := captureLog(t)
	s.srv.Revs = revoke.NewWithClock(func() time.Time { return s.now })
	long := strings.Repeat("x", 600)
	for i := 0; i < revoke.MaxEntries; i++ {
		must(t, s.srv.Revs.Add(revoke.Entry{JTI: long + time.Duration(i).String(), Expires: s.now.Add(time.Hour).Unix(), Actor: "a", Reason: "r"}))
	}
	w := httptest.NewRecorder()
	s.srv.Routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/revocations.jws", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(logs.String(), "revocation_list_too_large") {
		t.Fatalf("a list no peer may read was served: %d (%d bytes)", w.Code, w.Body.Len())
	}
	// Within that second the refusal is given again without signing the whole
	// list once per unauthenticated request.
	counted := &countingSigner{Signer: s.srv.Signer}
	s.srv.Signer = counted
	for i := 0; i < 5; i++ {
		w = httptest.NewRecorder()
		s.srv.Routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/revocations.jws", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	if counted.n != 0 {
		t.Fatalf("a list too large to serve was signed %d more time(s) in the second it was refused", counted.n)
	}
}

// countingSigner counts the signatures made through it.
type countingSigner struct {
	signer.Signer
	n int
}

func (c *countingSigner) Sign(build func(kid string) []byte) (string, []byte, error) {
	c.n++
	return c.Signer.Sign(build)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The peer's list names the peer's agents in the peer's name space, so it is
// asked about the name the peer gave its agent and never this site's id for
// it: a peer revoking one of its own agents that happens to carry the name
// this site uses for another stops nobody here (invariant 36).
func TestAPeerRevocationOfANameThisSiteUsesForAnotherAgentStopsNobodyHere(t *testing.T) {
	p := newPeerStand(t, false)
	p.publish(t, p.now.Unix(), revoke.PublicEntry{Subject: mirrorCloud, IssuedBefore: p.now.Unix(), Expires: p.now.Add(time.Hour).Unix()})
	tok := p.peerToken(t, "collide-1", map[string]any{"sub": mirrorSrc, "client_id": mirrorSrc}, nil)
	if w, _ := p.present(t, tok, p.holder, "collide-1"); w.Code != http.StatusOK {
		t.Fatalf("the peer's revocation of its own %s stopped the agent bound here to %s: %d %s\n%s", mirrorCloud, mirrorSrc, w.Code, w.Body, p.logs)
	}
}

// A mirror's list and store are one step against a compaction (invariant 17):
// while a compaction holds the store's lock, a pass waits for it.
func TestAMirrorWaitsForACompactionInFlight(t *testing.T) {
	p := newPeerStand(t, false)
	p.writeList(t, signPeerList(t, p.forge, forgeKid, forgeIss, p.now.Unix(),
		[]revoke.PublicEntry{{Subject: mirrorSrc, IssuedBefore: p.now.Unix(), Expires: p.now.Add(time.Hour).Unix()}}))
	p.srv.storeMu.Lock()
	done := make(chan []PeerListPass, 1)
	go func() { done <- p.srv.ReadPeerLists() }()
	select {
	case got := <-done:
		p.srv.storeMu.Unlock()
		t.Fatalf("a mirror was written while a compaction held the store's lock: %+v", got)
	case <-time.After(200 * time.Millisecond):
	}
	p.srv.storeMu.Unlock()
	if got := <-done; len(got) != 1 || len(got[0].Mirrored) != 1 {
		t.Fatalf("the pass did not mirror once the lock was free: %+v", got)
	}
}

// A mirror still pending once every token it could match has expired is given
// up: nothing it would revoke is still valid.
func TestAPendingMirrorOlderThanTheLongestTokenIsGivenUp(t *testing.T) {
	p := newPeerStand(t, false)
	p.srv.mirrors.pending = map[string]pendingMirror{mirrorCloud: {iss: forgeIss, at: p.now.Add(-config.MaxTTL - time.Second)}}
	passes := p.publishWith(t, p.now.Unix())
	for _, pass := range passes {
		if len(pass.Mirrored) != 0 {
			t.Fatalf("a mirror older than every token it could match was written: %+v", pass)
		}
	}
	if got := p.srv.PendingMirrors(); len(got) != 0 {
		t.Fatalf("the expired mirror is still pending: %v", got)
	}
}

// A peer's revocation mirrored here is a line of the audit journal, written in
// the same step as the list and the store (invariant 39), naming the peer as
// its actor; a journal that refuses it leaves the mirror in force and the pass
// says so.
func TestAPeerMirrorIsInTheAuditJournal(t *testing.T) {
	p := newPeerStand(t, false)
	p.srv.Store = &recordingStore{}
	path := withJournal(t, p.srv)
	seen := p.now.Add(3 * time.Second)
	p.at(seen)
	entry := revoke.PublicEntry{Subject: mirrorSrc, IssuedBefore: seen.Unix() - 2, Expires: seen.Add(time.Hour).Unix()}
	if passes := p.publishWith(t, seen.Unix(), entry); len(passes) != 1 || len(passes[0].Mirrored) != 1 || passes[0].AuditErr != nil {
		t.Fatalf("control: the mirror was not made: %+v", passes)
	}
	r := onlyRecord(t, path)
	if r.Action != audit.ActionPeerRevoked || r.Outcome != audit.Applied || r.Subject != mirrorCloud ||
		r.Actor != PeerActor(forgeIss) || r.Reason != PeerReason || r.Key != "" ||
		r.IssuedBefore != seen.Unix() || r.Expires != seen.Add(config.MaxTTL).Unix() || !r.Durable {
		t.Fatalf("the mirror is recorded as %+v", r)
	}

	q := newPeerStand(t, false)
	q.srv.Audit = &fakeJournal{}
	q.at(seen)
	passes := q.publishWith(t, seen.Unix(), entry)
	if len(passes) != 1 || len(passes[0].Mirrored) != 1 || passes[0].AuditErr == nil {
		t.Fatalf("a mirror the journal refused is reported as %+v", passes)
	}
	if _, revoked := q.srv.Revs.RevokedAny("", []string{mirrorCloud}, seen.Unix(), seen); !revoked {
		t.Fatal("a mirror the journal refused is not in force")
	}
}
