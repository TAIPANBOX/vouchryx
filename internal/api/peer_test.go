package api

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	"github.com/TAIPANBOX/vouchryx/internal/agents"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/peerlist"
	"github.com/TAIPANBOX/vouchryx/internal/xaa"
)

// A peer site (CLAUDE.md invariant 34): another vouchryx, whose agent presents
// the agent token its own site issued it, minted for THIS service, as an RFC
// 7523 client assertion beside a DPoP proof, and gets this site's own
// five-minute agent token in exchange. The cloud doors keep one issuer; the
// trust between sites lives here.

const (
	forgeIss    = "https://vouchryx.forge.example"
	forgeKid    = "forge-key-1"
	forgeEdge   = "agent://forge.example/agents/edge"
	mirrorSrc   = "agent://forge.example/agents/mirror-src" // the peer's name for an agent
	mirrorCloud = "agent://acme.example/agents/mirror"      // this site's name for the same agent
	strayAgent  = "agent://forge.example/agents/never-enrolled"
)

type peerStand struct {
	*agentStand
	forge  *ecdsa.PrivateKey
	events string
	logs   *strings.Builder
	// listPath is the file the forge's signed revocation list is written to.
	listPath string
}

func newPeerStand(t *testing.T, wall bool) *peerStand {
	t.Helper()
	var a *agentStand
	if wall {
		a = wallAgentStand(t)
	} else {
		a = newAgentStand(t)
	}
	reg, err := agents.ParseRegistry(strings.Join([]string{
		triage + "|agents|default|" + digest(triageKey),
		worker + "|agents|default|workload:" + clusterIss + "#" + clusterSA,
		forgeEdge + "|edge|forge|workload:" + forgeIss + "#" + forgeEdge,
		mirrorCloud + "|edge|forge|workload:" + forgeIss + "#" + mirrorSrc,
	}, "\n"))
	if err != nil {
		t.Fatalf("the test registry did not parse: %v", err)
	}
	a.srv.Cfg.Agents = reg
	forge := key(t)
	a.srv.Cfg.Workloads = append(a.srv.Cfg.Workloads, config.Issuer{
		Iss: forgeIss, Audience: ourIss, Peer: true,
		Keys: delegation.Set{Keys: []delegation.JWK{delegation.FromPublic(&forge.PublicKey, forgeKid)}},
	})
	a.srv.PeerReplay = xaa.NewReplayCache()
	events := filepath.Join(t.TempDir(), "events.ndjson")
	ew, err := event.NewWriter(events)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ew.Close() })
	a.srv.Events = ew
	p := &peerStand{agentStand: a, forge: forge, events: events, logs: captureLog(t)}
	// Every peer is asked its signed revocation list (invariant 36): the stand
	// holds a fresh, empty one, signed by the forge as of the stand's moment.
	p.listPath = filepath.Join(t.TempDir(), "forge.revocations.jws")
	a.srv.PeerLists = map[string]*peerlist.List{forgeIss: peerlist.New(forgeIss, p.listPath)}
	p.publish(t, p.now.Unix())
	return p
}

// peerToken is what the forge vouchryx issued its agent: invariant 24's shape,
// addressed to this service, bound to the stand's holder key. `over` replaces
// or (with nil) removes claims, `hdr` header members.
func (p *peerStand) peerToken(t *testing.T, jti string, over, hdr map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": "ES256", "kid": forgeKid, "typ": "at+jwt"}
	for k, v := range hdr {
		if v == nil {
			delete(header, k)
			continue
		}
		header[k] = v
	}
	claims := map[string]any{
		"iss": forgeIss, "sub": forgeEdge, "client_id": forgeEdge, "aud": ourIss,
		"iat": p.now.Unix(), "exp": p.now.Add(5 * time.Minute).Unix(), "jti": jti,
		"cnf": map[string]any{"jkt": thumb(t, p.holder)}, "unit": "edge", "org": "forge", "auth_src": "enrolment-key",
	}
	for k, v := range over {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	signing := enc(h) + "." + enc(c)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, p.forge, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + enc(append(pad32(r), pad32(s)...))
}

// present sends an assertion with a proof signed by k.
func (p *peerStand) present(t *testing.T, assertion string, k *ecdsa.PrivateKey, proofJTI string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	return p.issue(t, ccReq{proof: p.proofForHTU(t, k, proofJTI, ourIss+"/v1/token"), form: url.Values{
		"client_assertion_type": {ClientAssertionJWTBearer},
		"client_assertion":      {assertion},
		"resource":              {gatewayAud},
	}})
}

func (p *peerStand) record(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(p.events)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestAPeerSitesAgentTokenGetsItsBoundAgentACloudToken(t *testing.T) {
	p := newPeerStand(t, false)
	w, body := p.present(t, p.peerToken(t, "forge-jti-1", nil, nil), p.holder, "pp-1")
	if w.Code != http.StatusOK {
		t.Fatalf("the peer's agent was refused: %d %s\nlog: %s", w.Code, w.Body, p.logs)
	}
	tok := mustToken(t, body)
	if _, err := delegation.VerifyToken(tok, p.srv.Cfg.PublicSet()); err != nil {
		t.Fatalf("the cloud token does not verify with this site's own set: %v", err)
	}
	h, c := jwsParts(t, tok)
	if h["typ"] != "at+jwt" {
		t.Fatalf("header = %v", h)
	}
	want := map[string]any{
		"iss": ourIss, "sub": forgeEdge, "client_id": forgeEdge, "aud": gatewayAud,
		"unit": "edge", "org": "forge", "auth_src": "workload:" + forgeIss,
		"exp": float64(p.now.Add(5 * time.Minute).Unix()),
	}
	for k, v := range want {
		if c[k] != v {
			t.Errorf("claim %s = %v, want %v", k, c[k], v)
		}
	}
	if confirmationKey(c) != thumb(t, p.holder) {
		t.Errorf("cnf.jkt = %v, want the key that signed the proof and that the peer bound its token to", c["cnf"])
	}
	if c["jti"] == "forge-jti-1" {
		t.Error("the cloud token reuses the peer token's jti; it is a token of its own")
	}
	rec := p.record(t)
	for _, s := range []string{`"delegation_issued"`, `"agent_id":"` + forgeEdge + `"`,
		`"auth_src":"workload:` + forgeIss + `"`, `"assertion_jti":"forge-jti-1"`} {
		if !strings.Contains(rec, s) {
			t.Errorf("the record lacks %s:\n%s", s, rec)
		}
	}
}

func TestAPeerAssertionPresentedWithAnotherKeyIsRefused(t *testing.T) {
	p := newPeerStand(t, false)
	thief := key(t)
	stolen := p.peerToken(t, "forge-jti-stolen", nil, nil)
	w, body := p.present(t, stolen, thief, "thief-1")
	if w.Code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["access_token"] != nil {
		t.Fatalf("a lifted peer token presented with the thief's key: %d %v", w.Code, body)
	}
	if !strings.Contains(p.logs.String(), "peer_assertion_key_mismatch") {
		t.Fatalf("the operator's log does not say why: %s", p.logs)
	}
	rec := p.record(t)
	if !strings.Contains(rec, `"delegation_denied"`) || !strings.Contains(rec, `"agent_id":"`+forgeEdge+`"`) ||
		!strings.Contains(rec, `"presented":"`+thumb(t, thief)+`"`) {
		t.Fatalf("the refusal is not filed under the agent whose token was lifted, with the thief's key: %s", rec)
	}
	// The thief did not spend the jti: only the key the token is bound to can.
	if w, _ := p.present(t, stolen, p.holder, "holder-1"); w.Code != http.StatusOK {
		t.Fatalf("the holder's own token was burned by a presenter without its key: %d %s", w.Code, w.Body)
	}
}

func TestAReplayedPeerAssertionIsRefused(t *testing.T) {
	p := newPeerStand(t, false)
	once := p.peerToken(t, "forge-jti-once", nil, nil)
	if w, _ := p.present(t, once, p.holder, "rp-1"); w.Code != http.StatusOK {
		t.Fatalf("control: the first presentation answered %d", w.Code)
	}
	w, body := p.present(t, once, p.holder, "rp-2")
	if w.Code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["access_token"] != nil {
		t.Fatalf("the same peer assertion, a fresh proof: %d %v", w.Code, body)
	}
	if !strings.Contains(p.logs.String(), "peer_assertion_replayed") {
		t.Fatalf("the operator's log does not say why: %s", p.logs)
	}
	// A jti is unique per issuer (RFC 7519 4.1.7), so it is spent per peer, not
	// per agent: the same jti on a token for another agent of the same peer is
	// the same jti.
	again := p.peerToken(t, "forge-jti-once", map[string]any{"sub": mirrorSrc, "client_id": mirrorSrc}, nil)
	if w, _ := p.present(t, again, p.holder, "rp-2b"); w.Code != http.StatusBadRequest {
		t.Fatalf("a spent jti on a token for another agent of the same peer answered %d", w.Code)
	}
	// One jti once, per peer: a fresh token from the same peer still works.
	if w, _ := p.present(t, p.peerToken(t, "forge-jti-next", nil, nil), p.holder, "rp-3"); w.Code != http.StatusOK {
		t.Fatalf("a fresh peer token after a replay answered %d", w.Code)
	}
}

func TestAPeerAssertionThatIsNotABoundShortLivedAgentTokenIsRefusedAtTheDoor(t *testing.T) {
	p := newPeerStand(t, false)
	if w, _ := p.present(t, p.peerToken(t, "door-ctl", nil, nil), p.holder, "door-ctl"); w.Code != http.StatusOK {
		t.Fatalf("control: the honest peer token answered %d", w.Code)
	}
	honest := p.forge
	p.forge = key(t) // sign the next one with a key the line does not hold, under the peer's kid
	forged := p.peerToken(t, "door-forged", nil, nil)
	p.forge = honest
	for name, as := range map[string]string{
		"typ JWT":                  p.peerToken(t, "door-1", nil, map[string]any{"typ": "JWT"}),
		"living six minutes":       p.peerToken(t, "door-2", map[string]any{"exp": p.now.Add(6 * time.Minute).Unix()}, nil),
		"no cnf":                   p.peerToken(t, "door-3", map[string]any{"cnf": nil}, nil),
		"no jti":                   p.peerToken(t, "", nil, nil),
		"expired":                  p.peerToken(t, "door-5", map[string]any{"iat": p.now.Add(-10 * time.Minute).Unix(), "exp": p.now.Add(-5 * time.Minute).Unix()}, nil),
		"minted for its gateway":   p.peerToken(t, "door-6", map[string]any{"aud": "https://gateway.forge.example"}, nil),
		"signed by a foreign key":  forged,
		"from an unconfigured iss": p.peerToken(t, "door-8", map[string]any{"iss": "https://vouchryx.evil.example"}, nil),
	} {
		w, body := p.present(t, as, p.holder, "door-p-"+name)
		if w.Code != http.StatusUnauthorized || body["error"] != "invalid_client" || body["access_token"] != nil {
			t.Errorf("%s: %d %v", name, w.Code, body)
		}
	}
}

func TestAPeerTokenNamesOnlyAnAgentBoundToThatPeer(t *testing.T) {
	p := newPeerStand(t, false)
	if w, _ := p.present(t, p.peerToken(t, "bind-ctl", nil, nil), p.holder, "bind-ctl"); w.Code != http.StatusOK {
		t.Fatalf("control: the bound agent answered %d", w.Code)
	}
	for name, sub := range map[string]string{
		// Enrolled here by key: a peer site never vouches for it.
		"an agent enrolled here by key": triage,
		// Bound to the cluster, not to the peer.
		"an agent bound to another issuer": worker,
		"another issuer's workload name":   clusterSA,
		"an agent nobody enrolled":         strayAgent,
		// This site's name for an agent the peer calls by another name.
		"this site's id of a bound agent": mirrorCloud,
	} {
		// The jti is a usable one, so a refusal is the binding's and not the
		// jti rule's.
		w, body := p.present(t, p.peerToken(t, "bind-"+strings.ReplaceAll(name, " ", "-"), map[string]any{"sub": sub, "client_id": sub}, nil), p.holder, "bind-p-"+name)
		if w.Code != http.StatusUnauthorized || body["error"] != "invalid_client" || body["access_token"] != nil {
			t.Errorf("%s: %d %v", name, w.Code, body)
		}
	}
	// The peer's own name for the mirror agent maps to this site's id.
	w, body := p.present(t, p.peerToken(t, "bind-mirror", map[string]any{"sub": mirrorSrc, "client_id": mirrorSrc}, nil), p.holder, "bind-mirror")
	if w.Code != http.StatusOK {
		t.Fatalf("the agent bound under the peer's name was refused: %d %s", w.Code, w.Body)
	}
	if _, c := jwsParts(t, mustToken(t, body)); c["sub"] != mirrorCloud {
		t.Fatalf("sub = %v, want this site's id for the agent", c["sub"])
	}
}

func TestABanInTheCloudStopsThePeerExchange(t *testing.T) {
	p := newPeerStand(t, true)
	if w, _ := p.present(t, p.peerToken(t, "ban-ctl", nil, nil), p.holder, "ban-ctl"); w.Code != http.StatusOK {
		t.Fatalf("control: before the ban the peer's agent answered %d", w.Code)
	}
	if w := p.ban(t, forgeEdge); w.Code != http.StatusOK {
		t.Fatalf("ban: %d %s", w.Code, w.Body)
	}
	w, body := p.present(t, p.peerToken(t, "ban-1", nil, nil), p.holder, "ban-1")
	if w.Code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["access_token"] != nil {
		t.Fatalf("a banned peer agent: %d %v", w.Code, body)
	}
	// A ban that names the agent by the PEER's name stops it too, though this
	// site files it under another id: a ban names a party wherever it stands.
	mirror := func(jti string) int {
		w, _ := p.present(t, p.peerToken(t, jti, map[string]any{"sub": mirrorSrc, "client_id": mirrorSrc}, nil), p.holder, jti)
		return w.Code
	}
	if got := mirror("ban-m-ctl"); got != http.StatusOK {
		t.Fatalf("control: the mirror agent answered %d before its ban", got)
	}
	if w := p.ban(t, mirrorSrc); w.Code != http.StatusOK {
		t.Fatalf("ban: %d %s", w.Code, w.Body)
	}
	if got := mirror("ban-m-1"); got != http.StatusBadRequest {
		t.Fatalf("a ban on the peer's name for the agent did not stop it: %d", got)
	}
	if !strings.Contains(p.logs.String(), "agent_banned") {
		t.Fatalf("the operator's log does not say why: %s", p.logs)
	}
}

func TestAnOrdinaryWorkloadTokenIsStillUnboundAndReusable(t *testing.T) {
	p := newPeerStand(t, false)
	tok := p.workloadToken(t, nil) // no typ, no cnf, no jti, ten minutes
	for i, jti := range []string{"ord-1", "ord-2"} {
		w, _ := p.issue(t, ccReq{proof: p.proof(t, jti), form: url.Values{
			"client_assertion_type": {ClientAssertionJWTBearer}, "client_assertion": {tok}}})
		if w.Code != http.StatusOK {
			t.Fatalf("presentation %d of a kubelet token: %d %s", i+1, w.Code, w.Body)
		}
	}
	// Presented with another key too: an ordinary workload token is not bound.
	other := key(t)
	w, _ := p.issue(t, ccReq{proof: p.proofForHTU(t, other, "ord-3", ourIss+"/v1/token"), form: url.Values{
		"client_assertion_type": {ClientAssertionJWTBearer}, "client_assertion": {tok}}})
	if w.Code != http.StatusOK {
		t.Fatalf("a kubelet token with another proof key: %d %s", w.Code, w.Body)
	}
}

func TestWithNoPeerReplayCacheAPeerAssertionIsRefused(t *testing.T) {
	p := newPeerStand(t, false)
	p.srv.PeerReplay = nil
	w, body := p.present(t, p.peerToken(t, "nocache-1", nil, nil), p.holder, "nocache-1")
	if w.Code != http.StatusInternalServerError || body["error"] != "server_error" || body["access_token"] != nil {
		t.Fatalf("a peer assertion with no replay cache to spend its jti in: %d %v", w.Code, body)
	}
	if !strings.Contains(p.logs.String(), "no_peer_replay_cache") {
		t.Fatalf("the operator's log does not say why: %s", p.logs)
	}
	if w, _ := p.issue(t, ccReq{proof: p.proof(t, "nocache-2"), form: url.Values{
		"client_assertion_type": {ClientAssertionJWTBearer}, "client_assertion": {p.workloadToken(t, nil)}}}); w.Code != http.StatusOK {
		t.Fatalf("control: an ordinary workload token needs no cache and answered %d", w.Code)
	}
}

// A refusal after the key matched spends nothing: the jti is spent last, just
// before signing, so an honest agent that asked for the wrong audience (or met
// a moment with no certified key) can ask again with the same token, and a
// retry is never filed as a replay.
func TestARefusedPeerExchangeDoesNotSpendTheToken(t *testing.T) {
	p := newPeerStand(t, false)
	tok := p.peerToken(t, "forge-jti-retry", nil, nil)
	w, body := p.issue(t, ccReq{proof: p.proofForHTU(t, p.holder, "retry-1", ourIss+"/v1/token"), form: url.Values{
		"client_assertion_type": {ClientAssertionJWTBearer}, "client_assertion": {tok}, "resource": {"https://evil.example"}}})
	if w.Code != http.StatusBadRequest || body["error"] != "invalid_target" {
		t.Fatalf("control: an audience off the list answered %d %v", w.Code, body)
	}
	if w, _ := p.present(t, tok, p.holder, "retry-2"); w.Code != http.StatusOK {
		t.Fatalf("the same token after a refused audience answered %d: %s\nlog: %s", w.Code, w.Body, p.logs)
	}
	if w, _ := p.present(t, tok, p.holder, "retry-3"); w.Code != http.StatusBadRequest {
		t.Fatalf("control: once issued, the token is spent, and it answered %d", w.Code)
	}
}

// One request reads the clock once: a token checked as unexpired at one
// instant and remembered at a later one would be pruned from the replay cache
// the moment it was remembered, and could be presented again.
func TestAPeerTokenIsJudgedAndRememberedAtOneInstant(t *testing.T) {
	p := newPeerStand(t, false)
	p.srv.Events = nil
	base := p.now
	ticks := int64(0)
	p.srv.Now = func() time.Time { ticks++; return base.Add(time.Duration(ticks-1) * time.Second) }
	// Each read of the clock moves it a second; the token ends three reads in.
	tok := p.peerToken(t, "forge-jti-edge", map[string]any{"iat": base.Unix(), "exp": base.Add(3 * time.Second).Unix()}, nil)
	if w, _ := p.present(t, tok, p.holder, "edge-1"); w.Code != http.StatusOK {
		t.Fatalf("control: the first presentation answered %d: %s\nlog: %s", w.Code, w.Body, p.logs)
	}
	if w, body := p.present(t, tok, p.holder, "edge-2"); w.Code == http.StatusOK {
		t.Fatalf("the same token was issued twice across the clock's edge: %v", body)
	}
}

// One peer at its own bound is refused alone (invariant 34): the cache is
// shared, the bound is not. The refusal says so in the log under a reason of
// its own, apart from the one for the whole cache being full.
func TestAPeerAtItsOwnBoundIsRefusedAndSaysSo(t *testing.T) {
	p := newPeerStand(t, false)
	p.srv.PeerReplay = xaa.NewReplayCacheBounded(2, 100)
	for i, jti := range []string{"bound-1", "bound-2"} {
		if w, _ := p.present(t, p.peerToken(t, jti, nil, nil), p.holder, "bd-"+jti); w.Code != http.StatusOK {
			t.Fatalf("control: token %d of 2 answered %d: %s", i+1, w.Code, w.Body)
		}
	}
	w, body := p.present(t, p.peerToken(t, "bound-3", nil, nil), p.holder, "bd-3")
	if w.Code != http.StatusBadRequest || body["error"] != "invalid_grant" || body["access_token"] != nil {
		t.Fatalf("a peer past its own bound: %d %v", w.Code, body)
	}
	log := p.logs.String()
	if !strings.Contains(log, "peer_replay_issuer_full") || strings.Contains(log, "peer_replay_cache_full") {
		t.Fatalf("the operator's log does not name the per-peer bound alone: %s", log)
	}
	if strings.Contains(w.Body.String(), "peer_replay") {
		t.Fatalf("the refusal told the caller which check failed: %s", w.Body)
	}
}

// Another peer at ITS bound does not refuse this one.
func TestANoisyPeerDoesNotRefuseAnotherPeer(t *testing.T) {
	p := newPeerStand(t, false)
	p.srv.PeerReplay = xaa.NewReplayCacheBounded(2, 100)
	for _, jti := range []string{"lab-1", "lab-2"} {
		if err := p.srv.PeerReplay.CheckAndRemember("https://vouchryx.lab.example", jti, p.now.Add(5*time.Minute), p.now); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.srv.PeerReplay.CheckAndRemember("https://vouchryx.lab.example", "lab-3", p.now.Add(5*time.Minute), p.now); err == nil {
		t.Fatal("control: the lab peer is not at its bound")
	}
	if w, _ := p.present(t, p.peerToken(t, "forge-quiet-1", nil, nil), p.holder, "nq-1"); w.Code != http.StatusOK {
		t.Fatalf("a quiet peer was refused for another peer's flood: %d %s\nlog: %s", w.Code, w.Body, p.logs)
	}
}

// The whole cache full still fails closed, and says that instead.
func TestAFullPeerCacheStillRefusesEveryPeerUnderItsOwnReason(t *testing.T) {
	p := newPeerStand(t, false)
	p.srv.PeerReplay = xaa.NewReplayCacheBounded(5, 2)
	for _, jti := range []string{"lab-1", "lab-2"} {
		if err := p.srv.PeerReplay.CheckAndRemember("https://vouchryx.lab.example", jti, p.now.Add(5*time.Minute), p.now); err != nil {
			t.Fatal(err)
		}
	}
	w, body := p.present(t, p.peerToken(t, "forge-full-1", nil, nil), p.holder, "fc-1")
	if w.Code != http.StatusBadRequest || body["access_token"] != nil {
		t.Fatalf("a peer when the whole cache is full: %d %v", w.Code, body)
	}
	log := p.logs.String()
	if !strings.Contains(log, "peer_replay_cache_full") || strings.Contains(log, "peer_replay_issuer_full") {
		t.Fatalf("the operator's log does not name the whole-cache bound alone: %s", log)
	}
}

// A peer token is spent only once a token exists: a signing that failed (no
// certified key, the publish-ahead after a keyryx-mode restart) leaves the
// holder its five-minute token (invariant 34).
func TestASigningThatFailedDoesNotSpendThePeerToken(t *testing.T) {
	p := newPeerStand(t, false)
	tok := p.peerToken(t, "forge-jti-sign", nil, nil)
	real := p.srv.Signer
	p.srv.Signer = unreadySigner{}
	if w, _ := p.present(t, tok, p.holder, "pp-s1"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("with no certified key: %d, want 503", w.Code)
	}
	p.srv.Signer = real
	if w, body := p.present(t, tok, p.holder, "pp-s2"); w.Code != http.StatusOK {
		t.Fatalf("the same peer token once a key is certified: %d %s\nlog: %s", w.Code, body, p.logs)
	}
}
