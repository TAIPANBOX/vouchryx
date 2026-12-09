package agents

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
)

// A PEER issuer (CLAUDE.md invariant 34) is another site's vouchryx: what it
// presents here is the agent token it issued its own agent, minted for this
// service's audience. Unlike a kubelet's token, that one is short-lived, bound
// to a key, and carries a jti, so a peer line asks all three of it; an
// ordinary workload line asks none of them, exactly as before.

const (
	forgeIss   = "https://vouchryx.forge.example"
	forgeAgent = "agent://forge.example/agents/edge"
	holderJKT  = "kH0lderThumbprint0123456789abcdefghijklmnopq"
)

type peerSite struct {
	key *ecdsa.PrivateKey
	kid string
}

func newPeerSite(t *testing.T) *peerSite {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &peerSite{key: k, kid: "forge-key-1"}
}

// token mints the agent token a peer vouchryx issues its own agent (the shape
// invariant 24 fixes), addressed to this service. `over` replaces or, with
// nil, removes claims; `hdr` does the same to header members.
func (p *peerSite) token(t *testing.T, now time.Time, over, hdr map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": "ES256", "kid": p.kid, "typ": "at+jwt"}
	for k, v := range hdr {
		if v == nil {
			delete(header, k)
			continue
		}
		header[k] = v
	}
	claims := map[string]any{
		"iss": forgeIss, "sub": forgeAgent, "client_id": forgeAgent, "aud": k8sAud,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "peer-jti-1",
		"cnf": map[string]any{"jkt": holderJKT}, "unit": "edge", "org": "forge", "auth_src": "enrolment-key",
	}
	for k, v := range over {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	return signES256(t, p.key, header, claims)
}

func signES256(t *testing.T, k *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	signing := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(append(pad32(r), pad32(s)...))
}

func pad32(n *big.Int) []byte {
	out := make([]byte, 32)
	b := n.Bytes()
	copy(out[32-len(b):], b)
	return out
}

// find answers for the peer site, marked as a peer when peer is true and as an
// ordinary workload issuer otherwise: the same key set and audience either way,
// so a difference in the answer is a difference the marker made.
func (p *peerSite) find(peer bool) FindIssuerFunc {
	return func(iss string) (WorkloadIssuer, bool) {
		if iss != forgeIss {
			return WorkloadIssuer{}, false
		}
		return WorkloadIssuer{
			Keys:     delegation.Set{Keys: []delegation.JWK{delegation.FromPublic(&p.key.PublicKey, p.kid)}},
			Audience: k8sAud,
			Peer:     peer,
		}, true
	}
}

func TestAPeerAgentTokenIsAcceptedAsABoundAssertion(t *testing.T) {
	p := newPeerSite(t)
	w, err := VerifyWorkloadAssertion(p.token(t, at, nil, nil), p.find(true), at)
	if err != nil {
		t.Fatalf("a peer's agent token minted for this audience was refused: %v", err)
	}
	if w.Issuer != forgeIss || w.Subject != forgeAgent {
		t.Fatalf("identity = %s#%s", w.Issuer, w.Subject)
	}
	// The longest jti allowed, 256 bytes, still passes.
	if _, err := VerifyWorkloadAssertion(p.token(t, at, map[string]any{"jti": strings.Repeat("j", 256)}, nil), p.find(true), at); err != nil {
		t.Fatalf("a 256-byte jti was refused: %v", err)
	}
	if !w.Peer || w.JKT != holderJKT || w.JTI != "peer-jti-1" || !w.Expires.Equal(at.Add(5*time.Minute)) {
		t.Fatalf("the peer half of the answer = peer %v jkt %q jti %q expires %v", w.Peer, w.JKT, w.JTI, w.Expires)
	}
}

func TestAPeerAssertionThatIsNotABoundShortLivedAgentTokenIsRefused(t *testing.T) {
	p := newPeerSite(t)
	if _, err := VerifyWorkloadAssertion(p.token(t, at, nil, nil), p.find(true), at); err != nil {
		t.Fatalf("control: the honest peer token was refused: %v", err)
	}
	for name, c := range map[string]struct {
		over, hdr map[string]any
		want      error
	}{
		// Every case below is ACCEPTED by an ordinary workload line (the next
		// test), so a refusal here is the peer rule's and nothing else's.
		"typ JWT, a token that is not an agent token": {hdr: map[string]any{"typ": "JWT"}, want: ErrPeerNotAnAgentToken},
		"no typ":                         {hdr: map[string]any{"typ": nil}, want: ErrPeerNotAnAgentToken},
		"typ in another case":            {hdr: map[string]any{"typ": "AT+JWT"}, want: ErrPeerNotAnAgentToken},
		"a delegation token's typ":       {hdr: map[string]any{"typ": "oauth-id-jag+jwt"}, want: ErrPeerNotAnAgentToken},
		"living one second past 5 min":   {over: map[string]any{"exp": at.Add(5*time.Minute + time.Second).Unix()}, want: ErrPeerTooLongLived},
		"living half an hour":            {over: map[string]any{"exp": at.Add(30 * time.Minute).Unix()}, want: ErrPeerTooLongLived},
		"no cnf":                         {over: map[string]any{"cnf": nil}, want: ErrPeerUnbound},
		"cnf without jkt":                {over: map[string]any{"cnf": map[string]any{"jwk": "x"}}, want: ErrPeerUnbound},
		"an empty cnf.jkt":               {over: map[string]any{"cnf": map[string]any{"jkt": ""}}, want: ErrPeerUnbound},
		"a cnf.jkt that is not a string": {over: map[string]any{"cnf": map[string]any{"jkt": 7}}, want: ErrPeerUnbound},
		"a cnf that is a string":         {over: map[string]any{"cnf": holderJKT}, want: ErrPeerUnbound},
		"no jti":                         {over: map[string]any{"jti": nil}, want: ErrPeerNoJTI},
		"an empty jti":                   {over: map[string]any{"jti": ""}, want: ErrPeerNoJTI},
		"a jti that is not a string":     {over: map[string]any{"jti": 12}, want: ErrPeerNoJTI},
		"a jti of 257 bytes":             {over: map[string]any{"jti": strings.Repeat("j", 257)}, want: ErrPeerNoJTI},
		"a jti with a line break":        {over: map[string]any{"jti": "a\nvouchryx: forged log line"}, want: ErrPeerNoJTI},
		"a jti with a space":             {over: map[string]any{"jti": "a b"}, want: ErrPeerNoJTI},
		"a client_id naming another":     {over: map[string]any{"client_id": "agent://forge.example/agents/other"}, want: ErrPeerNotAnAgentToken},
		"no client_id":                   {over: map[string]any{"client_id": nil}, want: ErrPeerNotAnAgentToken},
		"an act chain, a delegation":     {over: map[string]any{"act": map[string]any{"sub": "agent://forge.example/agents/x"}}, want: ErrPeerNotAnAgentToken},
	} {
		_, err := VerifyWorkloadAssertion(p.token(t, at, c.over, c.hdr), p.find(true), at)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", name, err, c.want)
		}
	}
	// And the ordinary refusals still hold on a peer line.
	other := newPeerSite(t)
	for name, tok := range map[string]string{
		"signed by another key with the peer's kid": other.token(t, at, nil, nil),
		"minted for another audience":               p.token(t, at, map[string]any{"aud": "https://gateway.forge.example"}, nil),
		"expired":                                   p.token(t, at.Add(-6*time.Minute), nil, nil),
		"iat far in the future":                     p.token(t, at.Add(2*time.Minute), nil, nil),
		"alg none":                                  signNone(t, map[string]any{"alg": "none", "kid": p.kid, "typ": "at+jwt"}),
		"no sub":                                    p.token(t, at, map[string]any{"sub": nil}, nil),
	} {
		if _, err := VerifyWorkloadAssertion(tok, p.find(true), at); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func signNone(t *testing.T, header map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(map[string]any{"iss": forgeIss, "sub": forgeAgent, "aud": k8sAud,
		"iat": at.Unix(), "exp": at.Add(time.Minute).Unix(), "jti": "x", "cnf": map[string]any{"jkt": holderJKT}})
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c) + "."
}

func TestAnOrdinaryWorkloadIssuerAsksNoneOfThePeerRules(t *testing.T) {
	p := newPeerSite(t)
	// What a kubelet hands a pod has no typ, no cnf and no jti, and lives longer
	// than five minutes: a line without the marker still takes it.
	tok := p.token(t, at, map[string]any{"cnf": nil, "jti": nil, "exp": at.Add(30 * time.Minute).Unix()},
		map[string]any{"typ": nil})
	w, err := VerifyWorkloadAssertion(tok, p.find(false), at)
	if err != nil {
		t.Fatalf("an ordinary workload line asked a peer rule: %v", err)
	}
	if w.Peer || w.JKT != "" || w.JTI != "" {
		t.Fatalf("an ordinary workload answer carries a peer half: %+v", w)
	}
	// The same token on a peer line is refused: the control that makes the
	// acceptance above a fact about the marker.
	if _, err := VerifyWorkloadAssertion(tok, p.find(true), at); err == nil {
		t.Fatal("control: the same token was accepted on a peer line")
	}
}
