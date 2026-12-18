// Package agents is the registry of agents this service issues their OWN
// credential to (the client_credentials grant, CLAUDE.md invariant 23), and
// the verification of the workload token an agent inside a cluster presents
// instead of an enrolment key.
//
// # Why a registry at all
//
// The token-exchange grant turns somebody else's tokens into a delegation; it
// cannot give an agent an identity of its own, because both of its inputs come
// from another issuer. An agent acting for nobody had nothing to present but a
// static key at every door, shared by a namespace and restart-only. This
// package is the list of agents that may ask this service for a five-minute
// credential instead, and how each one proves it is itself.
//
// # Two ways to prove it, one per agent
//
// An ENROLMENT KEY: a secret the launcher minted and handed to that one agent.
// This service holds only its SHA-256 digest, compared in constant time, the
// shape VOUCHRYX_CLIENTS already has (invariant 20).
//
// A WORKLOAD TOKEN: inside a cluster, the projected service-account token the
// kubelet already rotates, minted for this service's audience. Nothing static
// exists anywhere; the cluster's key set is the trust root. A row binds one
// issuer and one subject (`system:serviceaccount:<ns>:<name>`) to one agent.
//
// Each agent has exactly one of the two. An agent enrolled by key cannot be
// impersonated by whoever controls a service account, and an agent bound to a
// workload has no key that could leak.
//
// # What stays outside this package
//
// Nothing here reads an environment variable, writes a response, or touches
// the revocation list: internal/config builds these types and internal/api
// runs the grant.
package agents

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/vouchryx/internal/numericdate"
)

// AuthSource values, the `auth_src` claim on an agent token: how the agent
// proved itself to this service. A workload source carries its issuer
// (`workload:<iss>`), so a record says which cluster vouched.
const (
	SourceEnrolmentKey = "enrolment-key"
	SourceWorkload     = "workload"
)

// agentEntry is the agent:// shape this service files events under (internal/
// api's agentIDRe): a registry line naming anything else would configure an
// agent whose issue and refusals could never reach the record.
var agentEntry = regexp.MustCompile(`^agent://[a-z0-9.-]+/[a-z0-9._/-]+$`)

// nameEntry is a unit or an org: what tokenfuse's identity map and wardryx's
// key table already use, a short word an operator types.
var nameEntry = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Agent is one row of VOUCHRYX_AGENTS.
type Agent struct {
	ID   string
	Unit string
	Org  string
	// WorkloadIssuer and WorkloadSubject are set for a workload-bound agent
	// and empty for one enrolled by key.
	WorkloadIssuer  string
	WorkloadSubject string

	digest    [sha256.Size]byte
	hasDigest bool
}

// AuthSource is the `auth_src` claim for this agent.
func (a Agent) AuthSource() string {
	if a.WorkloadIssuer != "" {
		return SourceWorkload + ":" + a.WorkloadIssuer
	}
	return SourceEnrolmentKey
}

// Registry is the parsed VOUCHRYX_AGENTS table. A nil *Registry (the variable
// unset) authenticates nobody, which is what closes the grant.
//
// The table a registry answers from can be replaced whole while it serves
// (Replace, invariant 33): every holder of the same *Registry, including the
// copies a by-value config.Config hands out, reads the replacement at once.
type Registry struct {
	t atomic.Pointer[table]
}

// table is one parsed list. It is never changed after it is built: a reload
// builds a new one and swaps the pointer, so a request reads one whole list.
type table struct {
	byID       map[string]Agent
	byWorkload map[[2]string]string
}

// load is the table in force, or nil for a nil registry.
func (r *Registry) load() *table {
	if r == nil {
		return nil
	}
	return r.t.Load()
}

// Replace makes next's table the one this registry answers from, for every
// holder of this registry. The list is replaced, never merged, so an agent
// missing from next is no longer enrolled, and a next of no agents enrols
// nobody (invariant 35). A nil registry stays closed and a nil next changes
// nothing: a nil next is not a list, and neither is a way to open a grant.
func (r *Registry) Replace(next *Registry) {
	if r == nil || next == nil {
		return
	}
	if nt := next.t.Load(); nt != nil {
		r.t.Store(nt)
	}
}

// ParseRegistry reads VOUCHRYX_AGENTS, one agent per line:
//
//	agent://<td>/<path>|<unit>|<org>|sha256:<64 hex>
//	agent://<td>/<path>|<unit>|<org>|workload:<issuer>#<subject>
//
// Every line must parse in full. A duplicate agent, or one workload bound to
// two agents, refuses the whole table: a second line silently shadowing the
// first is an agent an operator believes is enrolled one way while it is
// enrolled another (invariant 16's discipline, malformed is not well-formed).
//
// A table with no line at all (empty, or blank lines only) is a registry of no
// agents, not an error (invariant 35): every non-blank line is an agent line
// or the table is refused, so a malformed table and an empty one cannot be
// mistaken for each other. Whether a source may name no agent is its caller's
// rule: internal/config allows it for the agents file, the live list where
// emptying it is how every agent is stopped, and refuses it for the variable.
func ParseRegistry(spec string) (*Registry, error) {
	r := &table{byID: map[string]Agent{}, byWorkload: map[[2]string]string{}}
	for _, line := range splitLines(spec) {
		parts := strings.Split(line, "|")
		if len(parts) != 4 {
			return nil, fmt.Errorf("VOUCHRYX_AGENTS entry %q is not agent://td/path|unit|org|credential", line)
		}
		id, unit, org, cred := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]), strings.TrimSpace(parts[3])
		if !agentEntry.MatchString(id) {
			return nil, fmt.Errorf("VOUCHRYX_AGENTS entry %q names %q, which is not an agent:// identity "+
				"(agent://<domain>/<path>, lowercase)", line, id)
		}
		if !nameEntry.MatchString(unit) {
			return nil, fmt.Errorf("VOUCHRYX_AGENTS entry for %s has unit %q; a unit is 1 to 64 of A-Z a-z 0-9 . _ - "+
				"starting with a letter or digit", id, unit)
		}
		if !nameEntry.MatchString(org) {
			return nil, fmt.Errorf("VOUCHRYX_AGENTS entry for %s has org %q; an org is 1 to 64 of A-Z a-z 0-9 . _ - "+
				"starting with a letter or digit", id, org)
		}
		if _, dup := r.byID[id]; dup {
			return nil, fmt.Errorf("VOUCHRYX_AGENTS names %s twice; a second line silently shadowing the first "+
				"is an agent enrolled one way while the operator believes it is enrolled another", id)
		}
		a := Agent{ID: id, Unit: unit, Org: org}
		switch {
		case strings.HasPrefix(cred, "sha256:"):
			d, err := parseDigest(cred)
			if err != nil {
				return nil, fmt.Errorf("VOUCHRYX_AGENTS entry for %s: %w", id, err)
			}
			a.digest, a.hasDigest = d, true
		case strings.HasPrefix(cred, "workload:"):
			iss, sub, ok := strings.Cut(strings.TrimPrefix(cred, "workload:"), "#")
			if !ok || iss == "" || sub == "" {
				return nil, fmt.Errorf("VOUCHRYX_AGENTS entry for %s: a workload binding is workload:<issuer>#<subject>, "+
					"and %q is not one", id, cred)
			}
			if err := absoluteURL(iss); err != nil {
				return nil, fmt.Errorf("VOUCHRYX_AGENTS entry for %s: workload issuer %q %w", id, iss, err)
			}
			key := [2]string{iss, sub}
			if other, dup := r.byWorkload[key]; dup {
				return nil, fmt.Errorf("VOUCHRYX_AGENTS binds %s#%s to both %s and %s; one workload proves one agent",
					iss, sub, other, id)
			}
			r.byWorkload[key] = id
			a.WorkloadIssuer, a.WorkloadSubject = iss, sub
		default:
			return nil, fmt.Errorf("VOUCHRYX_AGENTS entry for %s: the credential must be sha256:<64 hex> or "+
				"workload:<issuer>#<subject>", id)
		}
		r.byID[id] = a
	}
	reg := &Registry{}
	reg.t.Store(r)
	return reg, nil
}

// AuthenticateSecret checks an enrolment key: the SHA-256 of what was
// presented against the stored digest, in constant time. A workload-bound
// agent has no key and never authenticates this way. The presented secret is
// never kept, logged or returned.
func (r *Registry) AuthenticateSecret(id, secret string) (Agent, bool) {
	t := r.load()
	if t == nil {
		return Agent{}, false
	}
	a, ok := t.byID[id]
	sum := sha256.Sum256([]byte(secret))
	if !ok || !a.hasDigest {
		// The comparison still runs, against nothing that can match, so an
		// unknown agent and a wrong key cost the same.
		var none [sha256.Size]byte
		_ = subtle.ConstantTimeCompare(sum[:], none[:])
		return Agent{}, false
	}
	if subtle.ConstantTimeCompare(sum[:], a.digest[:]) != 1 {
		return Agent{}, false
	}
	return a, true
}

// ForWorkload finds the agent a verified workload identity is bound to.
func (r *Registry) ForWorkload(iss, sub string) (Agent, bool) {
	t := r.load()
	if t == nil {
		return Agent{}, false
	}
	id, ok := t.byWorkload[[2]string{iss, sub}]
	if !ok {
		return Agent{}, false
	}
	return t.byID[id], true
}

// Len is how many agents are registered.
func (r *Registry) Len() int {
	t := r.load()
	if t == nil {
		return 0
	}
	return len(t.byID)
}

// Enrolled reports whether id is an agent the registry enrols now; false for a
// nil registry.
func (r *Registry) Enrolled(id string) bool {
	t := r.load()
	if t == nil {
		return false
	}
	_, ok := t.byID[id]
	return ok
}

// IDs lists every enrolled agent, sorted; nil for a nil registry.
func (r *Registry) IDs() []string {
	t := r.load()
	if t == nil {
		return nil
	}
	out := make([]string, 0, len(t.byID))
	for id := range t.byID {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Removed lists, sorted, the agents this registry enrols that next does not:
// the agents a Replace(next) would remove, whose live tokens the server then
// revokes (invariant 35). Nil when nothing would be removed, and for a nil
// registry or a nil next, neither of which Replace treats as a list.
func (r *Registry) Removed(next *Registry) []string {
	nt := next.load()
	if r.load() == nil || nt == nil {
		return nil
	}
	var out []string
	for _, id := range r.IDs() {
		if _, kept := nt.byID[id]; !kept {
			out = append(out, id)
		}
	}
	return out
}

// WorkloadIssuers lists the distinct issuers the registry binds an agent to,
// sorted, so internal/config can refuse a binding to an issuer nobody
// configured.
func (r *Registry) WorkloadIssuers() []string {
	t := r.load()
	if t == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for k := range t.byWorkload {
		if !seen[k[0]] {
			seen[k[0]] = true
			out = append(out, k[0])
		}
	}
	sort.Strings(out)
	return out
}

func parseDigest(field string) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	hexPart := strings.TrimPrefix(field, "sha256:")
	if len(hexPart) != sha256.Size*2 {
		return out, fmt.Errorf("digest %q is not 64 hex characters", field)
	}
	decoded, err := hex.DecodeString(hexPart)
	if err != nil {
		return out, fmt.Errorf("digest %q is not valid hex", field)
	}
	copy(out[:], decoded)
	return out, nil
}

func absoluteURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("is not an absolute http or https URL")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("must carry no query, fragment or userinfo")
	}
	return nil
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// --- workload tokens ---------------------------------------------------------

// MaxAssertionLifetime bounds a workload token's exp - iat. A kubelet's
// projected token lives an hour by default and the launchers ask for less; a
// longer one is a credential somebody minted to outlive its rotation.
const MaxAssertionLifetime = time.Hour

// MaxSkew is how far into the future a workload token's iat may sit, for
// ordinary drift between this service and the cluster (the XAA grant's own
// tolerance, internal/xaa.MaxSkew).
const MaxSkew = 60 * time.Second

var (
	ErrNotAJWS          = errors.New("agents: the assertion is not a JWS")
	ErrIssuerNotTrusted = errors.New("agents: the assertion's issuer is not a configured workload issuer")
	ErrWrongAudience    = errors.New("agents: the assertion's aud is not the one configured for its issuer")
	ErrMissingClaims    = errors.New("agents: the assertion is missing sub, iat or exp")
	ErrIatInFuture      = errors.New("agents: the assertion's iat is too far in the future")
	ErrNotYetValid      = errors.New("agents: the assertion's nbf is too far in the future")
	ErrBadNumericDate   = errors.New("agents: the assertion's iat, exp or nbf is not a NumericDate")
	ErrExpired          = errors.New("agents: the assertion has expired")
	ErrTooLongLived     = errors.New("agents: the assertion outlives the one hour cap")
)

// The refusals a PEER issuer's assertion meets on top of an ordinary one
// (vouchryx invariant 34).
var (
	ErrPeerNotAnAgentToken = errors.New("agents: a peer's assertion is not an agent token (typ at+jwt)")
	ErrPeerTooLongLived    = errors.New("agents: a peer's assertion outlives the five minute cap")
	ErrPeerUnbound         = errors.New("agents: a peer's assertion names no cnf.jkt")
	ErrPeerNoJTI           = errors.New("agents: a peer's assertion carries no usable jti")
)

// PeerAssertionTyp is the header `typ` a peer's assertion must carry: the agent
// token another vouchryx issues its own agent (RFC 9068, vouchryx invariant 24).
// Compared exactly, so a delegation token or an ID-JAG from the same site, or a
// token whose typ was never set, is not an agent's credential here.
const PeerAssertionTyp = "at+jwt"

// MaxPeerAssertionLifetime bounds a peer assertion's exp - iat: the five
// minutes a peer's own agent token lives (invariant 24). A longer one is not a
// token a peer vouchryx issued its agent.
const MaxPeerAssertionLifetime = 5 * time.Minute

// WorkloadIssuer is what the verification needs to know about one configured
// workload issuer. Peer marks another site's vouchryx (the `|peer` field of
// VOUCHRYX_WORKLOAD_ISSUERS), whose assertion is held to the peer rules.
type WorkloadIssuer struct {
	Keys     delegation.Set
	Audience string
	Peer     bool
}

// FindIssuerFunc looks a workload issuer up by its iss. Handed in so this
// package stays free of internal/config.
type FindIssuerFunc func(iss string) (WorkloadIssuer, bool)

// Workload is a verified workload identity: which cluster, which account.
//
// For a peer's assertion it also carries what the grant still has to check
// against the request, which this package cannot see: the key the assertion
// is bound to (JKT, against the DPoP proof's key) and the jti to spend once
// (JTI, remembered until Expires). Empty for an ordinary workload.
type Workload struct {
	Issuer  string
	Subject string
	Peer    bool
	JKT     string
	JTI     string
	Expires time.Time
	// IssuedAt is the peer assertion's own `iat`, on the peer's clock: what the
	// peer's signed revocation list is asked with (invariant 36), because its
	// `issued_before` was written by the same clock. Zero for an ordinary
	// workload.
	IssuedAt int64
}

// VerifyWorkloadAssertion checks a projected service-account token, in a fixed
// order: the issuer is found by its own `iss` and the signature checked with
// the key its `kid` names (vouchryx invariants 1 and 2, through
// agent-stack-go's VerifyToken, which takes the algorithm from the key type,
// so a cluster's RS256 key verifies and `none` or HS256 never does), then
// `aud` names exactly the configured audience and nothing else, then `sub`,
// `iat` and `exp` are present, fresh and at most an hour apart.
//
// There is no replay check on purpose. A kubelet hands a pod the SAME token
// for most of its life and the pod presents it each time it asks; possession
// of it is the credential, as possession of an enrolment key is. What makes
// each request fresh is the DPoP proof the grant requires beside it.
//
// A PEER issuer's assertion (invariant 34) is another site's agent token and
// is held to more, after everything above: the signed header's `typ` is
// exactly `at+jwt`, `client_id` is its `sub` and it has no `act`, it lives at
// most five minutes, it names a `cnf.jkt`, and it carries a `jti` of at most
// 256 printable characters. The key and the jti go back to the grant in the Workload, which
// compares the first with the DPoP proof's key and spends the second once;
// that half needs the request, which this function does not see.
func VerifyWorkloadAssertion(assertion string, find FindIssuerFunc, now time.Time) (Workload, error) {
	iss, err := peekIssuer(assertion)
	if err != nil {
		return Workload{}, err
	}
	wi, ok := find(iss)
	if !ok {
		return Workload{}, ErrIssuerNotTrusted
	}
	aud := wi.Audience
	claims, err := delegation.VerifyToken(assertion, wi.Keys)
	if err != nil {
		return Workload{}, err
	}
	if !oneAudience(claims["aud"], aud) {
		return Workload{}, ErrWrongAudience
	}
	// A date claim that is present must read as one (internal/numericdate);
	// a huge value once wrapped negative and passed the skew and the cap.
	for _, claim := range []string{"iat", "exp", "nbf"} {
		if raw, present := claims[claim]; present {
			if _, ok := asUnix(raw); !ok {
				return Workload{}, ErrBadNumericDate
			}
		}
	}
	sub, _ := claims["sub"].(string)
	iat, iatOK := asUnix(claims["iat"])
	exp, expOK := asUnix(claims["exp"])
	if sub == "" || !iatOK || !expOK {
		return Workload{}, ErrMissingClaims
	}
	latest := now.Unix() + int64(MaxSkew/time.Second)
	if iat > latest {
		return Workload{}, ErrIatInFuture
	}
	// nbf is optional (a kubelet's token carries one equal to its iat), held to
	// the same skew; one that cannot be read was refused above.
	if nbf, ok := asUnix(claims["nbf"]); ok && nbf > latest {
		return Workload{}, ErrNotYetValid
	}
	if now.Unix() >= exp {
		return Workload{}, ErrExpired
	}
	if exp-iat > int64(MaxAssertionLifetime/time.Second) {
		return Workload{}, ErrTooLongLived
	}
	w := Workload{Issuer: iss, Subject: sub}
	if wi.Peer {
		if err := peerRules(assertion, claims, iat, exp, &w); err != nil {
			return Workload{}, err
		}
	}
	return w, nil
}

// peerRules holds a verified peer assertion to the shape of the agent token a
// peer vouchryx issues: the header is read only after the signature over it
// verified, so nothing here trusts an unsigned byte.
func peerRules(assertion string, claims map[string]any, iat, exp int64, w *Workload) error {
	if peekTyp(assertion) != PeerAssertionTyp {
		return ErrPeerNotAnAgentToken
	}
	// The rest of an agent token's shape (invariant 24): an agent acting for
	// nobody, so client_id is its sub and no act chain exists. Without this, a
	// grant of the peer's that one day wrote at+jwt on a delegation would make
	// that delegation an agent's credential here.
	if cid, _ := claims["client_id"].(string); cid != w.Subject {
		return ErrPeerNotAnAgentToken
	}
	if _, delegated := claims["act"]; delegated {
		return ErrPeerNotAnAgentToken
	}
	if exp-iat > int64(MaxPeerAssertionLifetime/time.Second) {
		return ErrPeerTooLongLived
	}
	cnf, _ := claims["cnf"].(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	if jkt == "" {
		return ErrPeerUnbound
	}
	jti, _ := claims["jti"].(string)
	if !usableJTI(jti) {
		return ErrPeerNoJTI
	}
	w.Peer, w.JKT, w.JTI, w.Expires, w.IssuedAt = true, jkt, jti, time.Unix(exp, 0), iat
	return nil
}

// maxPeerJTI bounds a peer jti, which this service keeps in memory until the
// token expires and writes to its log: a peer's own jti is 32 characters.
const maxPeerJTI = 256

// usableJTI is 1 to maxPeerJTI bytes of printable ASCII with no space, so a
// jti cannot grow the replay cache without bound or break a log line.
func usableJTI(jti string) bool {
	if jti == "" || len(jti) > maxPeerJTI {
		return false
	}
	for i := 0; i < len(jti); i++ {
		if jti[i] < 0x21 || jti[i] > 0x7e {
			return false
		}
	}
	return true
}

// peekTyp reads the header's `typ`, empty when it cannot be read.
func peekTyp(token string) string {
	header, _, ok := strings.Cut(token, ".")
	if !ok {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return ""
	}
	var h struct {
		Typ string `json:"typ"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return h.Typ
}

// oneAudience accepts `aud` as a string equal to want, or an array of exactly
// one element equal to want (a kubelet writes the array form). An array naming
// want beside another audience is refused: a token minted for two services is
// one either of them could spend here.
func oneAudience(aud any, want string) bool {
	if want == "" {
		return false
	}
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		if len(v) != 1 {
			return false
		}
		s, ok := v[0].(string)
		return ok && s == want
	}
	return false
}

// peekIssuer reads `iss` from the unverified payload, only to choose which keys
// to verify it with; nothing read here is trusted.
func peekIssuer(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", ErrNotAJWS
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ErrNotAJWS
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.Iss == "" {
		return "", ErrNotAJWS
	}
	return c.Iss, nil
}

func asUnix(v any) (int64, bool) {
	return numericdate.Read(v)
}
