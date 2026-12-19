package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/agents"
	"github.com/TAIPANBOX/vouchryx/internal/audit"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
	"github.com/TAIPANBOX/vouchryx/internal/xaa"
)

// ClientCredentialsGrantType is RFC 6749 section 4.4's grant: an agent asking
// for its OWN credential, acting for nobody (CLAUDE.md invariant 23).
const ClientCredentialsGrantType = "client_credentials"

// AgentTokenTyp is the JWS header `typ` of an agent's own access token, the
// one RFC 9068 section 2.1 defines for a JWT access token. A door checks it
// exactly, so an agent token cannot be presented where a delegation token or
// an ID-JAG is expected, nor the reverse (invariant 24).
const AgentTokenTyp = "at+jwt"

// ClientAssertionJWTBearer is RFC 7523 section 2.2's client assertion type,
// the one a workload token is presented under.
const ClientAssertionJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" // #nosec G101 -- OAuth client-assertion-type URN, not a credential

// agentTokenMaxTTL is invariant 24's cap: five minutes, whatever
// VOUCHRYX_TTL_SECONDS lets a delegation live. A shorter configured TTL is
// honoured (this only caps down), the rule the XAA grant already follows.
const agentTokenMaxTTL = 5 * time.Minute

// tokenClientCredentials is the client_credentials grant, in a fixed order:
//
//  1. closed while VOUCHRYX_AGENTS enrols nobody;
//  2. the agent authenticates, by exactly one of its enrolment key
//     (client_secret_basic, a digest compared in constant time) or a workload
//     token (an RFC 7523 client assertion from a configured workload issuer,
//     mapped to the one agent bound to it); a refusal here is `invalid_client`
//     and reaches the log only, because nobody is established to file it under;
//  3. from here a refusal is filed under the agent: a DPoP proof is REQUIRED,
//     because an unbound credential is a password by another name; for a
//     PEER's assertion (invariant 34) the proof's key must be the key the
//     assertion is bound to, so a presenter without the key can neither use a
//     lifted assertion nor burn it for its holder;
//     the peer's signed revocation list is then asked about the assertion,
//     and a list nobody can vouch for refuses (invariant 36);
//  4. a banned agent gets nothing (invariant 25), asked about every name the
//     credential gives it (this site's id and, for a peer, the peer's own);
//  5. the audience is one value from the allow-list (invariant 22's list and
//     matcher), this service's own issuer when the request names none;
//  6. a peer's jti is spent, once per peer, last before signing; the token is
//     signed, the issue recorded, and no refresh token exists.
func (s *Server) tokenClientCredentials(w http.ResponseWriter, r *http.Request) {
	if s.Cfg.Agents == nil {
		refuse(w, http.StatusBadRequest, "unauthorized_client", "agents_not_configured", nil)
		return
	}
	// One reading of the clock for the whole request: an assertion judged
	// unexpired at one instant and remembered at a later one could be pruned
	// from the replay cache the moment it was remembered (invariant 34).
	now := s.now()
	cred, ok := s.authenticateAgent(w, r, now)
	if !ok {
		return
	}
	agent := cred.Agent

	deny := func(code, reason string, detail map[string]any) {
		s.emit("delegation_denied", agent.ID, nil, merge(detail, map[string]any{"reason": reason, "grant": ClientCredentialsGrantType}))
		refuse(w, http.StatusBadRequest, code, reason, detail)
	}

	proof := r.Header.Get("DPoP")
	if proof == "" {
		deny("invalid_grant", "dpop_required", nil)
		return
	}
	thumb, err := s.Proofs.Check(proof, r.Method, s.expectedHTU(r), now)
	if err != nil {
		deny("invalid_grant", "bad_dpop_proof", map[string]any{"detail": err.Error()})
		return
	}

	if cred.peer != nil {
		if s.PeerReplay == nil {
			// Fail closed: a jti that cannot be spent once is a jti that can be
			// spent again. main wires the cache unconditionally.
			refuse(w, http.StatusInternalServerError, "server_error", "no_peer_replay_cache", nil)
			return
		}
		if thumb != cred.peer.JKT {
			deny("invalid_grant", "peer_assertion_key_mismatch", map[string]any{
				"presented": thumb, "bound": cred.peer.JKT, "assertion_iss": cred.peer.Issuer})
			return
		}
		// What the peer revoked, from its signed list (invariant 36): after the
		// key matched, so only the holder learns, and before the jti is spent,
		// so a refusal here leaves the holder its token. Asked about the name
		// the peer gave its agent, the name space the peer's list is written
		// in, and never this site's id for it, which may be another agent's
		// name at the peer.
		if reason, detail := s.peerListRefusal(cred.peer, []string{cred.peer.Subject}, now); reason != "" {
			deny("invalid_grant", reason, detail)
			return
		}
	}

	if e, banned := s.Revs.Banned(cred.parties()); banned {
		deny("invalid_grant", "agent_banned", map[string]any{"banned_at": e.IssuedBefore})
		return
	}

	aud, ok := oneRequestedAudience(r)
	if !ok {
		deny("invalid_target", "one_audience_only", map[string]any{
			"resource": r.PostForm["resource"], "audience": r.PostForm["audience"]})
		return
	}
	aud = firstNonEmpty(aud, s.Cfg.Issuer)
	if !s.Cfg.AllowsAudience(aud) {
		deny("invalid_target", "audience_not_allowed", map[string]any{"audience": aud})
		return
	}

	ttl := s.Cfg.TTL
	if ttl > agentTokenMaxTTL {
		ttl = agentTokenMaxTTL
	}
	jti, err := newJTI()
	if err != nil {
		refuse(w, http.StatusInternalServerError, "server_error", "no_random_for_jti", map[string]any{"detail": err.Error()})
		return
	}
	claims := map[string]any{
		"iss":       s.Cfg.Issuer,
		"sub":       agent.ID,
		"client_id": agent.ID,
		"aud":       aud,
		"iat":       now.Unix(),
		"exp":       now.Add(ttl).Unix(),
		"jti":       jti,
		"cnf":       map[string]any{"jkt": thumb},
		"unit":      agent.Unit,
		"org":       agent.Org,
		"auth_src":  agent.AuthSource(),
	}
	signed, ok := s.signOrRefuse(w, "at+jwt", claims)
	if !ok {
		return
	}
	// A peer's jti is spent here, once the token is signed and before it is
	// answered, and only after its key matched: a refusal before this point (a
	// ban, an audience off the list, a signing that failed) leaves the holder
	// its token, and a retry is never filed as a replay. Two presentations
	// racing past the checks still issue once; the loser's signed token is
	// dropped unanswered.
	if cred.peer != nil {
		if err := s.PeerReplay.CheckAndRemember(cred.peer.Issuer, cred.peer.JTI, cred.peer.Expires, now); err != nil {
			reason := "peer_assertion_replayed"
			switch {
			case errors.Is(err, xaa.ErrReplayIssuerFull):
				reason = "peer_replay_issuer_full"
			case errors.Is(err, xaa.ErrReplayCacheFull):
				reason = "peer_replay_cache_full"
			}
			deny("invalid_grant", reason, map[string]any{"assertion_iss": cred.peer.Issuer, "assertion_jti": cred.peer.JTI})
			return
		}
	}
	issued := map[string]any{
		"grant":      ClientCredentialsGrantType,
		"jti":        jti,
		"audience":   aud,
		"unit":       agent.Unit,
		"org":        agent.Org,
		"auth_src":   agent.AuthSource(),
		"cnf_jkt":    thumb,
		"cnf_source": "proof",
		"expires_at": now.Add(ttl).Unix(),
	}
	if cred.peer != nil {
		// The peer's own token, so a trail can join this issue to the one the
		// peer recorded for the same agent (invariant 34).
		issued["assertion_iss"], issued["assertion_jti"] = cred.peer.Issuer, cred.peer.JTI
	}
	s.emit("delegation_issued", agent.ID, nil, issued)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": signed,
		"token_type":   "DPoP",
		"expires_in":   int(ttl.Seconds()),
	})
}

// authenticateAgent runs step 2 of tokenClientCredentials and writes the
// refusal itself when it fails. Every failure is the same `invalid_client`:
// which of the agent's two ways in was wrong, or whether the agent exists, is
// not the caller's to learn. The enrolment key is compared and dropped; it is
// never logged, recorded or answered.
func (s *Server) authenticateAgent(w http.ResponseWriter, r *http.Request, now time.Time) (agentCredential, bool) {
	id, secret, basic := clientSecretBasic(r)
	assertionType := r.PostForm.Get("client_assertion_type")
	assertion := r.PostForm.Get("client_assertion")
	usesAssertion := assertionType != "" || assertion != ""

	fail := func(reason string, detail map[string]any) (agentCredential, bool) {
		w.Header().Set("WWW-Authenticate", "Basic")
		refuse(w, http.StatusUnauthorized, "invalid_client", reason, detail)
		return agentCredential{}, false
	}
	switch {
	case basic && usesAssertion:
		return fail("client_auth_ambiguous", nil)
	case basic:
		a, ok := s.Cfg.Agents.AuthenticateSecret(id, secret)
		if !ok {
			return fail("client_auth_failed", nil)
		}
		return agentCredential{Agent: a}, true
	case usesAssertion:
		if assertionType != ClientAssertionJWTBearer || assertion == "" {
			return fail("client_assertion_refused", map[string]any{"detail": "not an RFC 7523 jwt-bearer assertion"})
		}
		find := func(iss string) (agents.WorkloadIssuer, bool) {
			wl, ok := s.Cfg.FindWorkloadIssuer(iss)
			if !ok {
				return agents.WorkloadIssuer{}, false
			}
			return agents.WorkloadIssuer{Keys: wl.Keys, Audience: wl.Audience, Peer: wl.Peer}, true
		}
		wl, err := agents.VerifyWorkloadAssertion(assertion, find, now)
		if err != nil {
			return fail("client_assertion_refused", map[string]any{"detail": err.Error()})
		}
		// The binding is looked up by the issuer that VERIFIED the assertion and
		// its subject together, so a peer site names only an agent the registry
		// binds to that site: never one enrolled here by key, never one bound
		// to another issuer (invariant 34).
		a, ok := s.Cfg.Agents.ForWorkload(wl.Issuer, wl.Subject)
		if !ok {
			return fail("client_assertion_refused", map[string]any{
				"detail": "no agent is bound to this workload", "issuer": wl.Issuer, "subject": wl.Subject})
		}
		// RFC 7521 4.2: a client_id beside an assertion must name the same
		// client, or a request could claim one agent while proving another.
		if cid := r.PostForm.Get("client_id"); cid != "" && cid != a.ID {
			return fail("client_assertion_refused", map[string]any{"detail": "client_id names another agent"})
		}
		cred := agentCredential{Agent: a}
		if wl.Peer {
			cred.peer = &wl
		}
		return cred, true
	default:
		return fail("client_auth_missing", nil)
	}
}

// agentCredential is who authenticated at step 2 of tokenClientCredentials
// and, for a peer's assertion, what step 3 still has to check against the
// request: the key it is bound to and the jti to spend.
type agentCredential struct {
	agents.Agent
	peer *agents.Workload
}

// parties is everything the ban list is asked about (invariant 25): this
// site's id for the agent and, for a peer's assertion whose subject is another
// name, the peer's name for it, so a ban on either name stops the exchange.
func (c agentCredential) parties() []string {
	out := []string{c.ID}
	if c.peer != nil && c.peer.Subject != c.ID {
		out = append(out, c.peer.Subject)
	}
	return out
}

// clientSecretBasic reads RFC 6749 section 2.3.1's client_secret_basic: the
// client id and secret are each form-urlencoded BEFORE the Basic encoding.
// That step is load-bearing here and nowhere else in this service, because an
// agent's client id is its agent:// URI and the colon in it would otherwise be
// read as the separator (net/http's BasicAuth splits on the first colon of the
// raw value, so `agent://acme/x:key` would arrive as client `agent`).
func clientSecretBasic(r *http.Request) (id, secret string, ok bool) {
	raw := r.Header.Get("Authorization")
	const prefix = "Basic "
	if len(raw) < len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	encID, encSecret, found := strings.Cut(string(decoded), ":")
	if !found {
		return "", "", false
	}
	if id, err = url.QueryUnescape(encID); err != nil {
		return "", "", false
	}
	if secret, err = url.QueryUnescape(encSecret); err != nil {
		return "", "", false
	}
	return id, secret, true
}

// oneRequestedAudience reads RFC 8707's `resource` and RFC 8693's `audience`
// together: at most one value overall, or the same value in both. Empty when
// the request names none. False when it names two different ones, because a
// token for two audiences is one either of them could spend.
func oneRequestedAudience(r *http.Request) (string, bool) {
	var seen []string
	for _, v := range append(append([]string{}, r.PostForm["resource"]...), r.PostForm["audience"]...) {
		if v == "" {
			continue
		}
		if len(seen) > 0 && seen[0] != v {
			return "", false
		}
		if len(seen) == 0 {
			seen = append(seen, v)
		}
	}
	if len(seen) == 0 {
		return "", true
	}
	return seen[0], true
}

// isOwnAgentToken reports whether a verified input token is an agent token this
// service minted: its own issuer, and the `at+jwt` header. Only such a token
// may carry `unit` and `org` into a delegation (invariant 24); an identity
// provider's token naming a unit is a claim this service never checked.
func (s *Server) isOwnAgentToken(iss, token string) bool {
	if iss != s.Cfg.Issuer {
		return false
	}
	parts := splitThree(token)
	if parts == nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var h struct {
		Typ string `json:"typ"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return false
	}
	return h.Typ == AgentTokenTyp
}

type liftBody struct {
	Subject string `json:"subject"`
	Actor   string `json:"actor"`
	Reason  string `json:"reason"`
}

// liftHandler is POST /v1/revoke/lift: it ends a standing ban (invariant 25).
//
// Authorised exactly like /v1/revoke and before the body is read. A lift
// carries an actor and a reason like every revocation (invariant 6) and names
// a subject that IS banned, so a typo is told rather than answered 200 over
// nothing. The order is the opposite of a revocation's, on purpose: the disk
// first and the list second, so a lift the disk refused leaves the ban in
// force (503) rather than lifting an agent a restart would ban again, or
// worse, the reverse. A lift never un-revokes: the tokens the subject held
// when it was banned stay revoked until their own expiry.
//
// No agent-event is written: SPEC 6.2 registers three event types for this
// service and none of them means "a ban ended" (`delegation_revoked` would
// count a lift as a revocation). The record of a lift is the audit journal's
// line (invariant 39), the store line and the log line below.
func (s *Server) liftHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if len(s.Cfg.RevokeKeys) == 0 {
		refuse(w, http.StatusForbidden, "access_denied", "revocation_disabled", nil)
		return
	}
	keyActor, key, ok := s.authorizeRevoke(r)
	if !ok {
		refuse(w, http.StatusUnauthorized, "invalid_client", "revocation_not_authorised", nil)
		return
	}
	var body liftBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		if isBodyTooLarge(err) {
			refuse(w, http.StatusRequestEntityTooLarge, "invalid_request", "body_too_large", nil)
			return
		}
		refuse(w, http.StatusBadRequest, "invalid_request", "unreadable_lift_body", map[string]any{"detail": err.Error()})
		return
	}
	// Every answer from here is recorded in the audit journal (invariant 39),
	// a refusal on a best-effort basis because it changed nothing.
	rec := audit.Record{Action: audit.ActionLift, Subject: body.Subject, Actor: body.Actor, Reason: body.Reason, Key: keyActor}
	refused := func(status int, code, why string, detail map[string]any) {
		s.auditRefused(rec, why)
		refuse(w, status, code, why, detail)
	}
	if body.Subject == "" || body.Actor == "" || body.Reason == "" {
		refused(http.StatusBadRequest, "invalid_request", "lift_names_no_subject_actor_or_reason", nil)
		return
	}
	// A scoped key lifts only if it holds the right, and only within its prefix
	// (invariant 30); asked before the ban list, so such a key does not even
	// learn whether a party outside its scope is banned.
	if why := key.Refusal(config.RevokeRightLift, body.Subject, false); why != "" {
		refused(http.StatusForbidden, "access_denied", why, map[string]any{"subject": body.Subject, "key": keyActor})
		return
	}
	got := s.recordLift(revoke.Entry{Subject: body.Subject, Actor: body.Actor, Reason: body.Reason, Lift: true}, rec)
	switch {
	case got.NotBanned:
		refused(http.StatusBadRequest, "invalid_request", "subject_not_banned", map[string]any{"subject": body.Subject})
		return
	case got.Journal != nil:
		// A lift gives an authority back, so it is not made while the journal
		// cannot record it (invariant 39). A revocation is made anyway, because
		// ending an authority must never wait on its record.
		refused(http.StatusServiceUnavailable, "temporarily_unavailable", "audit_not_durable",
			map[string]any{"detail": got.Journal.Error(), "subject": body.Subject})
		return
	case got.Store != nil:
		refused(http.StatusServiceUnavailable, "temporarily_unavailable", "lift_not_durable",
			map[string]any{"detail": got.Store.Error(), "subject": body.Subject})
		return
	case got.Audit != nil:
		// The journal broke on this very write: the lift is on the store and in
		// force, and the record of it is not kept. Said in the log and in the
		// answer, which says the lift was made, so a caller does not repeat it;
		// every later lift is refused until a restart.
		log.Printf("vouchryx: the lift of subject=%q is in force and NOT in %s: %v", body.Subject, audit.Var, got.Audit)
		refuse(w, http.StatusServiceUnavailable, "temporarily_unavailable", "audit_not_durable",
			map[string]any{"detail": got.Audit.Error(), "subject": body.Subject},
			map[string]any{"lifted": true, "durable": s.Store != nil})
		return
	}
	log.Printf("vouchryx: ban lifted: subject=%q actor=%q reason=%q lifted_by=%q durable=%v",
		body.Subject, body.Actor, body.Reason, keyActor, s.Store != nil)
	writeJSON(w, http.StatusOK, map[string]any{"lifted": true, "durable": s.Store != nil})
}

// banRefusal is the one place a ban's shape is checked in revokeHandler: a ban
// names a party, never a token, because a token cannot be issued again and
// only a party can be stopped.
func banRefusal(b revokeBody) error {
	if b.Ban && (b.JTI != "" || b.Subject == "") {
		return fmt.Errorf("a ban names a subject and no token")
	}
	return nil
}
