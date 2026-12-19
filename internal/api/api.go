// Package api is this service's whole HTTP surface: the routes Routes lists, and no more.
//
// # Deliberately thin
//
// `POST /v1/token` exchanges, `POST /v1/revoke` revokes, `GET /v1/revocations`
// is what enforcement points poll (and `GET /v1/revocations.jws` the same list
// signed, for a peer site), and `GET /.well-known/jwks.json` is how they verify
// offline. There is no endpoint that introspects a token, and that is a
// decision rather than an omission: introspection puts this service on the
// request path of every enforcement point at once, and the plan's whole reason
// for a library-side verifier is that wardryx runs at a 3.2 ms p50 and must not
// pay a network round trip per decision.
//
// # What a refusal says, and what it does not
//
// Errors are the OAuth shapes (`invalid_request`, `invalid_grant`) with no
// detail about WHICH check failed. A verifier that narrates its reasoning to
// whoever presented the token is an oracle: told which of eight checks failed,
// an attacker walks them one at a time. The detail goes to the event stream,
// where an operator can read it and an attacker cannot.
//
// With one honest limit: a refusal raised BEFORE a subject token verified has
// no subject to name, and SPEC 6.1 forbids inventing one, so `emit` drops it
// and the operator has the caller's own logs for those. Every refusal after
// that point names the subject this service established. The sentence above
// said "the detail goes to the event stream" without the limit until
// 2026-08-26, on a day when in fact none of them did.
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	"github.com/TAIPANBOX/vouchryx/internal/audit"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/numericdate"
	"github.com/TAIPANBOX/vouchryx/internal/peerlist"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
	"github.com/TAIPANBOX/vouchryx/internal/signer"
	"github.com/TAIPANBOX/vouchryx/internal/xaa"
)

// GrantType is the token-exchange grant (RFC 8693 section 2.1).
const GrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

// JWTBearerGrantType is the Cross App Access grant (RFC 7523), redeeming an
// ID-JAG minted by a trusted identity provider. Closed by construction while
// VOUCHRYX_CLIENTS is unset: see tokenJWTBearer in xaa.go.
const JWTBearerGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer" // #nosec G101 -- OAuth grant-type URN, not a credential

// TokenType is the `issued_token_type` this service returns.
const TokenType = "urn:ietf:params:oauth:token-type:jwt" // #nosec G101 -- OAuth token-type URN, not a credential

// Source is the `source` on every event this service writes, and it is the row
// SPEC 6.2 registers for it.
const Source = "vouchryx"

// maxBodyBytes caps every request body this service reads. Neither route has
// a reason to see more: a token-exchange request is a handful of JWS strings,
// and a revocation body is a few short fields. Without a cap, a caller who can
// reach the port could hand either handler an arbitrarily large body before
// this service ever gets to refuse it on the merits.
const maxBodyBytes = 64 << 10

// RevocationStore is where a revocation goes before the caller is told it
// happened. Nil means the operator set no VOUCHRYX_REVOCATIONS_PATH, and the
// service said at startup that a restart forgets.
type RevocationStore interface {
	Append(revoke.Entry) error
}

// Server holds what the handlers need. Nothing here is mutable except the
// revocation list and the proof cache, both of which own their own locking.
type Server struct {
	Cfg config.Config
	// Signer signs every token this server issues (CLAUDE.md invariant 27).
	Signer signer.Signer
	Revs   *revoke.List
	Store  RevocationStore
	// Audit is the audit journal (invariant 39), nil with no
	// VOUCHRYX_AUDIT_PATH.
	Audit  AuditJournal
	Proofs *delegation.Verifier
	Events *event.Writer
	// Replay is the Cross App Access jti replay cache (internal/xaa). Assumed
	// non-nil by construction, the same convention Revs and Proofs already
	// follow: cmd/vouchryx wires it unconditionally in main, whether or not
	// VOUCHRYX_CLIENTS is set, so tokenJWTBearer never has to guard against a
	// nil one, and no lazy-init-on-first-use exists to race under -race.
	Replay     *xaa.ReplayCache
	PeerReplay *xaa.ReplayCache
	// storeMu orders every write to the list and the store, taken as one
	// pair, against a compaction of the store (internal/api/store.go).
	storeMu storeLock
	// EnrolledPath is the enrolled record beside the revocation store
	// (revoke.EnrolledPath), so a start revokes an agent removed while the
	// service was down (invariant 35). Empty with no store.
	EnrolledPath string
	// removals holds the removals the list has not taken yet (invariant 35).
	removals removals
	// PeerLists holds, by issuer, each peer site's signed revocation list
	// (invariant 36). A peer with none here is refused unless the operator
	// marked it `unread`.
	PeerLists map[string]*peerlist.List
	// Started is when this process started: the first signed list is dated
	// after its second, so a restart cannot sign a second list for a moment
	// the previous process already signed (invariant 36). Zero in a test that
	// does not care.
	Started time.Time
	// signedList is the one signed revocation list per second.
	signedList signedListCache
	// mirrors holds the peer mirrors the list has not taken yet (invariant 37).
	mirrors peerMirrors
	// Now is injected so every time-dependent behaviour is testable without
	// sleeping. A test that has to sleep to prove an expiry is a test nobody
	// runs.
	Now func() time.Time
}

// Routes returns the mux.
func (s *Server) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/token", s.token)
	mux.HandleFunc("POST /v1/revoke", s.revokeHandler)
	mux.HandleFunc("POST /v1/revoke/lift", s.liftHandler)
	mux.HandleFunc("GET /v1/revocations", s.revocations)
	mux.HandleFunc("GET /v1/revocations.jws", s.revocationsSigned)
	mux.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.authServerMetadata)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		// With no certified key this service issues nothing, so it is not ready,
		// and it says so (invariant 27). A key whose statement does not verify
		// against the pinned root is the same refusal (invariant 28). The answer
		// is the same oracle-free code either way; the reason and the detail go to
		// the operator's log through refuse (invariant 11). A file-keyed service is
		// always ready.
		if err := s.Signer.Ready(); err != nil {
			refuse(w, http.StatusServiceUnavailable, "temporarily_unavailable", signingReason(err), map[string]any{"detail": err.Error()})
			return
		}
		// A broken audit journal (invariant 39) is said here, where a probe
		// or an operator looks, and is not a failed probe: tokens are still
		// issued and revocations still made, and taking the issuer out of
		// service for its paperwork would be an outage of its own. A restart is
		// what brings the journal back.
		if s.auditBroken() != nil {
			writeJSON(w, http.StatusOK, map[string]any{"audit_journal": "not_durable"})
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// jwks publishes the keys tokens verify against: the signer's set, which is
// Keyryx's published set for the working key and, during the overlap, the file
// key's public half (invariant 27). Only public members are built, by
// `delegation.FromPublic`'s signature, so a private key cannot reach this
// response (invariant 9).
//
// In file mode the answer says how long it may be cached (invariant 32). A key
// set with no lifetime is cached by heuristic, for as long as a cache likes, and
// a rotation's publish-ahead can only be measured against a lifetime somebody
// stated. Keyryx mode serves Keyryx's set on Keyryx's schedule and states none.
func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	if s.Cfg.Signer != "keyryx" {
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int(FileKeySetMaxAge.Seconds())))
	}
	writeJSON(w, http.StatusOK, s.Signer.Public())
}

// FileKeySetMaxAge is the cache lifetime the file mode key set states. A
// rotation's publish-ahead is at least twice the larger of this and the slowest
// verifier's refresh, plus VOUCHRYX_JWKS_RELOAD_SECONDS (README, "Rotating the
// file key"), so this is at most half of it, keyryx's invariant 20.
const FileKeySetMaxAge = 60 * time.Second

// revocations is the list enforcement points poll, with no credential.
//
// `@decided 2026-10-04`: it stays public and carries only what a verifier
// needs to refuse a token (`revoke.PublicEntry`). Who revoked and why is the
// operator's record, in the event stream and the store, never in this answer
// (CLAUDE.md invariant 21).
func (s *Server) revocations(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"revocations": revoke.Public(s.Revs.Active(s.now())),
		// So a poller can tell a list it fetched from one it failed to fetch:
		// an empty list and an unreachable service look identical otherwise,
		// and one of them means every revoked token is live.
		"as_of": s.now().Unix(),
	})
}

// token dispatches on `grant_type`: RFC 8693 token exchange (unchanged since
// this handler had any other grant) and, since W3, RFC 7523's jwt-bearer
// grant for a Cross App Access ID-JAG (internal/xaa, tokenJWTBearer below).
// Parsing the form is shared, because both grants are the same wire shape,
// an ordinary form-encoded POST, and a body too large to read is the same
// refusal regardless of which grant it claims to be using.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	// Capped before anything reads it: a token-exchange request is a handful
	// of JWS strings, and a caller who can reach the port must not be able to
	// make this service read an arbitrarily large body before refusing it.
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		if isBodyTooLarge(err) {
			refuse(w, http.StatusRequestEntityTooLarge, "invalid_request", "body_too_large", nil)
			return
		}
		refuse(w, http.StatusBadRequest, "invalid_request", "unparseable_form", map[string]any{"detail": err.Error()})
		return
	}
	switch r.PostForm.Get("grant_type") {
	case GrantType:
		s.tokenExchange(w, r)
	case JWTBearerGrantType:
		s.tokenJWTBearer(w, r)
	case ClientCredentialsGrantType:
		s.tokenClientCredentials(w, r)
	default:
		refuse(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type_not_implemented", map[string]any{"asked_for": r.PostForm.Get("grant_type")})
	}
}

// tokenExchange is RFC 8693 token delegation, unchanged by W3: every test
// that exercised this body when it lived directly inside token still
// exercises the same code, now reached through the dispatch above.
func (s *Server) tokenExchange(w http.ResponseWriter, r *http.Request) {
	// The SUBJECT is the first argument, and it is `""` at every call site that
	// runs before a subject token has been verified. That is deliberate and it
	// is why this is a parameter rather than something captured: `emit` drops a
	// subjectless event, so `deny("")` is a refusal that reaches nobody, and a
	// reader has to see that at the call site rather than discover it here.
	//
	// It was captured until 2026-08-26, hardcoded to `""`, so EVERY refusal was
	// discarded, including the ones raised after `sub` was read off a token this
	// service had verified. The package doc below and CLAUDE.md invariant 5 both
	// promised the detail reaches the event stream "where an operator reads it
	// and an attacker cannot". The attacker half held. The operator half was
	// false for every refusal this service ever made.
	deny := func(sub, reason string, detail map[string]any) {
		s.emit("delegation_denied", sub, nil, merge(detail, map[string]any{"reason": reason}))
		refuse(w, http.StatusBadRequest, "invalid_grant", reason, detail)
	}
	// The scope variant of the same shape: RFC 8693 leaves `scope` to the
	// authorization server, and a caller that widened it past what its
	// subject token holds is refused with `invalid_scope` rather than
	// `invalid_grant`, because the two name different problems even though
	// both reach the record the same way.
	denyScope := func(sub, reason string, detail map[string]any) {
		s.emit("delegation_denied", sub, nil, merge(detail, map[string]any{"reason": reason}))
		refuse(w, http.StatusBadRequest, "invalid_scope", reason, detail)
	}
	// The audience variant, the same shape again: `invalid_target` is the OAuth
	// code for a target the server will not issue for. The record carries the
	// audience that was asked for; the response carries only the code.
	denyTarget := func(sub, reason string, detail map[string]any) {
		s.emit("delegation_denied", sub, nil, merge(detail, map[string]any{"reason": reason}))
		refuse(w, http.StatusBadRequest, "invalid_target", reason, detail)
	}

	// The DPoP proof first: it costs least and it decides what the token is
	// bound to, so a request that cannot be bound is refused before anything
	// expensive is verified.
	proof := r.Header.Get("DPoP")
	if proof == "" {
		deny("", "no_dpop_proof", nil)
		return
	}
	// One reading of the clock for the whole exchange, taken before any check:
	// the `iat` stamped below is the instant the revocation list was asked, so a
	// removal or revocation that lands after the check covers the token issued
	// (invariant 35; the agent grant and Cross App Access read it once already).
	now := s.now()
	thumb, err := s.Proofs.Check(proof, r.Method, s.expectedHTU(r), now)
	if err != nil {
		deny("", "bad_dpop_proof", map[string]any{"detail": err.Error()})
		return
	}

	subject, subIss, err := s.verifyInput(r.PostForm.Get("subject_token"), now)
	if errors.Is(err, errNotYetValid) {
		deny("", "subject_not_yet_valid", map[string]any{"detail": err.Error()})
		return
	}
	if err != nil {
		deny("", "bad_subject_token", map[string]any{"detail": err.Error()})
		return
	}
	sub, _ := subject["sub"].(string)
	if sub == "" {
		deny("", "token_names_no_subject", nil)
		return
	}

	// The chain the SUBJECT token already carries, read before anything else
	// is decided about it: it names the current HOLDER (the last actor, the
	// agent a refusal from here is filed under) and every party the revocation
	// list is asked about. Read with `ReadAct` so a chain that arrived from
	// another exchange keeps its direction: RFC 8693 nests current-first and
	// the estate records root-first, and a reversal here would produce a token
	// that verifies and lies.
	var prior []string
	if raw, ok := subject["act"]; ok {
		var act delegation.Act
		if b, err := json.Marshal(raw); err == nil {
			_ = json.Unmarshal(b, &act)
		}
		if prior, err = delegation.ReadAct(&act); err != nil {
			deny("", "bad_delegation_chain", map[string]any{"detail": err.Error()})
			return
		}
	}
	holder := ""
	if len(prior) > 0 {
		holder = prior[len(prior)-1]
	}

	// A BOUND subject token is exchanged only by its holder. RFC 9449 makes
	// a token carrying `cnf.jkt` useless to anyone but the key's holder, and
	// this door is not the one place in the estate where that stops being
	// true: a lifted token presented with a fresh proof from another key
	// would otherwise come back bound to the thief's key, which is a bearer
	// token with an extra step. Until 2026-09-17 nothing here compared the
	// two. A hand-off to another party is the holder's act (it presents, and
	// the delegate's key comes from the delegate's own credential, below).
	subjectJKT := confirmationKey(subject)
	if subjectJKT != "" && subjectJKT != thumb {
		deny(holder, "subject_key_mismatch", map[string]any{"bound_to": subjectJKT, "presented": thumb})
		return
	}
	// An UNBOUND subject token has no key for the presenter to be checked against.
	// Nothing else in this path stands in for that check, so the only thing that
	// may let one through is the operator's marker on its issuer (invariant 26).
	// Any other unbound token is a bearer token: a captured copy exchanges for
	// anyone holding any key.
	if subjectJKT == "" && !s.Cfg.IssuesUnbound(subIss) {
		deny(holder, "subject_unbound", map[string]any{"iss": subIss})
		return
	}

	// A REVOKED subject token issues nothing. The list every enforcement point
	// polls was not consulted by the door that issues, so a revoked token could
	// be exchanged into a fresh one the list did not name (found 2026-09-17).
	// Every party in the chain is asked about, root first, because a subject
	// revocation names a party wherever it stands; an input with no `jti` or
	// no `iat` (an IdP's token) is asked about with the empty id and the
	// epoch, which matches every subject entry naming it, fail closed. The
	// `iat` asked about is never later than this instant (issuedNoLaterThan):
	// an identity provider whose clock runs ahead would otherwise date its
	// token past a revocation made here before it, and the list would never
	// cover it, nor the delegation exchanged from it.
	subJTI, _ := subject["jti"].(string)
	subIAT := s.askedIssuedAt(subject, subIss, now)
	if e, ok := s.Revs.RevokedAny(subJTI, append([]string{sub}, prior...), subIAT, now); ok {
		deny(holder, "subject_revoked", map[string]any{
			"jti": e.JTI, "subject": e.Subject, "actor": e.Actor, "reason": e.Reason,
		})
		return
	}

	actor, actorIss, err := s.verifyInput(r.PostForm.Get("actor_token"), now)
	if errors.Is(err, errNotYetValid) {
		deny(holder, "actor_not_yet_valid", map[string]any{"detail": err.Error()})
		return
	}
	if err != nil {
		deny(holder, "bad_actor_token", map[string]any{"detail": err.Error()})
		return
	}
	actorSub, _ := actor["sub"].(string)
	if actorSub == "" {
		deny(holder, "token_names_no_subject", nil)
		return
	}
	// An actor credential names ONE party. A delegation token carrying its own
	// `act` is not that, and accepting one here would let a chain be spliced
	// into another chain past the depth and cycle rules the record enforces.
	if _, carriesChain := actor["act"]; carriesChain {
		deny(actorSub, "actor_token_is_a_delegation", nil)
		return
	}
	// A REVOKED actor credential issues nothing either (invariant 25). The
	// subject token was always asked (invariant 14); the actor's was not, so an
	// agent revoked while one of its own five-minute credentials was still
	// unexpired could present it here and come away with a delegation minted
	// AFTER the revocation, which the list does not cover: a revocation
	// laundered through the exchange. An actor token with no jti or iat is
	// asked with the empty id and the epoch, fail closed, invariant 14's rule,
	// and with an `iat` never later than this instant, the same clamp.
	actorJTI, _ := actor["jti"].(string)
	actorIAT := s.askedIssuedAt(actor, actorIss, now)
	if e, ok := s.Revs.RevokedAny(actorJTI, []string{actorSub}, actorIAT, now); ok {
		deny(actorSub, "actor_revoked", map[string]any{"jti": e.JTI, "subject": e.Subject, "actor": e.Actor, "reason": e.Reason})
		return
	}
	// And nothing is delegated to or from a banned party, wherever it would
	// stand in the chain (invariant 25). Asked about tokens minted after the
	// ban as much as before it: the ban's own revocation half covers the
	// latter, and only this covers the former.
	if e, ok := s.Revs.Banned(append(append([]string{sub}, prior...), actorSub)); ok {
		deny(actorSub, "party_banned", map[string]any{"subject": e.Subject})
		return
	}
	// Nor for an agent whose removal the list has not taken yet (invariant 35):
	// the list does not refuse it, and the retry is dated at the removal, so a
	// delegation minted now would outlive the removal. Each token is asked
	// with its own iat, as the list asks it.
	if id, reason, ok := s.removalPending(append([]string{sub}, prior...), subIAT); ok {
		deny(holder, reason, map[string]any{"subject": id})
		return
	}
	if id, reason, ok := s.removalPending([]string{actorSub}, actorIAT); ok {
		deny(actorSub, reason, map[string]any{"subject": id})
		return
	}

	// WHOSE KEY THE RESULT IS BOUND TO. The key comes from the actor's own
	// verified credential, never from a request field and never from the proof
	// alone:
	//   - hand-off (bound subject, presented by its holder): the delegate's
	//     own credential must carry `cnf.jkt` (RFC 9449 section 6) and the
	//     result binds to it; without one the holder would mint a token
	//     naming the delegate but bound to its own key, the delegator wearing
	//     the delegate's name;
	//   - first hop: the presenter IS the actor and must prove the key its
	//     credential names, so the proof must match it.
	// An actor credential that names no key is refused on either path
	// (invariant 31). On a first hop it used to bind the result to the proof's
	// key, which made an identity provider's token naming an agent a bearer
	// credential: whoever captured it exchanged it with any key they held.
	actorJKT := confirmationKey(actor)
	if actorJKT == "" {
		deny(actorSub, "actor_credential_unbound", nil)
		return
	}
	if subjectJKT == "" && actorJKT != thumb {
		deny(actorSub, "actor_key_mismatch", map[string]any{"bound_to": actorJKT, "presented": thumb})
		return
	}
	outJKT, cnfSource := actorJKT, "actor_token"

	// The audience this token is issued FOR: the caller's `audience` if it named
	// one, else this service's own issuer. It must be on the operator's
	// allow-list (VOUCHRYX_ALLOWED_AUDIENCES, or the issuer alone when that is
	// unset). Checked before anything is signed, because `aud` is the claim a
	// verifier acts on to decide where a delegation may be spent (F-013).
	aud := firstNonEmpty(r.PostForm.Get("audience"), s.Cfg.Issuer)
	if !s.Cfg.AllowsAudience(aud) {
		denyTarget(actorSub, "audience_not_allowed", map[string]any{"audience": aud})
		return
	}

	chain, err := delegation.Extend(prior, actorSub)
	if err != nil {
		deny(actorSub, "bad_delegation_chain", map[string]any{"detail": err.Error()})
		return
	}
	act, err := delegation.BuildAct(chain)
	if err != nil {
		deny(actorSub, "bad_delegation_chain", map[string]any{"detail": err.Error()})
		return
	}

	jti, err := newJTI()
	if err != nil {
		// A 500 with nothing anywhere is the worst of the set: the caller is
		// told to retry and the operator is told nothing at all.
		refuse(w, http.StatusInternalServerError, "server_error", "no_random_for_jti", map[string]any{"detail": err.Error()})
		return
	}
	claims := map[string]any{
		"iss": s.Cfg.Issuer,
		"sub": sub,
		"aud": aud,
		"iat": now.Unix(),
		"exp": now.Add(s.Cfg.TTL).Unix(),
		"jti": jti,
		"act": act,
		// RFC 9449 section 6: the token is bound to a key somebody proved or
		// an issuer attested (`outJKT`, above). Without this the whole exchange
		// issues bearer tokens.
		"cnf": map[string]any{"jkt": outJKT},
	}
	// The unit and org a delegation is billed to come from the agent's OWN
	// credential, minted by this service (invariant 24), never from an
	// identity provider's token, which may say anything about either.
	if s.isOwnAgentToken(actorIss, r.PostForm.Get("actor_token")) {
		for _, k := range []string{"unit", "org"} {
			if v, ok := actor[k].(string); ok && v != "" {
				claims[k] = v
			}
		}
	}
	// V2: a caller may only NARROW scope, never widen it. RFC 8693 section 2.1
	// leaves `scope` to the authorization server, and copying the request's
	// scope into the issued token unchecked would let a subject token scoped
	// `read` exchange into a delegation scoped `read write admin`.
	if scope := r.PostForm.Get("scope"); scope != "" {
		held, _ := subject["scope"].(string)
		requested, heldSet := strings.Fields(scope), strings.Fields(held)
		if !scopeIsSubsetOf(requested, heldSet) {
			denyScope(actorSub, "scope_widened", map[string]any{
				"requested": requested,
				"held":      heldSet,
			})
			return
		}
		claims["scope"] = scope
	} else if held, _ := subject["scope"].(string); held != "" {
		// No request: the scope follows the token. RFC 8693 section 2.2.1
		// reads an omitted `scope` as identical to the subject's, and a token
		// that dropped it on the way would widen what the subject held to
		// whatever a consumer reads absence as (found 2026-09-17).
		claims["scope"] = held
	}

	// The RECORD's chain is not the RFC's: `act` holds actors only, and
	// agent-passport's `on_behalf_of` is root-first WITH the subject at its
	// head. Handing `chain` straight to the event would write a delegation with
	// the human missing from it. Built before signing, so a token this refuses
	// is never signed at all.
	recorded, err := delegation.Chain(sub, act)
	if err != nil {
		deny(actorSub, "bad_delegation_chain", map[string]any{"detail": err.Error()})
		return
	}

	signed, ok := s.signOrRefuse(w, "JWT", claims)
	if !ok {
		return
	}

	// The ACTOR, not the subject: this record is about the agent that received
	// the authority, and `recorded` already carries the whole chain root-first
	// with the human at its head, so nothing is lost by not repeating it here.
	issued := map[string]any{
		"jti":            jti,
		"cnf_jkt":        outJKT,
		"cnf_source":     cnfSource,
		"subject_issuer": subIss,
		"expires_at":     now.Add(s.Cfg.TTL).Unix(),
		"chain_depth":    len(chain),
	}
	if subJTI != "" {
		issued["subject_jti"] = subJTI
	}
	// The subject carried no key, and its issuer is marked as one that sends
	// such tokens. The token is bound to the key the actor's credential names,
	// which the presenter proved; this only records that the subject itself was
	// not bound (invariant 26).
	if subjectJKT == "" {
		issued["subject_unbound"] = true
	}
	s.emit("delegation_issued", actorSub, recorded, issued)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":      signed,
		"issued_token_type": TokenType,
		"token_type":        "DPoP",
		"expires_in":        int(s.Cfg.TTL.Seconds()),
	})
}

// verifyInput checks one input token against the issuer it names.
//
// The issuer is looked up by the token's OWN `iss` and then the token is
// verified against that issuer's keys, which is the right order: trying every
// trusted issuer's keys in turn would mean one compromised issuer could mint
// tokens claiming to be from any of the others.
//
// now is the exchange's one reading of the clock. A token whose `iat` sits
// more than InputMaxSkew ahead of it, or whose `nbf` does (or is not a
// NumericDate at all), is refused with errNotYetValid: the bound the agent
// grant and Cross App Access already hold their own assertions to. The same
// for an `iat` that is present and cannot be read as a date.
func (s *Server) verifyInput(token string, now time.Time) (map[string]any, string, error) {
	if token == "" {
		return nil, "", fmt.Errorf("no token")
	}
	iss, err := unverifiedIssuer(token)
	if err != nil {
		return nil, "", err
	}
	issuer, ok := s.Cfg.FindIssuer(iss)
	if !ok {
		return nil, "", fmt.Errorf("issuer not trusted")
	}
	claims, err := delegation.VerifyToken(token, issuer.Keys)
	if err != nil {
		return nil, "", err
	}
	if !audienceMatches(claims["aud"], issuer.Audience) {
		return nil, "", fmt.Errorf("audience")
	}
	exp, ok := asUnix(claims["exp"])
	if !ok {
		// A token with no expiry is a permanent credential, and exchanging one
		// for a short-lived token would launder it into something that looks
		// disciplined.
		return nil, "", fmt.Errorf("no exp")
	}
	if now.Unix() >= exp {
		return nil, "", fmt.Errorf("expired")
	}
	// Compared as whole seconds, never through time.Unix, and only once the
	// value has been read as a date at all (internal/numericdate): a huge
	// value once wrapped negative on the way and passed the bound.
	latest := now.Unix() + int64(InputMaxSkew/time.Second)
	for _, claim := range []string{"iat", "nbf"} {
		raw, present := claims[claim]
		if !present {
			continue
		}
		if v, ok := asUnix(raw); !ok || v > latest {
			return nil, "", fmt.Errorf("%w: %s %q is not a date within %s of this clock", errNotYetValid, claim, fmt.Sprint(raw), InputMaxSkew)
		}
	}
	return claims, iss, nil
}

// InputMaxSkew is how far ahead of this clock an input token's `iat` or `nbf`
// may sit: the same 60 seconds internal/agents.MaxSkew and internal/xaa.MaxSkew
// allow, so no grant is looser than another about the same identity provider.
const InputMaxSkew = 60 * time.Second

// errNotYetValid is an input token dated beyond InputMaxSkew ahead of this
// clock, by `iat` or by `nbf`. The exchange names it apart from every other
// failure of an input token, in the operator's log only (invariant 5).
var errNotYetValid = errors.New("not yet valid")

// askedIssuedAt is the `iat` the revocation list and the pending removals are
// asked about for an input token (invariant 14).
//
// Never later than now, because a token cannot have been issued after the
// instant it is read here. And for a token from ANOTHER issuer, the skew
// earlier still: that issuer's clock may run up to InputMaxSkew ahead of this
// one (verifyInput allows exactly that), so the real moment it minted the
// token can be that much before the `iat` it wrote. Asked with the `iat`
// alone, or with `min(iat, now)` alone, a token minted shortly before a
// revocation by an issuer running ahead escaped it from the second after the
// revocation on, and so did the delegation exchanged from it. The price,
// decided: a foreign token minted within the skew after a subject revocation
// is refused too (invariant 7 for foreign tokens starts the skew after the
// revocation). This service's own tokens carry its own clock and are asked
// with `min(iat, now)`. A token with no `iat` is asked with the epoch, fail
// closed, as before.
func (s *Server) askedIssuedAt(claims map[string]any, iss string, now time.Time) int64 {
	iat, _ := asUnix(claims["iat"])
	iat = min(iat, now.Unix())
	if iss != s.Cfg.Issuer {
		iat -= int64(InputMaxSkew / time.Second)
	}
	return iat
}

// unverifiedIssuer reads `iss` from an unverified token, to choose which keys
// to verify it with. Named `unverified` because that is what it is: nothing
// read here is trusted, and the only use of the value is a lookup that either
// finds a configured issuer or refuses.
func unverifiedIssuer(token string) (string, error) {
	parts := splitThree(token)
	if parts == nil {
		return "", fmt.Errorf("not a jws")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("not a jws")
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.Iss == "" {
		return "", fmt.Errorf("no iss")
	}
	return claims.Iss, nil
}

type revokeBody struct {
	JTI          string `json:"jti"`
	Subject      string `json:"subject"`
	Actor        string `json:"actor"`
	Reason       string `json:"reason"`
	ExpiresInSec int    `json:"expires_in_seconds"`
	// Ban makes this subject revocation also a standing refusal to issue
	// anything naming the subject, until /v1/revoke/lift (invariant 25).
	Ban bool `json:"ban"`
}

// revokeHandler is the thing that ends an agent's authority. V1 hardened it
// against the finding that anyone who could reach the port could revoke any
// `jti` or any `subject`, ending every live delegation in the estate.
//
// Authorization is decided BEFORE the body is parsed, on purpose: the same
// rule scopyx's door and trailryx's ingest gate follow, that a parser must
// not be reachable by a caller holding no credential. Before this ordering,
// an unauthenticated caller still had its JSON body decoded, and could push
// up to 64KiB through that decoder on every request with no key at all. The
// body is still capped with MaxBytesReader ahead of everything else, and an
// AUTHORISED caller with an oversized body still gets 413; what changed is
// that an unauthorised one now never reaches the decoder to find out.
func (s *Server) revokeHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

	// Fail closed, never open: with no key configured, this route refuses
	// every call rather than accepting one from whoever can reach the port.
	if len(s.Cfg.RevokeKeys) == 0 {
		refuse(w, http.StatusForbidden, "access_denied", "revocation_disabled", nil)
		return
	}
	keyActor, key, ok := s.authorizeRevoke(r)
	if !ok {
		// The SAME answer for "no header" and "wrong key": a refusal that told
		// the two apart would let a caller learn something about which keys
		// exist without ever holding one.
		refuse(w, http.StatusUnauthorized, "invalid_client", "revocation_not_authorised", nil)
		return
	}

	var body revokeBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		if isBodyTooLarge(err) {
			refuse(w, http.StatusRequestEntityTooLarge, "invalid_request", "body_too_large", nil)
			return
		}
		refuse(w, http.StatusBadRequest, "invalid_request", "unreadable_revocation_body", map[string]any{"detail": err.Error()})
		return
	}
	// From here every answer is recorded in the audit journal (invariant 39):
	// the caller holds a key and named what it asked for. A refusal changed
	// nothing, so its record is best effort (auditRefused).
	rec := audit.Record{
		Action: revokeAction(body.Ban), JTI: body.JTI, Subject: body.Subject,
		Actor: body.Actor, Reason: body.Reason, Key: keyActor,
	}
	refused := func(status int, code, why string, detail map[string]any) {
		s.auditRefused(rec, why)
		refuse(w, status, code, why, detail)
	}

	// The same two fields the tokenfuse declassify endpoint requires, for the
	// same reason: a revocation with no actor and no reason is an outage
	// somebody has to reconstruct from timing.
	if body.Actor == "" || body.Reason == "" {
		refused(http.StatusBadRequest, "invalid_request", "revocation_names_no_actor_or_reason", nil)
		return
	}
	if body.JTI == "" && body.Subject == "" {
		refused(http.StatusBadRequest, "invalid_request", "revocation_names_nobody", nil)
		return
	}
	if err := banRefusal(body); err != nil {
		refused(http.StatusBadRequest, "invalid_request", "ban_names_a_subject_only", map[string]any{"detail": err.Error()})
		return
	}
	// A scoped key does only what it names, for the subjects its prefix covers,
	// and never by jti (invariant 30). Asked before anything is written.
	right := config.RevokeRightRevoke
	if body.Ban {
		right = config.RevokeRightBan
	}
	if why := key.Refusal(right, body.Subject, body.JTI != ""); why != "" {
		refused(http.StatusForbidden, "access_denied", why, map[string]any{"subject": body.Subject, "key": keyActor})
		return
	}
	now := s.now()
	// Compared BEFORE the multiplication, not after: the same overflow
	// invariant 16 closed on VOUCHRYX_TTL_SECONDS, on expires_in_seconds
	// instead (2026-09-17 review, second pass). 20211507185753197
	// multiplied into a time.Duration wraps to about 512ns, which is
	// neither <= 0 nor > MaxTTL, so an entry that expires in the same
	// second it is created used to pass with a 200 {"revoked":true}: the
	// answer said revoked and nothing was, by the time anyone could poll
	// for it.
	if body.ExpiresInSec > int(config.MaxTTL/time.Second) {
		refused(http.StatusBadRequest, "invalid_request", "revocation_ttl_too_long", map[string]any{"expires_in_seconds": body.ExpiresInSec})
		return
	}
	ttl := time.Duration(body.ExpiresInSec) * time.Second
	if ttl <= 0 {
		// An entry only has to outlive the longest token it could match.
		ttl = config.MaxTTL
	}
	e := revoke.Entry{
		JTI:     body.JTI,
		Subject: body.Subject,
		Expires: now.Add(ttl).Unix(),
		Actor:   body.Actor,
		Reason:  body.Reason,
		Ban:     body.Ban,
	}
	if body.Subject != "" {
		e.IssuedBefore = now.Unix()
	}
	rec.IssuedBefore, rec.Expires = e.IssuedBefore, e.Expires
	listErr, storeErr, auditErr := s.recordRevocation(e, rec, key)
	if errors.Is(listErr, revoke.ErrScopeBansFull) {
		// The prefix holds as many standing bans as it may, for good: only a
		// lift, or a bare key, frees room, which the log says apart from the
		// hourly share.
		refused(http.StatusServiceUnavailable, "temporarily_unavailable", "revocation_scope_bans_full", map[string]any{"detail": listErr.Error(), "key": keyActor})
		return
	}
	if errors.Is(listErr, revoke.ErrScopeFull) {
		// The key's own share is used up, the list is not: the operator's
		// key can still revoke, and the log says which of the two it was.
		refused(http.StatusServiceUnavailable, "temporarily_unavailable", "revocation_scope_full", map[string]any{"detail": listErr.Error(), "key": keyActor})
		return
	}
	if listErr != nil {
		// A caller who cannot revoke because the list is full must be told
		// something different from "your revocation is malformed": this is
		// the operator's own list under load, not a bad request.
		refused(http.StatusServiceUnavailable, "temporarily_unavailable", "revocation_list_full", map[string]any{"detail": listErr.Error(), "key": keyActor, "scoped": key.Scoped})
		return
	}
	if auditErr != nil {
		log.Printf("vouchryx: the %s of subject=%q jti=%q is in force and NOT in %s: %v",
			rec.Action, body.Subject, body.JTI, audit.Var, auditErr)
	}
	s.emit("delegation_revoked", body.Subject, nil, map[string]any{
		"jti":        body.JTI,
		"subject":    body.Subject,
		"actor":      body.Actor,
		"reason":     body.Reason,
		"expires":    e.Expires,
		"revoked_by": keyActor,
		"durable":    s.Store != nil && storeErr == nil,
		"ban":        body.Ban,
	})
	if storeErr != nil {
		// In force in this process and not on disk. The list keeps it, because
		// a revocation that could not be written is still a revocation and
		// removing it would fail open. The caller is not told success, because
		// only a durable revocation survives the restart that would reopen the
		// incident.
		refuse(w, http.StatusServiceUnavailable, "temporarily_unavailable", "revocation_not_durable",
			map[string]any{"detail": storeErr.Error()}, inForce(body.Ban, e, false))
		return
	}
	if auditErr != nil {
		// In force, and on the store, and the record of who did it is not
		// kept. The revocation stays, because ending an authority must never
		// wait on its paperwork; the caller is not told success, because the
		// record is part of what was asked for (invariant 39).
		refuse(w, http.StatusServiceUnavailable, "temporarily_unavailable", "audit_not_durable",
			map[string]any{"detail": auditErr.Error()}, inForce(body.Ban, e, s.Store != nil))
		return
	}
	log.Printf("vouchryx: revoked: jti=%q subject=%q actor=%q reason=%q revoked_by=%q ban=%v",
		body.JTI, body.Subject, body.Actor, body.Reason, keyActor, body.Ban)
	answer := map[string]any{"revoked": true, "expires": e.Expires}
	if body.Ban {
		// Said in the answer, because a ban without a store is forgotten by a
		// restart and the operator stopping an agent must know which one this was.
		answer["banned"] = true
		answer["durable"] = s.Store != nil
	}
	writeJSON(w, http.StatusOK, answer)
}

// authorizeRevoke reads the caller's bearer key and matches it against every
// configured VOUCHRYX_REVOKE_KEYS entry.
//
// The comparison is constant-time and length-gated: length is compared first
// (a length mismatch is still a refusal, decided before any byte comparison),
// then `subtle.ConstantTimeCompare` on the equal-length remainder, so neither
// the length check nor the content check gives a caller a timing signal about
// which configured key, if any, is closest to what they presented.
//
// On a match, the returned actor is a fingerprint of the key, never the key
// itself: "key:" plus the first 12 hex characters of sha256(key), the same
// shape tokenfuse's `key_actor` uses, so the record can name the credential
// that acted without ever holding it. The matched entry comes back too: the
// caller asks its Refusal before acting (invariant 30).
func (s *Server) authorizeRevoke(r *http.Request) (keyActor string, key config.RevokeKey, ok bool) {
	presented, hasHeader := bearerToken(r)
	if !hasHeader {
		return "", config.RevokeKey{}, false
	}
	for _, k := range s.Cfg.RevokeKeys {
		if len(k.Key) != len(presented) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(k.Key), []byte(presented)) == 1 {
			return "key:" + keyFingerprint(k.Key), k, true
		}
	}
	return "", config.RevokeKey{}, false
}

func bearerToken(r *http.Request) (token string, ok bool) {
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) {
		return "", false
	}
	return strings.TrimSpace(strings.TrimPrefix(auth, prefix)), true
}

// keyFingerprint is the first 12 hex characters of sha256(key): stable across
// restarts, and it names which key acted without the record ever holding the
// bearer secret itself.
func keyFingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:6])
}

// isBodyTooLarge reports whether err is (or wraps) the error
// http.MaxBytesReader produces once its limit is crossed, so that case can be
// told apart from an ordinary malformed body and answered 413 rather than 400.
func isBodyTooLarge(err error) bool {
	var tooLarge *http.MaxBytesError
	return errors.As(err, &tooLarge)
}

// scopeIsSubsetOf reports whether every requested scope is in the held set.
// An empty requested set is trivially a subset of anything, including nothing
// held; a non-empty requested set against nothing held is never a subset,
// which is what refuses a caller whose subject token carries no `scope` claim
// at all.
func scopeIsSubsetOf(requested, held []string) bool {
	if len(requested) == 0 {
		return true
	}
	if len(held) == 0 {
		return false
	}
	heldSet := make(map[string]bool, len(held))
	for _, s := range held {
		heldSet[s] = true
	}
	for _, s := range requested {
		if !heldSet[s] {
			return false
		}
	}
	return true
}

// isAgentID is SPEC 6.1's constraint on `agent_id`, and the `claimed:` prefix is
// deliberately NOT accepted: this service establishes the names it records by
// verifying a token, so a claimed one here would be this service marking its own
// verified fact as unverified.
func isAgentID(s string) bool { return agentIDRe.MatchString(s) }

var agentIDRe = regexp.MustCompile(`^agent://[a-z0-9.-]+/[a-z0-9._/-]+$`)

// emit writes one agent-event, and never fails the request when it cannot.
//
// Fail-open on the record, deliberately and in one direction only: a service
// that refused to issue because it could not write a line would turn a full
// disk into an estate-wide outage. What it must never do is the reverse, issue
// and then decide not to record, which is why every emit sits after the decision
// and before the response.
func (s *Server) emit(kind, agentID string, chain []string, data map[string]any) {
	if s.Events == nil {
		return
	}
	if !isAgentID(agentID) {
		// SPEC 6.1 constrains `agent_id` to `agent://<domain>/<path>`, and this
		// guard was `agentID == ""` until 2026-08-26, so a subject that was
		// merely NOT AN AGENT went straight through. The canonical exchange is a
		// human delegating to an agent, so `user://acme/alice` reached the file
		// and the estate's own `agent-conform` refused every line of it.
		//
		// Nothing is invented to fill the gap and nothing malformed is written.
		// An event with no agent to file it under is not recorded here, and the
		// caller's own logs and the revocation list are where those live. That
		// is the same position trailryx takes about `policy_updated`: an action
		// that is not an agent's does not become part of some agent's history.
		return
	}
	_ = s.Events.Write(event.Event{
		Schema:     "taipanbox.dev/agent-event/v0.2",
		TS:         s.now().UTC().Format(time.RFC3339),
		Source:     Source,
		Type:       kind,
		AgentID:    agentID,
		Severity:   severityFor(kind),
		OnBehalfOf: chain,
		Data:       data,
	})
}

// severityFor is fixed per type here, exactly as it is in tokenfuse's own
// crate, so no call site can pick one: a severity a caller chooses drifts
// between call sites, and every downstream count of "how many high events"
// then measures who wrote the call rather than what happened.
func severityFor(kind string) string {
	switch kind {
	case "delegation_denied", "delegation_revoked":
		return "high"
	default:
		// An issued delegation is this service working. Paging for the design
		// succeeding is how an operator learns to filter the sender, which
		// tokenfuse recorded about its own `breaker_tripped` on 2026-08-03.
		return "info"
	}
}

func newJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// confirmationKey reads `cnf.jkt` (RFC 9449 section 6) off verified claims, or
// "" for a token that carries none: `cnf` without `jkt` counts as unbound.
func confirmationKey(claims map[string]any) string {
	cnf, ok := claims["cnf"].(map[string]any)
	if !ok {
		return ""
	}
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

// asUnix reads a numeric claim as a Unix second; false when it is absent or
// not a number.
func asUnix(v any) (int64, bool) {
	return numericdate.Read(v)
}

// expectedHTU is the `htu` (RFC 9449 section 4.2) a DPoP proof on this
// request must carry: the configured issuer, not the socket this process
// happens to be listening on.
//
// Behind a TLS terminator or any reverse proxy this service sees http and an
// internal host, so building the expected htu from r.TLS and r.Host (as this
// used to) refused every honest proof, minted for the public URL the client
// actually called, with bad_dpop_proof (found by the 2026-09-17 review).
// VOUCHRYX_ISSUER is already this service's public identity, and
// config.FromEnv now requires it to parse as an absolute URL for exactly this
// use, so it is the base here instead.
//
// r.URL.Path, not r.URL.EscapedPath(): fine only because this service's
// routes are all literal (Routes, above), so Go 1.27's mux has already
// decoded and normalised the request onto one of those exact strings before
// this ever runs (a request for /v1/%74oken is served as /v1/token, and
// /v1%2Ftoken 404s rather than reaching a handler at all). A future route
// with a path parameter would not get that for free and must not inherit
// this choice without checking it.
func (s *Server) expectedHTU(r *http.Request) string {
	return strings.TrimRight(s.Cfg.Issuer, "/") + r.URL.Path
}

func audienceMatches(aud any, want string) bool {
	if want == "" {
		// An issuer with no audience matches nothing. Startup refuses that
		// configuration (internal/config, naming the issuer); this keeps the
		// matcher from agreeing with it if it were ever reached (F-013).
		return false
	}
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		for _, one := range v {
			if s, ok := one.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// refuse is the ONLY way a request leaves this service unhappy.
//
// # Two channels, because they answer to two different people
//
// The RESPONSE stays what it always was: a coarse OAuth code and nothing about
// which check failed. Told which of eight checks failed, an attacker walks them
// one at a time, so the response must not narrate.
//
// The OPERATOR is the other half of that sentence, and it was false. Measured
// 2026-08-26 against a running instance: after a refused exchange the events
// file was zero bytes and the service log said nothing at all. Five of the nine
// `deny` sites pass an empty subject, which `emit` correctly drops because SPEC
// 6.1 will not have a non-agent `agent_id`; and six further refusal paths never
// reached `deny` at all, two of them 500s. An operator whose issuer was
// refusing every exchange, or failing outright, had nothing to read anywhere.
//
// Dropping the EVENT is still right and is unchanged: inventing an `agent_id`
// to file a refusal under would put a fiction in an agent's history. What was
// missing was the second channel, and a log line is it. It reaches the operator,
// it reaches nobody else, and it needs no identity to exist.
//
// `reason` is the same vocabulary the events use, so one grep answers the
// question across both channels.
//
// said, when given, is added to the answer beside the error: a refusal of an
// action that is nevertheless in force (a revocation the disk or the journal
// did not take) says so, so a caller does not repeat what was done.
func refuse(w http.ResponseWriter, status int, code, reason string, detail map[string]any, said ...map[string]any) {
	answer := map[string]any{}
	for _, m := range said {
		for k, v := range m {
			answer[k] = v
		}
	}
	answer["error"] = code
	if len(detail) > 0 {
		keys := make([]string, 0, len(detail))
		for k := range detail {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%v", k, detail[k]))
		}
		log.Printf("vouchryx: refused (%s): %s [%s]", code, reason, strings.Join(parts, " "))
		writeJSON(w, status, answer)
		return
	}
	log.Printf("vouchryx: refused (%s): %s", code, reason)
	writeJSON(w, status, answer)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// signOrRefuse signs claims through the server's signer, as a JWS whose header
// typ is typ (invariant 27). With no certified key the answer is a refusal and no
// token; any other failure is a server error. ok is false when a refusal was
// written.
func (s *Server) signOrRefuse(w http.ResponseWriter, typ string, claims map[string]any) (string, bool) {
	tok, err := signer.JWS(s.Signer, typ, claims)
	if err != nil {
		if errors.Is(err, signer.ErrNotCertified) {
			refuse(w, http.StatusServiceUnavailable, "temporarily_unavailable", signingReason(err), map[string]any{"detail": err.Error()})
			return "", false
		}
		refuse(w, http.StatusInternalServerError, "server_error", "signing_failed", map[string]any{"detail": err.Error()})
		return "", false
	}
	return tok, true
}

// signingReason is the reason a signer that holds no usable key gives for
// refusing: no key certified, or a key whose statement does not verify.
func signingReason(err error) string {
	if errors.Is(err, signer.ErrUnverified) {
		return "signing_statement_not_verified"
	}
	return "no_certified_signing_key"
}

func merge(a, b map[string]any) map[string]any {
	out := make(map[string]any, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func splitThree(token string) []string {
	parts := make([]string, 0, 3)
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
			if len(parts) == 2 {
				break
			}
		}
	}
	if len(parts) != 2 {
		return nil
	}
	return append(parts, token[start:])
}

// inForce is what a refused answer says of a revocation that was made anyway:
// it is on the list, the doors refuse what it names, and repeating it changes
// nothing (revoke.List.Add takes the same revocation once).
func inForce(ban bool, e revoke.Entry, durable bool) map[string]any {
	said := map[string]any{"revoked": true, "expires": e.Expires, "durable": durable}
	if ban {
		said["banned"] = true
	}
	return said
}
