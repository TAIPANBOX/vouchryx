package api

import (
	"errors"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/vouchryx/internal/agents"
	"github.com/TAIPANBOX/vouchryx/internal/audit"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/peerlist"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
	"github.com/TAIPANBOX/vouchryx/internal/signer"
)

// RevocationListContentType is what GET /v1/revocations.jws answers with: a
// compact JWS, RFC 7515's `application/jose`.
const RevocationListContentType = "application/jose"

// PeerActor and PeerReason are the audit half (invariant 6) of the revocation a
// peer's subject revocation is mirrored into here (invariant 37): who acted is
// this service on reading that site's signed list, and the operator who revoked
// is in that site's own record.
func PeerActor(iss string) string { return "vouchryx:peer:" + iss }

// PeerReason: see PeerActor.
const PeerReason = "revoked at the peer site"

// signedListCache is the one signed list per second (invariant 36): a list
// that differs from one already signed carries a later `as_of`, because a
// verifier holding two DIFFERENT lists with one `as_of` installs whichever a
// carrier hands it last (agent-stack-go invariant 37), and the one without the
// newer entry would win. So within a second the list already signed is served
// as it is, a change waits for the next second, and the first list a process
// signs is dated after the second it started in, so a restart in a later
// second cannot sign a second list for a moment the previous process already
// signed. Two starts inside one second still can (both date their first list
// the second after it), and so can a clock stepped back across a restart: the
// last moment signed is not kept beside the store.
type signedListCache struct {
	mu   sync.Mutex
	asOf int64
	jws  string
	// dropped is how many entries the last signed list left out, logged when
	// it changes rather than once a second.
	dropped int
	// tooLarge is the last second whose list was too large to serve: the
	// route is unauthenticated, so within that second the refusal is given
	// again without marshalling and signing the whole list once per request.
	tooLarge int64
}

// revocationsSigned is GET /v1/revocations.jws: the public list (invariant 21,
// the same members and nothing more) plus this service's `iss`, signed through
// internal/signer, for a peer site to read from a file its carrier writes.
// With no certified key it answers 503 through refuse, and a peer's held list
// ages into a refusal of this site's agents there, never an acceptance.
func (s *Server) revocationsSigned(w http.ResponseWriter, _ *http.Request) {
	jws, err := s.signList(s.now())
	if err != nil {
		reason := "revocation_list_not_signed"
		switch {
		case errors.Is(err, signer.ErrNotCertified):
			reason = signingReason(err)
		case errors.Is(err, errListTooLarge):
			reason = "revocation_list_too_large"
		}
		refuse(w, http.StatusServiceUnavailable, "temporarily_unavailable", reason, map[string]any{"detail": err.Error()})
		return
	}
	w.Header().Set("content-type", RevocationListContentType)
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(http.StatusOK)
	// The compact JWS and not a byte more: a verifier refuses anything outside
	// the base64url alphabet and the dots, a newline included.
	_, _ = w.Write([]byte(jws))
}

var errListTooLarge = errors.New("the signed revocation list would be larger than a peer may read")

// signList returns the signed list for now: the one already signed when now
// falls in or before its second, otherwise a new one dated now (or the second
// after the start, whichever is later). It signs a LIST, typ
// delegation.RevocationListTyp, and nothing else ever goes through it
// (scripts/one-signer-for-every-token.sh): a token signed here would skip
// every issuance check.
func (s *Server) signList(now time.Time) (string, error) {
	c := &s.signedList
	c.mu.Lock()
	defer c.mu.Unlock()
	asOf := now.Unix()
	if !s.Started.IsZero() && asOf <= s.Started.Unix() {
		asOf = s.Started.Unix() + 1
	}
	if c.jws != "" && asOf <= c.asOf {
		return c.jws, nil
	}
	if c.tooLarge != 0 && asOf <= c.tooLarge {
		return "", errListTooLarge
	}
	entries, dropped := signable(revoke.Public(s.Revs.Active(now)))
	if dropped != c.dropped {
		log.Printf("vouchryx: the signed revocation list leaves out %d entr(ies) a verifier could not read "+
			"(a subject with no moment, or a control character in an id); each matches no token", dropped)
		c.dropped = dropped
	}
	jws, err := signer.JWS(s.Signer, delegation.RevocationListTyp, map[string]any{
		"iss":         s.Cfg.Issuer,
		"as_of":       asOf,
		"revocations": entries,
	})
	if err != nil {
		return "", err
	}
	if len(jws) > delegation.MaxSnapshotBytes {
		c.tooLarge = asOf
		return "", errListTooLarge
	}
	c.asOf, c.jws = asOf, jws
	return jws, nil
}

// signable keeps the entries agent-stack-go's VerifyRevocationList reads (a
// token, or a subject with a positive moment, and ids with no control
// character): one it refuses would make the whole list unreadable at every
// peer, and every entry left out here matches no token anyway.
func signable(in []revoke.PublicEntry) ([]revoke.PublicEntry, int) {
	out := make([]revoke.PublicEntry, 0, len(in))
	for _, e := range in {
		ok := e.Expires > 0 && e.IssuedBefore >= 0 && printable(e.JTI) && printable(e.Subject) &&
			(e.JTI != "" || (e.Subject != "" && e.IssuedBefore > 0))
		if ok {
			out = append(out, e)
		}
	}
	return out, len(in) - len(out)
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// peerListRefusal asks the peer's signed list about a peer's assertion
// (invariant 36), after the key matched and before the ban list and the jti is
// spent: a refusal here leaves the holder its token. It returns the reason a
// refusal goes to the log under, or "" to go on.
func (s *Server) peerListRefusal(p *agents.Workload, parties []string, now time.Time) (string, map[string]any) {
	detail := map[string]any{"assertion_iss": p.Issuer, "assertion_jti": p.JTI}
	l, ok := s.PeerLists[p.Issuer]
	if !ok {
		if s.Cfg.PeerUnread(p.Issuer) {
			return "", nil
		}
		// Configuration that names a peer and wires no list: fail closed.
		return "peer_revocations_not_configured", detail
	}
	a := l.Check(p.JTI, parties, p.IssuedAt, now)
	if !a.Revoked {
		return "", nil
	}
	switch a.Basis {
	case delegation.BasisListed:
		return "peer_assertion_revoked", detail
	case delegation.BasisStale:
		detail["list_age_seconds"] = int64(a.Age / time.Second)
		return "peer_revocations_stale", detail
	default:
		return "peer_revocations_never_read", detail
	}
}

// PeerListPass is one read of one peer's file and what was mirrored from it.
type PeerListPass struct {
	peerlist.Read
	// Mirrored names the agents enrolled here whose peer subject revocation
	// is now on this site's list (invariant 37).
	Mirrored []string
	// Failed is a mirror the list could not take (it is full), with why; it is
	// tried again on every pass as of the moment it was first seen.
	Failed map[string]error
	// Durable is false when a mirror did not reach the store; StoreErr says why.
	Durable  bool
	StoreErr error
	// AuditErr is why the audit journal refused a mirror's line (invariant
	// 39); the mirror is in force all the same.
	AuditErr error
}

// peerMirrors is the mirrors the list has not taken yet. Its zero value is ready.
type peerMirrors struct {
	mu      sync.Mutex
	pending map[string]pendingMirror
}

type pendingMirror struct {
	iss string
	at  time.Time
}

// ReadPeerLists reads every peer's file again and mirrors each new peer
// subject revocation onto the agent the peer's subject is bound to here. This
// is the only way a peer's file is read (scripts/peer-exchange-asks-the-peer-list.sh):
// a read that skipped the mirror would leave what this site already issued the
// agent working at this site's doors until it expires.
func (s *Server) ReadPeerLists() []PeerListPass {
	// The moment a list is judged against (its as_of not too far ahead); the
	// mirror's moment is read for each peer after its list is installed.
	verifyAt := s.now()
	issuers := make([]string, 0, len(s.PeerLists))
	for iss := range s.PeerLists {
		issuers = append(issuers, iss)
	}
	sort.Strings(issuers)
	var out []PeerListPass
	for _, iss := range issuers {
		var keys delegation.Set
		if wl, ok := s.Cfg.FindWorkloadIssuer(iss); ok {
			keys = wl.Keys
		}
		r := s.PeerLists[iss].ReadSignedFile(keys, verifyAt)
		// Read after the install is visible: a request that passed the old
		// list read its clock before this, so its iat is at or before the
		// mirror's moment and the subject rule covers it (invariant 37).
		mirroredAt := s.now()
		pass := s.mirrorPeerRevocations(iss, r.New, mirroredAt)
		pass.Read = r
		if pass.Read.Noteworthy() || len(pass.Mirrored) > 0 || len(pass.Failed) > 0 {
			out = append(out, pass)
		}
	}
	return out
}

// mirrorPeerRevocations puts a subject revocation on this site's list for each
// new peer subject entry whose subject is bound here (Registry.ForWorkload),
// as of now: the moment it is first seen here, never the peer's own
// issued_before, because what this site issued from the peer's assertions
// before it learned is what must die, and that was issued on this clock. A
// jti entry is not mirrored: nothing here records which token was issued from
// which assertion. Mirrors the list refused are tried again first, each as of
// its own moment.
func (s *Server) mirrorPeerRevocations(iss string, fresh []delegation.Revocation, now time.Time) PeerListPass {
	out := PeerListPass{Durable: s.Store != nil}
	s.mirrors.mu.Lock()
	var retry []string
	for id, p := range s.mirrors.pending {
		if p.iss == iss {
			retry = append(retry, id)
		}
	}
	s.mirrors.mu.Unlock()
	sort.Strings(retry)
	for _, id := range retry {
		s.mirrors.mu.Lock()
		p := s.mirrors.pending[id]
		s.mirrors.mu.Unlock()
		if now.Sub(p.at) >= config.MaxTTL {
			s.dropMirror(id)
			continue
		}
		if s.mirrorOne(iss, id, p.at, &out) == nil {
			s.dropMirror(id)
		}
	}
	if s.Cfg.Agents == nil {
		return out
	}
	for _, e := range fresh {
		a, ok := s.Cfg.Agents.ForWorkload(iss, e.Subject)
		if !ok {
			continue
		}
		if err := s.mirrorOne(iss, a.ID, now, &out); err != nil {
			s.mirrors.mu.Lock()
			if s.mirrors.pending == nil {
				s.mirrors.pending = map[string]pendingMirror{}
			}
			if held, ok := s.mirrors.pending[a.ID]; !ok || now.After(held.at) {
				s.mirrors.pending[a.ID] = pendingMirror{iss: iss, at: now}
			}
			s.mirrors.mu.Unlock()
		}
	}
	return out
}

func (s *Server) dropMirror(id string) {
	s.mirrors.mu.Lock()
	defer s.mirrors.mu.Unlock()
	delete(s.mirrors.pending, id)
}

// mirrorOne writes one mirror: the list, then the store, then the event, the
// order every revocation here takes (invariant 17). It returns the list's
// refusal, the one failure that leaves the agent's tokens working.
func (s *Server) mirrorOne(iss, id string, at time.Time, out *PeerListPass) error {
	e := revoke.Entry{
		Subject:      id,
		IssuedBefore: at.Unix(),
		Expires:      at.Add(config.MaxTTL).Unix(),
		Actor:        PeerActor(iss),
		Reason:       PeerReason,
	}
	// One step against a compaction (invariant 17), and with its audit line
	// (invariant 39). List.Add holds the same revocation by the same actor for
	// the same reason once, as the entry that covers both, so a
	// peer revoking its agent again and again cannot fill this site's list.
	listErr, storeErr, auditErr := s.recordRevocation(e, audit.Record{
		Action: audit.ActionPeerRevoked, Subject: id, Actor: e.Actor, Reason: e.Reason,
		IssuedBefore: e.IssuedBefore, Expires: e.Expires,
	}, config.RevokeKey{})
	if listErr != nil {
		if out.Failed == nil {
			out.Failed = map[string]error{}
		}
		out.Failed[id] = listErr
		return listErr
	}
	out.Mirrored = append(out.Mirrored, id)
	if auditErr != nil && out.AuditErr == nil {
		out.AuditErr = auditErr
	}
	durable := s.Store != nil
	if storeErr != nil {
		durable, out.Durable = false, false
		if out.StoreErr == nil {
			out.StoreErr = storeErr
		}
	}
	s.emit("delegation_revoked", id, nil, map[string]any{
		"jti":        "",
		"subject":    id,
		"actor":      e.Actor,
		"reason":     e.Reason,
		"expires":    e.Expires,
		"revoked_by": "peer:" + iss,
		"durable":    durable,
		"ban":        false,
	})
	return nil
}

// mirrorPending names the first of parties with a mirror the list has not
// taken yet that a token issued at iat must not get past: one issued at or
// before the mirror's moment, which the list's entry will cover once taken.
func (s *Server) mirrorPending(parties []string, iat int64) (string, bool) {
	s.mirrors.mu.Lock()
	defer s.mirrors.mu.Unlock()
	for _, id := range parties {
		if p, ok := s.mirrors.pending[id]; ok && iat <= p.at.Unix() {
			return id, true
		}
	}
	return "", false
}

// PendingMirrors names, sorted, the mirrors the list has not taken yet.
func (s *Server) PendingMirrors() []string {
	s.mirrors.mu.Lock()
	defer s.mirrors.mu.Unlock()
	out := make([]string, 0, len(s.mirrors.pending))
	for id := range s.mirrors.pending {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
