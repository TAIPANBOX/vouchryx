package api

import (
	"log"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/TAIPANBOX/vouchryx/internal/audit"
)

// AuditJournal is where every action that ends or restores an authority is
// recorded before it is answered (invariant 39). Nil means the operator set
// no VOUCHRYX_AUDIT_PATH, and the service said at startup that those actions
// have no durable record.
type AuditJournal interface {
	Append(audit.Record) error
	// Broken answers why the journal takes no more writes, or nil.
	Broken() error
}

// appendAudit writes one record, stamped at this server's clock. Every
// function under internal/api that changes the revocation list or the ban set
// calls it in the same critical section as the change
// (scripts/every-list-change-is-audited.sh), so the journal and the state
// agree against a compaction as the list and the store do.
func (s *Server) appendAudit(r audit.Record) error {
	if s.Audit == nil {
		return nil
	}
	// To the nanosecond, so two lines in one second keep their order in the
	// record as well as by their place in the file.
	r.TS = s.now().UTC().Format(time.RFC3339Nano)
	return s.Audit.Append(r)
}

// auditRefused records an action an authenticated caller asked for and this
// service refused. It changed nothing, so the record is best effort: a
// journal that cannot take it leaves the refusal as it was and says so in the
// log.
//
// Every free-text field is cut to RefusedFieldBytes: a refusal costs the
// caller nothing, so a valid key, even a narrow one, could otherwise write a
// line the size of the body cap on every request, and fill the volume the
// store shares with the journal.
func (s *Server) auditRefused(r audit.Record, why string) {
	r.Outcome, r.Refusal, r.Durable = audit.Refused, why, false
	r.JTI, r.Subject = capField(r.JTI), capField(r.Subject)
	r.Actor, r.Reason = capField(r.Actor), capField(r.Reason)
	if err := s.appendAudit(r); err != nil {
		log.Printf("vouchryx: the refused %s (subject=%q jti=%q refusal=%s) is NOT in %s: %v",
			r.Action, r.Subject, r.JTI, why, audit.Var, err)
	}
}

// auditBroken answers why the journal takes no more writes, or nil. A lift
// asks before it acts: it gives an authority back, and one given back with no
// record of who did it is the action this journal exists to keep.
func (s *Server) auditBroken() error {
	if s.Audit == nil {
		return nil
	}
	return s.Audit.Broken()
}

// revokeAction names what a revocation body asks for.
func revokeAction(ban bool) string {
	if ban {
		return audit.ActionBan
	}
	return audit.ActionRevoke
}

// RefusedFieldBytes is the most of any one free-text field a refused line
// keeps (auditRefused).
const RefusedFieldBytes = 512

// capField cuts v to RefusedFieldBytes on a rune boundary and says how long it
// was.
func capField(v string) string {
	if len(v) <= RefusedFieldBytes {
		return v
	}
	cut := RefusedFieldBytes
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut] + "...(cut, " + strconv.Itoa(len(v)) + " bytes)"
}
