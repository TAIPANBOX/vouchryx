// Package audit keeps the record of every action that ends or restores an
// authority (CLAUDE.md invariant 39): an operator's revoke, ban and lift, and
// the revocation of an agent taken out of the configuration (invariant 35).
//
// The revocation store is operational state: a compaction deletes what has
// expired, and a lift leaves no line behind once compacted. The event stream
// files only what an agent did (SPEC 6.1), so a revocation by jti, a ban of a
// person and every lift reach it never. This file is what outlives both: an
// append-only NDJSON journal, one line per action, synced before the action is
// answered, never compacted and never served.
package audit

import (
	"errors"
	"fmt"
	"os"
)

// Var names the setting the journal's path is read from.
const Var = "VOUCHRYX_AUDIT_PATH"

// Schema is on every line, so a reader can tell this record from any other
// NDJSON a deployment keeps beside it, and a later shape from this one.
const Schema = "vouchryx/audit/v1"

// The actions a line records.
const (
	ActionRevoke       = "revoke"
	ActionBan          = "ban"
	ActionLift         = "lift"
	ActionAgentRemoved = "agent_removed"
)

// The outcomes a line records. Applied changed what the list or the ban set
// holds; refused changed nothing and says why in Refusal.
const (
	Applied = "applied"
	Refused = "refused"
)

// Record is one line of the journal. It names the credential that acted by
// its fingerprint (Key, "key:" and 12 hex characters of its SHA-256), never
// the credential itself; an automatic action has no key and names its
// configuration in Actor.
type Record struct {
	Schema       string `json:"schema"`
	TS           string `json:"ts"`
	Action       string `json:"action"`
	Outcome      string `json:"outcome"`
	Refusal      string `json:"refusal,omitempty"`
	JTI          string `json:"jti,omitempty"`
	Subject      string `json:"subject,omitempty"`
	Actor        string `json:"actor,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Key          string `json:"key,omitempty"`
	IssuedBefore int64  `json:"issued_before,omitempty"`
	Expires      int64  `json:"expires,omitempty"`
	// Durable is whether the revocation store took the action: a restart
	// keeps it in force. The journal line itself is durable once Append
	// returns nil, whatever this says.
	Durable bool `json:"durable"`
}

// ErrInUse is why Open refuses a journal another process holds.
var ErrInUse = errors.New("the audit journal is held by another process")

// Opened is what Open found, for the startup log line.
type Opened struct {
	// TornTail is true when the last line did not end in a newline: a write
	// that died before its sync returned, so no caller was told it was kept.
	// Open cut it off, so every line of the file is whole.
	TornTail bool
	// Created is true when the file did not exist before this start.
	Created bool
}

// Journal is the scaffold: it opens a file and records nothing.
type Journal struct {
	f     *os.File
	fault func(step string) error
}

// Open opens path with none of the checks.
func Open(path string) (*Journal, Opened, error) {
	if path == "" {
		return nil, Opened{}, fmt.Errorf("%s is empty", Var)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o644) // #nosec G302 G304 -- scaffold
	if err != nil {
		return nil, Opened{}, err
	}
	return &Journal{f: f}, Opened{}, nil
}

// Append records nothing.
func (j *Journal) Append(Record) error {
	_ = j.fault
	return nil
}

// Broken is never.
func (j *Journal) Broken() error { return nil }

// Close closes the file.
func (j *Journal) Close() error {
	if j.f == nil {
		return nil
	}
	err := j.f.Close()
	j.f = nil
	return err
}
