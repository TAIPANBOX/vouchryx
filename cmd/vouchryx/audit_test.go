package main

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TAIPANBOX/vouchryx/internal/api"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
)

// Invariant 39 at the start: the journal opens before anything it records,
// one that cannot be opened refuses the start, and none set is said.

func TestTheStartupLogSaysOperatorActionsHaveNoDurableRecordWithoutAJournal(t *testing.T) {
	fileModeEnv(t)
	logs := captureLog(t)
	if srv, code, stderr := started(t, errors.New("stop")); srv == nil {
		t.Fatalf("the start failed (%d): %s", code, stderr)
	}
	if !strings.Contains(logs.String(), "VOUCHRYX_AUDIT_PATH is unset, so an operator's revoke, ban or lift and an agent's removal have no durable record") {
		t.Fatalf("the startup log does not say there is no durable record:\n%s", logs)
	}
	t.Setenv("VOUCHRYX_AUDIT_PATH", filepath.Join(t.TempDir(), "audit.ndjson"))
	logs = captureLog(t)
	if srv, code, stderr := started(t, errors.New("stop")); srv == nil {
		t.Fatalf("the start with a journal failed (%d): %s", code, stderr)
	}
	if strings.Contains(logs.String(), "no durable record") || !strings.Contains(logs.String(), "synced before it is answered") {
		t.Fatalf("with a journal the startup log says:\n%s", logs)
	}
}

func TestAnAuditJournalThatCannotBeOpenedRefusesTheStart(t *testing.T) {
	fileModeEnv(t)
	captureLog(t)
	dir := t.TempDir()
	readable := filepath.Join(dir, "audit.ndjson")
	if err := os.WriteFile(readable, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"a journal others can read": readable,
		"a missing directory":       filepath.Join(dir, "nope", "audit.ndjson"),
	} {
		t.Setenv("VOUCHRYX_AUDIT_PATH", path)
		srv, code, stderr := started(t, nil)
		if srv != nil || code != 2 || !strings.Contains(stderr, "VOUCHRYX_AUDIT_PATH") {
			t.Errorf("%s: served=%v exit %d: %s", name, srv != nil, code, stderr)
		}
	}
}

// The start revokes an agent removed while it was down (invariant 35); that
// revocation is in the journal, so the journal opened before it ran.
func TestARemovalFoundAtTheStartIsInTheAuditJournal(t *testing.T) {
	agentsFileEnv(t, agentLine(triageAgent, "triage-key-0123456789"))
	store := filepath.Join(t.TempDir(), "revocations.ndjson")
	t.Setenv("VOUCHRYX_REVOCATIONS_PATH", store)
	journal := filepath.Join(t.TempDir(), "audit.ndjson")
	t.Setenv("VOUCHRYX_AUDIT_PATH", journal)
	if err := revoke.SaveEnrolled(store+".enrolled", revoke.EnrolledRecord{Enrolled: []string{triageAgent, scannerAgent}}); err != nil {
		t.Fatal(err)
	}
	captureLog(t)
	var stderr bytes.Buffer
	if code := run(&stderr, func(*http.Server) error { return nil }); code != 0 {
		t.Fatalf("the start failed (%d): %s", code, stderr.String())
	}
	raw, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"action":"agent_removed"`) || !strings.Contains(string(raw), scannerAgent) {
		t.Fatalf("the removal revoked at the start is not in the journal: %q", raw)
	}
}

func TestAPassWhoseRemovalTheJournalRefusedSaysSo(t *testing.T) {
	logs := captureLog(t)
	logRemovals(api.AgentsReload{Source: "VOUCHRYX_AGENTS_FILE", Revoked: []string{triageAgent}, AuditErr: errors.New("no space left on device")})
	if !strings.Contains(logs.String(), "NOT in VOUCHRYX_AUDIT_PATH") || !strings.Contains(logs.String(), "no space left on device") {
		t.Fatalf("the pass does not say its removal is not recorded:\n%s", logs)
	}
}

// A journal that is the store by another name (a hard link, which no spelling
// of the path shows) refuses the start, and so does one its group can reach
// only with a line that says so.
func TestAJournalThatIsAHardLinkToTheStoreRefusesTheStart(t *testing.T) {
	fileModeEnv(t)
	captureLog(t)
	dir := t.TempDir()
	store := filepath.Join(dir, "revocations.ndjson")
	if err := os.WriteFile(store, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, "audit.ndjson")
	if err := os.Link(store, journal); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCHRYX_EVENTS_PATH", store)
	t.Setenv("VOUCHRYX_AUDIT_PATH", journal)
	srv, code, stderr := started(t, nil)
	if srv != nil || code != 2 || !strings.Contains(stderr, "same file as VOUCHRYX_EVENTS_PATH") {
		t.Fatalf("a journal that is the events file by a hard link: served=%v exit %d: %s", srv != nil, code, stderr)
	}
}

func TestAJournalItsGroupCanReachStartsAndSaysSo(t *testing.T) {
	fileModeEnv(t)
	log := captureLog(t)
	journal := filepath.Join(t.TempDir(), "audit.ndjson")
	if err := os.WriteFile(journal, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(journal, 0o660); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCHRYX_AUDIT_PATH", journal)
	srv, code, stderr := started(t, nil)
	if srv == nil {
		t.Fatalf("a journal of mode 660 refused the start: exit %d: %s", code, stderr)
	}
	if !strings.Contains(log.String(), "may be read or written by its group") {
		t.Fatalf("the startup log does not say the group can reach the journal:\n%s", log)
	}
}
