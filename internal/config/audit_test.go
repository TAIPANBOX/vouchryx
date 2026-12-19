package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// VOUCHRYX_AUDIT_PATH (invariant 39): optional, and a value this service
// would write somewhere the operator did not mean refuses the start
// (invariant 8).

func TestTheAuditPathIsReadAndOptional(t *testing.T) {
	withEnv(t, baseXAAEnv(t), func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if c.AuditPath != "" {
			t.Fatalf("with the variable unset the journal is %q", c.AuditPath)
		}
	})
	env := baseXAAEnv(t)
	env[AuditVar] = "/var/lib/vouchryx/audit.ndjson"
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatalf("a well-formed audit path was refused: %v", err)
		}
		if c.AuditPath != "/var/lib/vouchryx/audit.ndjson" {
			t.Fatalf("the journal is %q", c.AuditPath)
		}
	})
}

func TestAnAuditPathThatIsAnotherOwnedFileOrMalformedRefusesToStart(t *testing.T) {
	for name, set := range map[string]map[string]string{
		"the store":            {"VOUCHRYX_REVOCATIONS_PATH": "/data/revocations.ndjson", AuditVar: "/data/revocations.ndjson"},
		"the store, unclean":   {"VOUCHRYX_REVOCATIONS_PATH": "/data/revocations.ndjson", AuditVar: "/data/./revocations.ndjson"},
		"the store's lock":     {"VOUCHRYX_REVOCATIONS_PATH": "/data/revocations.ndjson", AuditVar: "/data/revocations.ndjson.lock"},
		"the enrolled record":  {"VOUCHRYX_REVOCATIONS_PATH": "/data/revocations.ndjson", AuditVar: "/data/revocations.ndjson.enrolled"},
		"the events file":      {"VOUCHRYX_EVENTS_PATH": "/data/events.ndjson", AuditVar: "/data/events.ndjson"},
		"the agents file":      {AgentsFileVar: "/etc/vouchryx/agents", AuditVar: "/etc/vouchryx/agents"},
		"the published keys":   {PublishedVar: "/etc/vouchryx/published.json", AuditVar: "/etc/vouchryx/published.json"},
		"spaces around it":     {AuditVar: " /data/audit.ndjson"},
		"a trailing newline":   {AuditVar: "/data/audit.ndjson\n"},
		"a directory":          {AuditVar: "/data/"},
		"the current dir":      {AuditVar: "."},
		"the parent directory": {AuditVar: "/data/.."},
	} {
		env := baseXAAEnv(t)
		for k, v := range set {
			env[k] = v
		}
		withEnv(t, env, func() {
			if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), AuditVar) {
				t.Errorf("%s: the start was not refused naming %s: %v", name, AuditVar, err)
			}
		})
	}
}

// The signing key is an owned file too, and the control beside it shows a
// journal next to every other file is accepted.
func TestTheAuditPathIsNeverTheSigningKey(t *testing.T) {
	env := baseXAAEnv(t)
	env[AuditVar] = env["VOUCHRYX_SIGNING_KEY"]
	withEnv(t, env, func() {
		if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "VOUCHRYX_SIGNING_KEY") {
			t.Fatalf("a journal on the signing key was not refused: %v", err)
		}
	})
	env[AuditVar] = env["VOUCHRYX_SIGNING_KEY"] + ".audit"
	env["VOUCHRYX_REVOCATIONS_PATH"] = "/data/revocations.ndjson"
	withEnv(t, env, func() {
		if _, err := FromEnv(); err != nil {
			t.Fatalf("control: a journal beside the other files was refused: %v", err)
		}
	})
}

// The comparison is of paths as the filesystem reads them: the store reached
// through a symlinked directory, or by a relative path, is the store.
func TestAnAuditPathThatIsTheStoreUnderAnotherSpellingRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(real, "revocations.ndjson")
	t.Chdir(real)
	for name, audit := range map[string]string{
		"through a symlinked directory": filepath.Join(link, "revocations.ndjson"),
		"as a relative path":            "revocations.ndjson",
		"its lock, relative":            "revocations.ndjson.lock",
	} {
		env := baseXAAEnv(t)
		env["VOUCHRYX_REVOCATIONS_PATH"] = store
		env[AuditVar] = audit
		withEnv(t, env, func() {
			if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "VOUCHRYX_REVOCATIONS_PATH") {
				t.Errorf("%s: a journal on the store was not refused: %v", name, err)
			}
		})
	}
	env := baseXAAEnv(t)
	env["VOUCHRYX_REVOCATIONS_PATH"] = store
	env[AuditVar] = filepath.Join(link, "audit.ndjson")
	withEnv(t, env, func() {
		if _, err := FromEnv(); err != nil {
			t.Fatalf("control: a journal of its own through the same link was refused: %v", err)
		}
		if got := OwnedPaths()["VOUCHRYX_REVOCATIONS_PATH.lock"]; got != store+".lock" {
			t.Fatalf("the owned paths name the store's lock as %q", got)
		}
	})
}
