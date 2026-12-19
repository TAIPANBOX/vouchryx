package manifest_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Invariant 39 against the built binary: a revocation by jti, a ban of a person
// and its lift are each a line of the audit journal by the time they are
// answered, and the lines survive a SIGKILL and the next start untouched.
func TestEveryOperatorActionIsInTheJournalAfterAKill(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	_, r := load(t)
	bin := filepath.Join(t.TempDir(), "vouchryx")
	build := exec.Command("go", "build", "-o", bin, "./cmd/vouchryx")
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}
	const key = "audit-test-key-0123456789abcdef"
	full := workingEnvironment(t, r)
	full["VOUCHRYX_REVOKE_KEYS"] = key
	full["VOUCHRYX_REVOCATIONS_PATH"] = filepath.Join(t.TempDir(), "revocations.ndjson")
	journal := filepath.Join(t.TempDir(), "audit.ndjson")
	full["VOUCHRYX_AUDIT_PATH"] = journal
	env := []string{}
	for k, v := range full {
		env = append(env, k+"="+v)
	}
	addr := full["VOUCHRYX_ADDR"]
	start := func() *exec.Cmd {
		cmd := exec.Command(bin)
		cmd.Env = env
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if !waitFor(addr, 10*time.Second) {
			_ = cmd.Process.Kill()
			t.Fatalf("the service never listened on %s", addr)
		}
		return cmd
	}
	post := func(path, body string) {
		t.Helper()
		req, err := http.NewRequest("POST", "http://"+addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s answered %d", path, resp.StatusCode)
		}
	}
	kill := func(cmd *exec.Cmd) {
		_ = cmd.Process.Signal(syscall.SIGKILL)
		_ = cmd.Wait()
	}
	type line struct {
		Action, Outcome, JTI, Subject, Key, Reason string
	}
	read := func() ([]byte, []line) {
		raw, err := os.ReadFile(journal)
		if err != nil {
			t.Fatal(err)
		}
		var out []line
		for _, l := range bytes.Split(raw, []byte("\n")) {
			if len(l) == 0 {
				continue
			}
			var x line
			if err := json.Unmarshal(l, &x); err != nil {
				t.Fatalf("a journal line is not a record: %q", l)
			}
			out = append(out, x)
		}
		return raw, out
	}

	first := start()
	post("/v1/revoke", `{"jti":"tok-1","actor":"user://acme/alice","reason":"pasted in a ticket"}`)
	post("/v1/revoke", `{"subject":"user://acme/bob","ban":true,"actor":"user://acme/alice","reason":"left the company"}`)
	post("/v1/revoke/lift", `{"subject":"user://acme/bob","actor":"user://acme/alice","reason":"rehired"}`)
	kill(first)

	before, got := read()
	if len(got) != 3 {
		t.Fatalf("after three actions and a kill the journal holds %d lines: %s", len(got), before)
	}
	for i, want := range []line{
		{Action: "revoke", Outcome: "applied", JTI: "tok-1", Reason: "pasted in a ticket"},
		{Action: "ban", Outcome: "applied", Subject: "user://acme/bob", Reason: "left the company"},
		{Action: "lift", Outcome: "applied", Subject: "user://acme/bob", Reason: "rehired"},
	} {
		g := got[i]
		if g.Action != want.Action || g.Outcome != want.Outcome || g.JTI != want.JTI || g.Subject != want.Subject ||
			g.Reason != want.Reason || !strings.HasPrefix(g.Key, "key:") {
			t.Fatalf("line %d is %+v, want %+v", i+1, g, want)
		}
	}
	if strings.Contains(string(before), key) {
		t.Fatal("the revoke key itself reached the journal")
	}
	if fi, err := os.Stat(journal); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the journal is not mode 600: %v %v", fi.Mode(), err)
	}

	// The next start takes the journal back (the kill released its lock), keeps
	// every line and appends after them.
	second := start()
	post("/v1/revoke", `{"jti":"tok-2","actor":"user://acme/alice","reason":"second start"}`)
	kill(second)
	after, got := read()
	if !bytes.HasPrefix(after, before) || len(got) != 4 || got[3].JTI != "tok-2" {
		t.Fatalf("the second start did not keep the journal and append to it: %d lines", len(got))
	}
}

// A journal removed or rotated away while the built binary runs is no record
// anybody will find: the next action breaks the journal, a ban stays in force
// and answers 503 saying so, a lift is refused, and nothing is written to the
// file that was moved away.
func TestAJournalRemovedWhileTheBinaryRunsRefusesTheNextLift(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	_, r := load(t)
	bin := filepath.Join(t.TempDir(), "vouchryx")
	build := exec.Command("go", "build", "-o", bin, "./cmd/vouchryx")
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}
	const key = "audit-test-key-0123456789abcdef"
	full := workingEnvironment(t, r)
	full["VOUCHRYX_REVOKE_KEYS"] = key
	full["VOUCHRYX_REVOCATIONS_PATH"] = filepath.Join(t.TempDir(), "revocations.ndjson")
	journal := filepath.Join(t.TempDir(), "audit.ndjson")
	full["VOUCHRYX_AUDIT_PATH"] = journal
	cmd := exec.Command(bin)
	for k, v := range full {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr := full["VOUCHRYX_ADDR"]
	if !waitFor(addr, 10*time.Second) {
		t.Fatalf("the service never listened on %s", addr)
	}
	post := func(path, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest("POST", "http://"+addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var b map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&b)
		return resp.StatusCode, b
	}
	if code, _ := post("/v1/revoke", `{"jti":"tok-1","actor":"user://acme/alice","reason":"r"}`); code != http.StatusOK {
		t.Fatalf("revoke before the rotation: %d", code)
	}
	if err := os.Rename(journal, journal+".1"); err != nil {
		t.Fatal(err)
	}
	code, b := post("/v1/revoke", `{"subject":"user://acme/bob","ban":true,"actor":"user://acme/alice","reason":"left"}`)
	if code != http.StatusServiceUnavailable || b["banned"] != true || b["revoked"] != true {
		t.Fatalf("a ban after the journal was moved away answered %d %v", code, b)
	}
	if code, b := post("/v1/revoke/lift", `{"subject":"user://acme/bob","actor":"user://acme/alice","reason":"back"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("a lift after the journal was moved away answered %d %v", code, b)
	}
	if raw, _ := os.ReadFile(journal + ".1"); strings.Contains(string(raw), "bob") {
		t.Fatalf("a line went to the file that was moved away: %s", raw)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatalf("the service wrote a new journal at the path: %v", err)
	}
}

// The journal named as the store through a symlinked directory refuses the
// start, and leaves the store as it was.
func TestAJournalThatIsTheStoreThroughALinkRefusesTheBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	_, r := load(t)
	bin := filepath.Join(t.TempDir(), "vouchryx")
	build := exec.Command("go", "build", "-o", bin, "./cmd/vouchryx")
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	full := workingEnvironment(t, r)
	full["VOUCHRYX_REVOCATIONS_PATH"] = filepath.Join(real, "revocations.ndjson")
	full["VOUCHRYX_AUDIT_PATH"] = filepath.Join(dir, "link", "revocations.ndjson")
	cmd := exec.Command(bin)
	for k, v := range full {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "VOUCHRYX_AUDIT_PATH") {
		t.Fatalf("a journal on the store through a link: %v\n%s", err, out)
	}
}
