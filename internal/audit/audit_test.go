package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Invariant 39: every action that ends or restores an authority is a line of
// this journal, synced before it is answered, never compacted, never served.

func journalPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "audit.ndjson")
}

func lines(t *testing.T, path string) []Record {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []Record
	for i, l := range bytes.Split(raw, []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		var r Record
		if err := json.Unmarshal(l, &r); err != nil {
			t.Fatalf("line %d of the journal is not a record: %q: %v", i+1, l, err)
		}
		out = append(out, r)
	}
	return out
}

func mustOpen(t *testing.T, path string) *Journal {
	t.Helper()
	j, _, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func TestAnAppendedRecordIsOnTheDiskAsOneWholeLine(t *testing.T) {
	path := journalPath(t)
	j := mustOpen(t, path)
	want := []Record{
		{TS: "2026-12-18T10:00:00Z", Action: ActionRevoke, Outcome: Applied, JTI: "jti-1", Actor: "user://acme/op", Reason: "a paste", Key: "key:0123456789ab", Expires: 10, Durable: true},
		{TS: "2026-12-18T10:00:01Z", Action: ActionLift, Outcome: Refused, Refusal: "subject_not_banned", Subject: "user://acme/alice", Actor: "user://acme/op", Reason: "fixed"},
	}
	for _, r := range want {
		if err := j.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	got := lines(t, path)
	if len(got) != len(want) {
		t.Fatalf("the journal holds %d lines after %d appends", len(got), len(want))
	}
	for i := range want {
		want[i].Schema = Schema
		if got[i] != want[i] {
			t.Errorf("line %d is %+v, want %+v", i+1, got[i], want[i])
		}
	}
}

func TestANewJournalIsMode600(t *testing.T) {
	path := journalPath(t)
	mustOpen(t, path)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 || perm&0o600 != 0o600 {
		t.Fatalf("a new journal is mode %o, want 600", perm)
	}
}

func TestAJournalOthersCanReachIsRefusedAndGroupAccessIsSaid(t *testing.T) {
	for _, mode := range []os.FileMode{0o604, 0o602, 0o644, 0o666, 0o601} {
		path := journalPath(t)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Open(path, nil); err == nil || !strings.Contains(err.Error(), "others may neither read nor write") {
			t.Errorf("a journal of mode %o opened: %v", mode, err)
		}
	}
	// A volume mounted with a group (a Kubernetes fsGroup) gives every file
	// on it the group's bits: allowed, and said.
	for _, mode := range []os.FileMode{0o640, 0o620, 0o660} {
		path := journalPath(t)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		j, got, err := Open(path, nil)
		if err != nil {
			t.Fatalf("a journal of mode %o was refused: %v", mode, err)
		}
		if !got.GroupAccess {
			t.Errorf("a journal of mode %o did not say its group can reach it", mode)
		}
		_ = j.Close()
	}
}

func TestAJournalOfAnotherUserIsRefused(t *testing.T) {
	path := journalPath(t)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	me := euid
	t.Cleanup(func() { euid = me })
	euid = func() int { return me() + 1 }
	if _, _, err := Open(path, nil); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Fatalf("a journal another user owns opened: %v", err)
	}
}

func TestADirectoryOthersCanWriteIsRefusedUnlessSticky(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(filepath.Join(dir, "audit.ndjson"), nil); err == nil || !strings.Contains(err.Error(), "others can write it") {
		t.Fatalf("a journal in a directory others can write opened: %v", err)
	}
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	j, _, err := Open(filepath.Join(dir, "audit.ndjson"), nil)
	if err != nil {
		t.Fatalf("a journal in a sticky directory was refused: %v", err)
	}
	_ = j.Close()
}

// A journal removed or rotated away while this runs would take every later
// line where nobody reads it. The next append sees the path no longer names
// the file and breaks the journal, as any failed write does.
func TestAJournalNoLongerAtItsPathBreaksAtTheNextWrite(t *testing.T) {
	for _, how := range []string{"removed", "renamed away", "replaced"} {
		t.Run(how, func(t *testing.T) {
			path := journalPath(t)
			j := mustOpen(t, path)
			if err := j.Append(Record{Action: ActionRevoke, Outcome: Applied, JTI: "before"}); err != nil {
				t.Fatal(err)
			}
			switch how {
			case "removed":
				_ = os.Remove(path)
			case "renamed away":
				_ = os.Rename(path, path+".1")
			case "replaced":
				_ = os.Rename(path, path+".1")
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := j.Append(Record{Action: ActionLift, Outcome: Applied, Subject: "user://acme/bob"}); err == nil ||
				!strings.Contains(err.Error(), "no longer the file") {
				t.Fatalf("a journal %s took a write: %v", how, err)
			}
			if j.Broken() == nil {
				t.Fatalf("a journal %s says it takes writes", how)
			}
			if b, _ := os.ReadFile(path + ".1"); strings.Contains(string(b), "bob") {
				t.Fatalf("the line went to the file nobody reads: %s", b)
			}
		})
	}
}

func TestAFileSwappedInAfterTheOpenIsRefused(t *testing.T) {
	path := journalPath(t)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { afterOpen = nil })
	afterOpen = func() {
		_ = os.Rename(path, path+".old")
		_ = os.WriteFile(path, nil, 0o600)
	}
	if _, _, err := Open(path, nil); err == nil || !strings.Contains(err.Error(), "no longer the file") {
		t.Fatalf("a journal swapped after the open was taken: %v", err)
	}
}

// The journal must be none of the other files this service owns, whatever
// path spells them: through a symlinked directory, as a relative path, or as a
// hard link. A refused open leaves that file as it was, even one whose last
// line has no newline (which the journal would otherwise cut).
func TestAJournalThatIsAnotherOwnedFileUnderAnyNameIsRefused(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(real, "agents.txt")
	const content = "agent://acme/a|key|sha256:00"
	if err := os.WriteFile(store, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(real, "hard.ndjson")
	if err := os.Link(store, hard); err != nil {
		t.Fatal(err)
	}
	t.Chdir(real)
	owned := map[string]string{"VOUCHRYX_AGENTS_FILE": store}
	for _, p := range []string{filepath.Join(link, "agents.txt"), "agents.txt", hard} {
		if _, _, err := Open(p, owned); err == nil || !strings.Contains(err.Error(), "same file as VOUCHRYX_AGENTS_FILE") {
			t.Errorf("a journal at %s, the agents file, opened: %v", p, err)
		}
	}
	if b, _ := os.ReadFile(store); string(b) != content {
		t.Fatalf("a refused open changed the agents file: %q", b)
	}
	j, _, err := Open(filepath.Join(real, "audit.ndjson"), owned)
	if err != nil {
		t.Fatalf("a journal of its own was refused: %v", err)
	}
	_ = j.Close()
}

// A previous owner's last write that ends after this start first looked at
// the file and before it took the lock is still whole or cut: the size is read
// under the lock, so the first new line is never glued to it.
func TestTheTailIsJudgedUnderTheLock(t *testing.T) {
	path := journalPath(t)
	if err := os.WriteFile(path, []byte("{\"schema\":\"x\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { beforeLock = nil })
	beforeLock = func() {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("{\"half")
		_ = f.Close()
	}
	j, got, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !got.TornTail {
		t.Fatal("the half-written line appended before the lock was not cut")
	}
	if err := j.Append(Record{Action: ActionBan, Outcome: Applied, Subject: "user://acme/bob"}); err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	b, _ := os.ReadFile(path)
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("a line is not whole: %q", line)
		}
	}
}

func TestAPathThatIsNotARegularFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.ndjson")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.ndjson")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo.ndjson")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "a-directory")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"a symlink": link, "a FIFO": fifo, "a directory": sub} {
		if j, _, err := Open(path, nil); err == nil {
			_ = j.Close()
			t.Errorf("%s opened as a journal", name)
		} else if !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s was refused for the wrong reason: %v", name, err)
		}
	}
	if _, _, err := Open("", nil); err == nil {
		t.Error("an empty path opened as a journal")
	}
	if _, _, err := Open(filepath.Join(dir, "missing", "audit.ndjson"), nil); err == nil {
		t.Error("a journal in a directory that does not exist opened")
	}
}

func TestASecondOpenOfTheSameJournalIsRefusedUntilTheFirstCloses(t *testing.T) {
	path := journalPath(t)
	first, _, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Append(Record{Action: ActionBan, Outcome: Applied, Subject: "user://acme/bob"}); err != nil {
		t.Fatal(err)
	}
	if j, _, err := Open(path, nil); !errors.Is(err, ErrInUse) {
		if j != nil {
			_ = j.Close()
		}
		t.Fatalf("a second open of a held journal answered %v, want ErrInUse", err)
	}
	if got := lines(t, path); len(got) != 1 {
		t.Fatalf("the refused open changed the journal: %d lines", len(got))
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	again := mustOpen(t, path)
	if err := again.Append(Record{Action: ActionLift, Outcome: Applied, Subject: "user://acme/bob"}); err != nil {
		t.Fatal(err)
	}
	if got := lines(t, path); len(got) != 2 {
		t.Fatalf("a reopened journal holds %d lines, want the earlier one and the new one", len(got))
	}
}

// The journal is never compacted: a reopen keeps every line, expired or not.
func TestAReopenKeepsEveryEarlierLine(t *testing.T) {
	path := journalPath(t)
	for i := 0; i < 3; i++ {
		j, got, err := Open(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got.Created != (i == 0) {
			t.Errorf("open %d says created=%v", i+1, got.Created)
		}
		if err := j.Append(Record{Action: ActionRevoke, Outcome: Applied, JTI: "j", Expires: 1}); err != nil {
			t.Fatal(err)
		}
		_ = j.Close()
	}
	if got := lines(t, path); len(got) != 3 {
		t.Fatalf("after three starts the journal holds %d lines, want 3", len(got))
	}
}

func TestAFailedWriteBreaksTheJournalForEveryLaterWrite(t *testing.T) {
	for _, step := range []string{"write", "sync"} {
		path := journalPath(t)
		j := mustOpen(t, path)
		if err := j.Append(Record{Action: ActionRevoke, Outcome: Applied, JTI: "before"}); err != nil {
			t.Fatal(err)
		}
		if j.Broken() != nil {
			t.Fatalf("%s: a journal that took every write says it is broken", step)
		}
		j.fault = func(s string) error {
			if s == step {
				return os.ErrPermission
			}
			return nil
		}
		if err := j.Append(Record{Action: ActionRevoke, Outcome: Applied, JTI: "refused"}); err == nil {
			t.Fatalf("%s: the failed write answered nil", step)
		}
		j.fault = nil
		if err := j.Append(Record{Action: ActionRevoke, Outcome: Applied, JTI: "after"}); err == nil {
			t.Fatalf("%s: a write after a failed one was taken, so a torn line could sit mid-file", step)
		}
		if j.Broken() == nil {
			t.Fatalf("%s: Broken says nothing after a failed write", step)
		}
		for _, r := range lines(t, path) {
			if r.JTI == "after" {
				t.Fatalf("%s: the write after the failure reached the file", step)
			}
		}
	}
}

func TestAClosedJournalTakesNoWrite(t *testing.T) {
	j, _, err := Open(journalPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	// Closed, not broken: a write to the released file would fail too, but
	// it would then report a failed write that never happened.
	if err := j.Append(Record{Action: ActionBan}); !errors.Is(err, errClosed) {
		t.Fatalf("a closed journal answered %v, want that it is closed", err)
	}
	if err := j.Broken(); !errors.Is(err, errClosed) {
		t.Fatalf("a closed journal says %v, want that it is closed", err)
	}
	if err := j.Close(); err != nil {
		t.Fatalf("a second close failed: %v", err)
	}
}

// A write that died before its sync returned leaves a line no caller was told
// about. The sweep cuts a three-line journal at every byte: whatever the cut,
// the next open keeps exactly the whole lines and says when it cut one off.
func TestAJournalCutAtEveryByteKeepsExactlyItsWholeLines(t *testing.T) {
	src := journalPath(t)
	j := mustOpen(t, src)
	for _, id := range []string{"one", "two", "three"} {
		if err := j.Append(Record{Action: ActionRevoke, Outcome: Applied, JTI: id, Reason: strings.Repeat("r", 40)}); err != nil {
			t.Fatal(err)
		}
	}
	_ = j.Close()
	full, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	for cut := 0; cut <= len(full); cut++ {
		path := filepath.Join(t.TempDir(), "cut.ndjson")
		if err := os.WriteFile(path, full[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		j, got, err := Open(path, nil)
		if err != nil {
			t.Fatalf("cut at %d: %v", cut, err)
		}
		_ = j.Close()
		keep := bytes.LastIndexByte(full[:cut], '\n') + 1
		torn := cut > keep
		if got.TornTail != torn {
			t.Fatalf("cut at %d: TornTail=%v, want %v", cut, got.TornTail, torn)
		}
		now, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(now, full[:keep]) {
			t.Fatalf("cut at %d: the journal holds %q, want its whole lines %q", cut, now, full[:keep])
		}
	}
}

// A long torn line is found past the read window, and a file with no newline
// at all is cut to nothing.
func TestALongTornLineIsCutToTheLastWholeLine(t *testing.T) {
	path := journalPath(t)
	head := `{"schema":"vouchryx/audit/v1","action":"ban"}` + "\n"
	body := head + strings.Repeat("x", 200<<10)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	j, got, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	now, _ := os.ReadFile(path)
	if !got.TornTail || string(now) != head {
		t.Fatalf("TornTail=%v, the journal holds %d bytes, want the one whole line", got.TornTail, len(now))
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("y", 70<<10)), 0o600); err != nil {
		t.Fatal(err)
	}
	j, got, err = Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Close()
	if now, _ := os.ReadFile(path); !got.TornTail || len(now) != 0 {
		t.Fatalf("a journal with no whole line: TornTail=%v, %d bytes left", got.TornTail, len(now))
	}
}
