package revoke

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The enrolled record (invariant 35): written whole by rename, read back
// sorted, absent on a first start, and refused when it cannot be read in full.
func TestTheEnrolledRecordRoundTripsAndLeavesNoTemporaryBehind(t *testing.T) {
	dir := t.TempDir()
	path := EnrolledPath(filepath.Join(dir, "revocations.ndjson"))
	if _, found, err := LoadEnrolled(path); found || err != nil {
		t.Fatalf("a missing record: found=%v err=%v, want a first start", found, err)
	}
	want := EnrolledRecord{
		Enrolled: []string{"agent://a.example/b", "agent://a.example/z"},
		Pending:  map[string]int64{"agent://a.example/gone": 1765360000},
	}
	if err := SaveEnrolled(path, EnrolledRecord{
		Enrolled: []string{"agent://a.example/z", "agent://a.example/b"},
		Pending:  want.Pending,
	}); err != nil {
		t.Fatal(err)
	}
	rec, found, err := LoadEnrolled(path)
	if err != nil || !found || !reflect.DeepEqual(rec, want) {
		t.Fatalf("read back %+v %v %v, want %+v", rec, found, err, want)
	}
	if err := SaveEnrolled(path, EnrolledRecord{}); err != nil {
		t.Fatal(err)
	}
	if rec, found, err := LoadEnrolled(path); err != nil || !found || len(rec.Enrolled) != 0 || rec.Pending != nil {
		t.Fatalf("an empty record read back as %+v %v %v; it is a list of no agents", rec, found, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("the directory holds %d files, want the record alone", len(entries))
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("the record's mode is %o, want 600", fi.Mode().Perm())
	}
}

func TestAnEnrolledRecordThatCannotBeReadIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"not json": "x", "no list": "{}", "an unknown field": `{"enrolled":[],"x":1}`,
		"not an agent":             `{"enrolled":["user://a/b"]}`,
		"a pending non-agent":      `{"enrolled":[],"pending":{"user://a/b":1765360000}}`,
		"a pending with no moment": `{"enrolled":[],"pending":{"agent://a/b":0}}`,
		"a pending moment as text": `{"enrolled":[],"pending":{"agent://a/b":"now"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rec")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := LoadEnrolled(path); err == nil {
				t.Fatal("an unreadable record was read")
			}
		})
	}
	if err := SaveEnrolled(filepath.Join(t.TempDir(), "gone", "rec"), EnrolledRecord{}); err == nil {
		t.Fatal("a record in a directory that does not exist was written")
	}
}

// One record and nothing after it: a second JSON value is not a record this
// service wrote, and reading the first alone would be a guess.
func TestAnEnrolledRecordWithTrailingDataIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "enrolled")
	body := `{"enrolled":["agent://acme/a"]}` + "\n" + `{"enrolled":[]}` + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadEnrolled(path); err == nil {
		t.Fatal("a record followed by a second record was read")
	}
	if err := os.WriteFile(path, []byte(`{"enrolled":["agent://acme/a"]}`+"\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, found, err := LoadEnrolled(path); err != nil || !found {
		t.Fatalf("control: trailing whitespace refused the record: %v", err)
	}
}

func TestSweepingRemovesOnlyTheRecordsTemporaries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "revocations.ndjson.enrolled")
	for _, name := range []string{"revocations.ndjson.enrolled.tmp-1", "revocations.ndjson.enrolled.tmp-abc", "revocations.ndjson", "other.tmp-1"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n, err := SweepEnrolledTemps(path)
	if err != nil || n != 2 {
		t.Fatalf("swept %d (%v), want the record's two temporaries", n, err)
	}
	for _, gone := range []string{"revocations.ndjson.enrolled.tmp-1", "revocations.ndjson.enrolled.tmp-abc"} {
		if _, err := os.Stat(filepath.Join(dir, gone)); !os.IsNotExist(err) {
			t.Fatalf("the sweep left %s: %v", gone, err)
		}
	}
	for _, kept := range []string{"revocations.ndjson", "other.tmp-1"} {
		if _, err := os.Stat(filepath.Join(dir, kept)); err != nil {
			t.Fatalf("the sweep removed %s: %v", kept, err)
		}
	}
}
