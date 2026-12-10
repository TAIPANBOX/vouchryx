package revoke

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The enrolled record: the agents this service enrolled when it last wrote it,
// kept beside the revocation store so a start can tell which agents were
// removed while it was down (CLAUDE.md invariant 35). Without it the diff that
// revokes a removed agent's tokens needs the previous list in memory, and an
// agent taken out of the configuration across a restart kept every token it
// held until they expired.
//
// It lists identities only, never a credential or a digest: what a start needs
// is who was enrolled, and an agent id is no secret (it is on every event).

// EnrolledSuffix names the record beside the revocation store.
const EnrolledSuffix = ".enrolled"

// EnrolledPath is the record kept beside the revocation store at storePath.
func EnrolledPath(storePath string) string { return storePath + EnrolledSuffix }

// EnrolledRecord is what the record holds: who was enrolled, and every
// removal the revocation list has not taken yet, with the Unix second it was
// removed at, so a restart revokes it as of that moment and not a later one.
type EnrolledRecord struct {
	Enrolled []string
	Pending  map[string]int64
}

type enrolledFile struct {
	Enrolled *[]string        `json:"enrolled"`
	Pending  map[string]int64 `json:"pending,omitempty"`
}

// LoadEnrolled reads the record. found is false when there is none yet, which
// is a first start, not an error. A record that cannot be read in full is an
// error: a start that guessed would either revoke agents nobody removed or
// forget agents somebody did, so it refuses instead, the way an unreadable
// revocation store does (invariant 17).
func LoadEnrolled(path string) (rec EnrolledRecord, found bool, err error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- derived from the operator's VOUCHRYX_REVOCATIONS_PATH
	if errors.Is(err, os.ErrNotExist) {
		return EnrolledRecord{}, false, nil
	}
	if err != nil {
		return EnrolledRecord{}, false, fmt.Errorf("reading the enrolled record %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f enrolledFile
	if err := dec.Decode(&f); err != nil {
		return EnrolledRecord{}, false, fmt.Errorf("the enrolled record %s is not readable: %w", path, err)
	}
	// One JSON value and nothing after it: a second value is a record this
	// process did not write, and reading the first alone would be a guess.
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return EnrolledRecord{}, false, fmt.Errorf("the enrolled record %s holds more than one record", path)
	}
	if f.Enrolled == nil {
		return EnrolledRecord{}, false, fmt.Errorf("the enrolled record %s names no list", path)
	}
	for _, id := range *f.Enrolled {
		if !strings.HasPrefix(id, "agent://") {
			return EnrolledRecord{}, false, fmt.Errorf("the enrolled record %s names %q, which is not an agent", path, id)
		}
	}
	for id, at := range f.Pending {
		if !strings.HasPrefix(id, "agent://") || at <= 0 {
			return EnrolledRecord{}, false, fmt.Errorf("the enrolled record %s holds a pending removal %q at %d, "+
				"which is not an agent removed at a moment", path, id, at)
		}
	}
	rec.Enrolled = append([]string{}, *f.Enrolled...)
	sort.Strings(rec.Enrolled)
	if len(f.Pending) > 0 {
		rec.Pending = f.Pending
	}
	return rec, true, nil
}

// SweepEnrolledTemps removes the temporary files a SaveEnrolled interrupted by
// a crash left beside the record (a clean failure removes its own), and
// returns how many it removed. A start calls it before it writes the record.
func SweepEnrolledTemps(path string) (int, error) {
	left, err := filepath.Glob(path + ".tmp-*")
	if err != nil {
		return 0, err
	}
	for _, f := range left {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, fmt.Errorf("removing %s: %w", f, err)
		}
	}
	return len(left), nil
}

// SaveEnrolled replaces the record: written beside it, synced, and renamed
// over it, so a reader (a start after a crash) sees the old record or the new
// one, never half of either.
func SaveEnrolled(path string, rec EnrolledRecord) error {
	list := append([]string{}, rec.Enrolled...)
	sort.Strings(list)
	raw, err := json.Marshal(enrolledFile{Enrolled: &list, Pending: rec.Pending})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("writing the enrolled record %s: %w", path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing the enrolled record %s: %w", path, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing the enrolled record %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing the enrolled record %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing the enrolled record %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("writing the enrolled record %s: %w", path, err)
	}
	return nil
}
