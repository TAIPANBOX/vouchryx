package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AuditVar names the audit journal's path (invariant 39).
const AuditVar = "VOUCHRYX_AUDIT_PATH"

// ownedPaths are the other files this service reads or writes by a path from
// its environment. The journal must be none of them: appended to the store it
// would be a line the store refuses to read, appended to the events file a
// line no consumer can file, and in place of a key or a table a file nobody
// meant to write.
var ownedPaths = []struct{ name, suffix string }{
	{"VOUCHRYX_REVOCATIONS_PATH", ""},
	{"VOUCHRYX_REVOCATIONS_PATH", ".lock"},
	{"VOUCHRYX_REVOCATIONS_PATH", ".enrolled"},
	{"VOUCHRYX_EVENTS_PATH", ""},
	{"VOUCHRYX_SIGNING_KEY", ""},
	{AgentsFileVar, ""},
	{PublishedVar, ""},
}

// readAuditPath reads VOUCHRYX_AUDIT_PATH. Unset is no journal. A value with
// surrounding spaces, one that names a directory, or one that is another file
// this service owns refuses the start (invariant 8): a journal written
// somewhere the operator did not mean is no record at all. Whether the path
// can be opened is decided at the start by audit.Open.
func readAuditPath() (string, error) {
	raw := os.Getenv(AuditVar)
	if raw == "" {
		return "", nil
	}
	if strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("%s is %q: it has spaces around it, which no path this service writes should", AuditVar, raw)
	}
	if strings.HasSuffix(raw, "/") || filepath.Base(raw) == "." || filepath.Base(raw) == ".." {
		return "", fmt.Errorf("%s is %q: it names a directory, and the journal is a file", AuditVar, raw)
	}
	clean := filepath.Clean(raw)
	for _, o := range ownedPaths {
		other := os.Getenv(o.name)
		if other == "" {
			continue
		}
		if filepath.Clean(other+o.suffix) == clean {
			what := o.name
			if o.suffix != "" {
				what += " plus " + o.suffix
			}
			return "", fmt.Errorf("%s is %q, which is %s: the journal is a file of its own", AuditVar, raw, what)
		}
	}
	return raw, nil
}
