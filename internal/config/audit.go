package config

import "os"

// AuditVar names the audit journal's path (invariant 39).
const AuditVar = "VOUCHRYX_AUDIT_PATH"

// readAuditPath is the scaffold: it reads the variable and checks nothing.
func readAuditPath() (string, error) {
	return os.Getenv(AuditVar), nil
}
