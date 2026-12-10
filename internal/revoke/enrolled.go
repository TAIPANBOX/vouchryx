package revoke

// Scaffold for the red run of #94: the types and names, none of the rules.

const EnrolledSuffix = ".enrolled"

func EnrolledPath(storePath string) string { return storePath + EnrolledSuffix }

type EnrolledRecord struct {
	Enrolled []string
	Pending  map[string]int64
}

func LoadEnrolled(path string) (EnrolledRecord, bool, error) { return EnrolledRecord{}, false, nil }

func SaveEnrolled(path string, rec EnrolledRecord) error { return nil }
