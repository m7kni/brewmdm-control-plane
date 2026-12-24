package enrolmentlife

import (
	_ "embed"
	"encoding/json"
	"time"
)

// profile-limits.v1.json is the only source of the profile lifetime; the
// enrolment page reads the same file. The schema holds issued rows to the same
// time, so a change here needs a migration too.
//
//go:embed profile-limits.v1.json
var profileLimitsJSON []byte

// profileLifetime is how long an issued profile's single-use challenge is
// accepted. A malformed file is a build defect, refused at package
// initialisation rather than defaulted.
var profileLifetime = func() time.Duration {
	var limits struct {
		Seconds int `json:"profileLifetimeSeconds"`
	}
	if json.Unmarshal(profileLimitsJSON, &limits) != nil || limits.Seconds <= 0 {
		panic("invalid enrolment profile limits")
	}
	return time.Duration(limits.Seconds) * time.Second
}()
