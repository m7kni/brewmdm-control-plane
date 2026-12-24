package userenrol

import (
	_ "embed"
	"encoding/json"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

//go:embed user-enrolment-limits.v1.json
var limitsJSON []byte

func enrolmentLifetimes() (time.Duration, time.Duration, error) {
	var limits struct {
		Session int64 `json:"sessionLifetimeSeconds"`
		Agent   int64 `json:"agentAuthorisationLifetimeSeconds"`
	}
	maxSeconds := int64(endpoint.PreauthorizedEnrollmentMaximumLifetime / time.Second)
	if json.Unmarshal(limitsJSON, &limits) != nil || limits.Session <= 0 || limits.Session > maxSeconds || limits.Agent <= 0 || limits.Agent > maxSeconds {
		return 0, 0, ErrUnavailable
	}
	return time.Duration(limits.Session) * time.Second, time.Duration(limits.Agent) * time.Second, nil
}
