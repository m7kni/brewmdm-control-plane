package adesync

import (
	"encoding/json"
	"time"
)

// AssignmentObservationAge exposes the existing sole local observation bound
// for non-authorizing snapshot readers. It does not grant bridge admission.
func AssignmentObservationAge() (time.Duration, error) {
	var limits struct {
		AgeSeconds int `json:"assignmentObservationAgeSeconds"`
	}
	if json.Unmarshal(bridgeLimitsJSON, &limits) != nil || limits.AgeSeconds <= 0 {
		return 0, ErrUnavailable
	}
	return time.Duration(limits.AgeSeconds) * time.Second, nil
}
