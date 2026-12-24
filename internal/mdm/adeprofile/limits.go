package adeprofile

import (
	_ "embed"
	"encoding/json"
	"time"
)

//go:embed ade-profile-limits.v1.json
var limitsJSON []byte

// Limits are the bounds in ade-profile-limits.v1.json, their only source.
// AssignmentDevices is also the bound the assignment service enforces.
type Limits struct {
	FormatVersion      int   `json:"formatVersion"`
	RequestBytes       int64 `json:"requestBytes"`
	AssignmentDevices  int   `json:"assignmentDevices"`
	RecentChanges      int   `json:"recentChanges"`
	UnmatchedProfiles  int   `json:"unmatchedProfiles"`
	OperationSeconds   int   `json:"operationSeconds"`
	InterruptedSeconds int   `json:"interruptedSeconds"`
	PollSeconds        int   `json:"pollSeconds"`
	ShutdownSeconds    int   `json:"shutdownSeconds"`
}

// LimitsV1 reads the embedded bounds. A change is recorded as interrupted only
// after the longest time one may run, so the two can never overlap.
func LimitsV1() (Limits, error) {
	var out Limits
	if json.Unmarshal(limitsJSON, &out) != nil || out.FormatVersion != 1 || out.RequestBytes <= 0 || out.AssignmentDevices <= 0 ||
		out.RecentChanges <= 0 || out.UnmatchedProfiles <= 0 || out.OperationSeconds <= 0 || out.InterruptedSeconds <= out.OperationSeconds ||
		out.PollSeconds <= 0 || out.ShutdownSeconds <= 0 {
		return Limits{}, ErrUnavailable
	}
	return out, nil
}

func seconds(value int) time.Duration { return time.Duration(value) * time.Second }
