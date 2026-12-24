package enrolmentlife

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// agent-issue-limits.v1.json is the only source of the bounds on enrolment
// profiles issued by agent credentials and on the issued-profile list; the
// OpenAPI document reads the same values.
//
//go:embed agent-issue-limits.v1.json
var agentIssueLimitsJSON []byte

// AgentIssueLimits bounds agent issuance. The window equals the profile's
// challenge lifetime, so ProfilesPerWindow is also the most unused profiles one
// credential can hold at once.
type AgentIssueLimits struct {
	ProfilesPerWindow int `json:"profilesPerWindow"`
	WindowSeconds     int `json:"windowSeconds"`
	ListedProfiles    int `json:"listedProfiles"`
}

func (l AgentIssueLimits) window() time.Duration { return time.Duration(l.WindowSeconds) * time.Second }

var errAgentIssueLimits = errors.New("invalid agent enrolment profile limits")

// AgentIssueLimitsV1 decodes the embedded limits document strictly.
func AgentIssueLimitsV1() (AgentIssueLimits, error) {
	return parseAgentIssueLimits(agentIssueLimitsJSON)
}

func parseAgentIssueLimits(raw []byte) (AgentIssueLimits, error) {
	var document struct {
		FormatVersion int `json:"formatVersion"`
		AgentIssueLimits
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return AgentIssueLimits{}, errAgentIssueLimits
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return AgentIssueLimits{}, errAgentIssueLimits
	}
	out := document.AgentIssueLimits
	// A window shorter than the challenge lifetime would let one credential
	// hold more unused profiles than the window allows.
	if document.FormatVersion != 1 || out.ProfilesPerWindow <= 0 || out.ListedProfiles <= 0 || out.ListedProfiles > 1000 || out.window() < profileLifetime || out.window() > 24*time.Hour {
		return AgentIssueLimits{}, errAgentIssueLimits
	}
	return out, nil
}

// agentIssueLimits is the decoded embedded document. A malformed file is a
// build defect, refused at package initialisation rather than defaulted.
var agentIssueLimits = func() AgentIssueLimits {
	out, err := AgentIssueLimitsV1()
	if err != nil {
		panic(err)
	}
	return out
}()
