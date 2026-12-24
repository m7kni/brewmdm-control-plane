package agentrollout

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"time"
)

//go:embed agent-rollout-limits.v1.json
var limitsV1 []byte

// limits are the package's only numeric bounds.
type limits struct {
	SchemaVersion int `json:"schemaVersion"`
	// TokenLifetimeSeconds is how long a token sent to a Mac can be used.
	TokenLifetimeSeconds int64 `json:"tokenLifetimeSeconds"`
	// CommandLifetimeSeconds is how long an unsent profile command waits for a
	// Mac to check in. It holds no token, so it may be much longer.
	CommandLifetimeSeconds int64 `json:"commandLifetimeSeconds"`
	// ClearWindowSeconds is how long after a delivery ends the sweep still
	// replaces the profile that carried its token.
	ClearWindowSeconds    int64 `json:"clearWindowSeconds"`
	AttemptsPerGeneration int   `json:"attemptsPerGeneration"`
	RetryAfterSeconds     int64 `json:"retryAfterSeconds"`
	// LapsedRetryAfterSeconds is the wait between attempts once a Mac has let
	// AttemptsPerGeneration tokens lapse unused.
	LapsedRetryAfterSeconds int64 `json:"lapsedRetryAfterSeconds"`
	// AppListRefreshSeconds is how often a Mac with no agent to send a token
	// to is asked for its installed apps, so an agent installed by hand is
	// seen within minutes.
	AppListRefreshSeconds int64 `json:"appListRefreshSeconds"`
	// TrustRetryAfterSeconds is how long the server waits before it sends a Mac
	// a trust profile the Mac refused.
	TrustRetryAfterSeconds int64 `json:"trustRetryAfterSeconds"`
	SweepEnrolments        int   `json:"sweepEnrolments"`
	PageItems              int   `json:"pageItems"`
}

func loadLimits() (limits, error) {
	decoder := json.NewDecoder(bytes.NewReader(limitsV1))
	decoder.DisallowUnknownFields()
	var value limits
	if err := decoder.Decode(&value); err != nil {
		return limits{}, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return limits{}, errors.New("trailing data after the agent rollout limits")
	}
	if value.SchemaVersion != 1 || value.TokenLifetimeSeconds <= 0 || value.TokenLifetimeSeconds > 86400 || value.CommandLifetimeSeconds <= 0 || value.ClearWindowSeconds <= 0 ||
		value.AttemptsPerGeneration <= 0 || value.RetryAfterSeconds <= 0 || value.LapsedRetryAfterSeconds <= 0 || value.AppListRefreshSeconds <= 0 || value.TrustRetryAfterSeconds <= 0 || value.SweepEnrolments <= 0 || value.PageItems <= 0 {
		return limits{}, errors.New("invalid agent rollout limits")
	}
	return value, nil
}

func seconds(value int64) time.Duration { return time.Duration(value) * time.Second }
