package ownerread

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// ScriptAgentUpdateNeeded is the state of a Mac whose agent has not reported a
// script runner. It is sent no scripts. Every other state is the runner's own
// trust state.
const ScriptAgentUpdateNeeded = "agent-update-needed"

// ScriptReadiness says whether a Mac can run scripts, and what holds one back.
// Apart from SigningHold and the count of what the server left out, it is what
// the Mac's runner last recorded about itself.
type ScriptReadiness struct {
	State         string     `json:"state"`
	ReportedAt    *time.Time `json:"reportedAt"`
	RunnerVersion *string    `json:"runnerVersion"`
	// WaitingForRoom counts scripts left out of the Mac's signed work: they did not fit,
	// or a value could not be read. The document does not say which.
	WaitingForRoom int `json:"waitingForRoom"`
	// WaitingForUser counts scripts that wait for someone to sign in.
	WaitingForUser int `json:"waitingForUser"`
	// ClockBehind says scripts wait because the Mac's clock moved backwards.
	ClockBehind    bool    `json:"clockBehind"`
	DroppedResults uint64  `json:"droppedResults"`
	LastRefusal    *string `json:"lastRefusal"`
	// SigningHold is why the server signs no script work for this Mac, or null.
	SigningHold *string `json:"signingHold"`
}

func (service *Service) readScriptReadiness(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*ScriptReadiness, error) {
	value := ScriptReadiness{State: ScriptAgentUpdateNeeded}
	var raw []byte
	var reportedAt time.Time
	err := tx.QueryRow(ctx, `SELECT d.status, d.status_at, COALESCE(cardinality(w.left_out), 0)
		FROM script_work_devices d
		LEFT JOIN script_work_documents w ON w.device_id = d.device_id AND w.superseded_at IS NULL
		WHERE d.device_id = $1 AND d.status IS NOT NULL`, id).Scan(&raw, &reportedAt, &value.WaitingForRoom)
	if errors.Is(err, pgx.ErrNoRows) {
		return &value, nil
	}
	var status protocol.ScriptWorkStatusV1
	if err != nil || json.Unmarshal(raw, &status) != nil {
		return nil, ErrUnavailable
	}
	reportedAt = reportedAt.UTC()
	value.State, value.ReportedAt, value.RunnerVersion = status.TrustState, &reportedAt, &status.RunnerVersion
	value.DroppedResults, value.LastRefusal = status.DroppedResults, status.LastRefusal
	for _, entry := range status.Waiting {
		switch entry.Reason {
		case protocol.ScriptWorkV1WaitingReasonNoSignedInUser:
			value.WaitingForUser++
		case protocol.ScriptWorkV1WaitingReasonClockBehind:
			value.ClockBehind = true
		}
	}
	_, hold, err := policy.ScriptWorkKey(ctx, tx, service.policyKeys, id)
	if err != nil {
		return nil, ErrUnavailable
	}
	if hold != "" {
		value.SigningHold = &hold
	}
	return &value, nil
}
