package posture

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefactsrecord"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// CommandLineToolsEvidence is a dated inventory observation, not a rule or a
// version requirement. A missing version does not make installed tools absent.
type CommandLineToolsEvidence struct {
	State       protocol.CommandLineToolsStateV4 `json:"state"`
	Version     *string                          `json:"version"`
	CollectedAt time.Time                        `json:"collectedAt"`
}

// readCommandLineTools reads the same authenticated head as device inventory,
// for the endpoint resolved by the Device read. It does not look past the
// head for an older assessment or treat an unrecognised report as absence.
func readCommandLineTools(ctx context.Context, tx pgx.Tx, device Device, now time.Time, maxAge time.Duration) (*CommandLineToolsEvidence, error) {
	if device.Platform != MacOSPolicy.Platform || device.DeviceID == nil {
		return nil, nil
	}
	var collectedAt time.Time
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT observation.collected_at, observation.facts
 FROM device_fact_heads head JOIN device_fact_observations observation ON observation.id = head.observation_id
 JOIN managed_endpoints endpoint ON endpoint.id = head.device_id
 WHERE head.device_id = $1 AND endpoint.platform = 'macos' AND endpoint.status = 'active'
 AND observation.collected_at BETWEEN $2 AND $3 AND observation.facts->>'hashRevision' = $4`,
		*device.DeviceID, now.Add(-maxAge), now, devicefactsrecord.RevisionV4).Scan(&collectedAt, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	record, err := devicefactsrecord.Decode(raw)
	if err != nil {
		return nil, nil
	}
	tools, ok := record.CommandLineTools()
	if !ok || (tools.State != protocol.CommandLineToolsStateV4Installed && tools.State != protocol.CommandLineToolsStateV4NotInstalled) {
		return nil, nil
	}
	return &CommandLineToolsEvidence{State: tools.State, Version: tools.Version, CollectedAt: collectedAt.UTC()}, nil
}
