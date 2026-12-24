package deviceread

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// SetupAssistantRelease is advisory metadata for the Owner release of an ADE
// device waiting in Setup Assistant (DeviceConfigured through the
// remote-operations route, BMC-0133.12). It is omitted unless that route is
// composed, the reader has a fresh native Owner session and the device channel
// is a Mac, or supervised iPhone or iPad, device enrolment. It is never mutation authority: the route
// re-proves every predicate under its own locks.
type SetupAssistantRelease struct {
	EnrolmentID string `json:"enrolmentId"`
	ADE         bool   `json:"ade"`
	// AwaitingConfiguration is the latest signed TokenUpdate's report, null
	// when the enrolment never reported one.
	AwaitingConfiguration *bool      `json:"awaitingConfiguration"`
	ObservedAt            *time.Time `json:"observedAt"`
	Available             bool       `json:"available"`
	Reason                *string    `json:"reason"`
}

func readSetupAssistantRelease(ctx context.Context, tx pgx.Tx, session auth.Session, device string) (*SetupAssistantRelease, error) {
	owner, err := readerIsOwner(ctx, tx, session)
	if err != nil || !owner {
		return nil, err
	}
	var enrolment uuid.UUID
	var active, ade bool
	err = tx.QueryRow(ctx, `SELECT e.id, e.enabled AND NOT e.checked_out, target.ade
 FROM mdm_enrolments e
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=e.id
 WHERE e.device_channel_id=$1 AND e.user_channel_id IS NULL AND e.enrolment_type='device'
   AND target.channel='device' AND (target.operating_system='macOS' OR (target.operating_system='iOS' AND target.supervised))`, device).Scan(&enrolment, &active, &ade)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	result := &SetupAssistantRelease{EnrolmentID: enrolment.String(), ADE: ade}
	refuse := func(reason string) (*SetupAssistantRelease, error) { result.Reason = &reason; return result, nil }
	if !ade {
		return refuse("Only a device enrolled through Automated Device Enrollment waits in Setup Assistant for a release.")
	}
	state, err := mdm.ReadSetupAssistantState(ctx, tx, enrolment)
	if err != nil {
		return nil, err
	}
	if state.Observed {
		awaiting, at := state.AwaitingConfiguration, state.ObservedAt
		result.AwaitingConfiguration, result.ObservedAt = &awaiting, &at
	}
	if !active {
		return refuse("The enrolment is not active.")
	}
	if !state.Observed || !state.AwaitingConfiguration {
		return refuse("This device has not reported that it is waiting in Setup Assistant.")
	}
	queue, err := mdm.ReadDeviceConfiguredQueue(ctx, tx, enrolment)
	if err != nil {
		return nil, err
	}
	if queue.Held {
		return refuse("A release is already queued, in flight or acknowledged.")
	}
	result.Available = true
	return result, nil
}
