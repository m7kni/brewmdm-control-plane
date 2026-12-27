package deviceread

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// EnrolmentFileVaultReveal locates the FileVault recovery key reveal for one
// enrolment record (docs/design/filevault-recovery-key-reveal.md, Console). It
// is a locator, never authority and never custody: the reveal routes re-prove
// the session, the capability, current step-up and the custody
// tuple themselves. It is derived only from the mounted reveal runtime, the
// browser session's capability and the exact enrolment-to-channel relation,
// never from escrow state, so an eligible and an ineligible custody read the
// same.
type EnrolmentFileVaultReveal struct {
	DeviceChannelID              string `json:"deviceChannelId"`
	AgentRevealApprovalAvailable bool   `json:"agentRevealApprovalAvailable,omitempty"`
}

// EnrolmentRuntime records which optional routes the application composed for
// the enrolment record. The zero value composes none of them.
type EnrolmentRuntime struct {
	// FileVaultReveal is true only while the FileVault reveal routes are mounted.
	FileVaultReveal bool
	// FileVaultAgentApproval follows the mounted browser approval route.
	FileVaultAgentApproval bool
	// RemoteOperations is true only when the remote-operations route is mounted.
	RemoteOperations bool
	// ReturnToService is the opt-in readback of the mounted Return to Service admission.
	ReturnToService *destructive.Service
}

// fileVaultRevealChannelSQL is the enrolment-to-channel half of the reveal's
// eligibility predicate (internal/mdm/filevault/reveal.go,
// revealEligibilitySQL): a Mac device channel whose single enabled,
// checked-in device enrolment is this one, on a channel that is not retired.
// It reads no FileVault status, escrow or rotation row.
const fileVaultRevealChannelSQL = `SELECT target.device_channel_id
FROM mdm_enrolment_validation_target AS target
WHERE target.enrolment_id = $1
  AND target.channel = 'device' AND target.platform = 'macos' AND target.enrolment_type = 'device'
  AND target.enabled AND NOT target.checked_out
  AND (SELECT count(*) FROM mdm_enrolments AS other
       WHERE other.device_channel_id = target.device_channel_id AND other.user_channel_id IS NULL AND other.enabled AND NOT other.checked_out) = 1
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels AS retired WHERE retired.device_channel_id = target.device_channel_id)`

// enrolmentFileVaultReveal is omitted (nil) when the runtime is off, for an
// agent or bearer caller, for a session that is not a general browser session,
// without device-secrets.reveal, and for an enrolment that is not the
// channel's one current Mac device enrolment.
func enrolmentFileVaultReveal(ctx context.Context, tx pgx.Tx, session auth.Session, id uuid.UUID, runtime EnrolmentRuntime) (*EnrolmentFileVaultReveal, error) {
	if !runtime.FileVaultReveal || session.ReadGrant != nil || session.AgentGrant != nil || session.Scope != auth.GeneralSession {
		return nil, nil
	}
	user, userErr := canonicalid.Read(session.UserID)
	sid, sessionErr := canonicalid.Read(session.ID)
	if userErr != nil || sessionErr != nil {
		return nil, nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return nil, ErrUnavailable
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, user, sid, now, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	fleetAllowed, err := auth.HasFleetCapability(ctx, tx, principal, authz.DeviceSecretsReveal)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !fleetAllowed {
		return nil, nil
	}
	permitted, err := enrolmentActionPermitted(ctx, tx, auth.Actor{Principal: principal}, id, "mdm.filevault.reveal", authz.DeviceSecretsReveal)
	if err != nil || !permitted {
		return nil, err
	}
	var channel string
	err = tx.QueryRow(ctx, fileVaultRevealChannelSQL, id).Scan(&channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || channel == "" || len(channel) > maximumFileVaultRevealLocatorBytes {
		return nil, ErrUnavailable
	}
	locator := &EnrolmentFileVaultReveal{DeviceChannelID: channel}
	var ownerAssignment uuid.UUID
	for _, assignment := range principal.Assignments {
		if assignment.ID != uuid.Nil && authz.CanIssueAgentGrant(assignment.Role) && assignment.Capabilities.Has(authz.DeviceSecretsReveal) {
			ownerAssignment = assignment.ID
			break
		}
	}
	if runtime.FileVaultAgentApproval && ownerAssignment != uuid.Nil {
		if err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM access_assignments
 WHERE user_id=$1 AND id=$2 AND role_source IS DISTINCT FROM 'emergency')`, user, ownerAssignment).Scan(&locator.AgentRevealApprovalAvailable); err != nil {
			return nil, ErrUnavailable
		}
	}
	return locator, nil
}

// maximumFileVaultRevealLocatorBytes is the reveal routes' own path locator
// bound (internal/httpapi/mdm_filevault_reveal_routes.go): a longer channel
// could never be revealed, so it is never offered.
const maximumFileVaultRevealLocatorBytes = 255
