package appsbooks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrDirectRemovalOff      = errors.New("remove when unassigned is not enabled for this direct assignment")
	ErrDirectRemovalDelivery = errors.New("no acknowledged command install for this app on the current enrolment")
)

type directAssignmentTarget struct {
	unit      uuid.UUID
	asset     Asset
	enrolment uuid.UUID
}

// DirectRemovalPreview identifies the exact app and device without changing the
// assignment or queuing a command. The confirmation is not an authority grant.
type DirectRemovalPreview struct {
	Confirmation     string    `json:"confirmation"`
	BundleIdentifier string    `json:"bundleIdentifier"`
	EnrolmentID      uuid.UUID `json:"enrolmentId"`
}

func (s *CatalogueService) previewDirectRemoval(ctx context.Context, session auth.Session, target directAssignmentTarget) (DeviceAssignmentResult, error) {
	var out DirectRemovalPreview
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := readDirectRemovalAuthority(ctx, tx, session); err != nil {
			return err
		}
		preview, assignment, err := s.directRemovalSelection(ctx, tx, target)
		if err != nil {
			return err
		}
		if err := command.PreviewManagedAppWithdrawal(ctx, tx, target.enrolment, preview.BundleIdentifier, assignment); errors.Is(err, command.ErrManagedAppRemovalIneligible) {
			return ErrRemovalNoTargets
		} else if err != nil {
			return err
		}
		out = preview
		return nil
	})
	if err != nil {
		return DeviceAssignmentResult{}, err
	}
	return DeviceAssignmentResult{Preview: &out}, nil
}

func readDirectRemovalAuthority(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrAssignmentUnavailable
	}
	if session.AgentGrant != nil {
		return deviceAssignmentAuthorityError(auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, false, authz.DeviceDestructive))
	}
	for _, capability := range []authz.Capability{authz.OperationsCreate, authz.DeviceDestructive} {
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, capability); err != nil {
			return deviceAssignmentAuthorityError(err)
		}
	}
	return nil
}

// A licence or acknowledgement is not evidence that the app is managed. This
// read proves only that this exact Apps and Books asset went by command on the
// current authentication generation; QueueManagedAppRemoval asks the device
// for current management evidence before any uninstall can be sent.
func (s *CatalogueService) directRemovalSelection(ctx context.Context, tx pgx.Tx, t directAssignmentTarget) (DirectRemovalPreview, uuid.UUID, error) {
	var assignment uuid.UUID
	var optIn, delivered bool
	var generation *uuid.UUID
	var bundle *string
	err := tx.QueryRow(ctx, `SELECT a.id,a.remove_on_unassign,d.authentication_generation,b.bundle_identifier,
 EXISTS (SELECT 1 FROM mdm_apps_books_installs i JOIN mdm_enrolment_queue q ON q.id=i.queue_id
  JOIN mdm_commands c ON c.id=q.command_id
  WHERE (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=(a.unit_id,a.adam_id,a.pricing_param,a.enrolment_id)
   AND i.retired_at IS NULL AND i.declaration_id IS NULL AND i.queued_authentication_generation=d.authentication_generation
   AND q.enrolment_id=a.enrolment_id AND c.request_type='InstallApplication' AND q.state='acknowledged')
 FROM mdm_apps_books_enrolment_assignments a JOIN mdm_enrolments e ON e.id=a.enrolment_id
 JOIN mdm_devices d USING(device_channel_id) LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
 WHERE (a.unit_id,a.adam_id,a.pricing_param,a.enrolment_id)=($1,$2,$3,$4) AND a.removed_at IS NULL
  AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
  AND (e.enrolment_type='device' OR e.enrolment_type='user-enrollment-device' AND d.platform='ios')`, t.unit, t.asset.AdamID, t.asset.PricingParam, t.enrolment).Scan(&assignment, &optIn, &generation, &bundle, &delivered)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || err == nil && !optIn:
		return DirectRemovalPreview{}, uuid.Nil, ErrDirectRemovalOff
	case err != nil:
		return DirectRemovalPreview{}, uuid.Nil, err
	case !delivered || generation == nil || bundle == nil:
		return DirectRemovalPreview{}, uuid.Nil, ErrDirectRemovalDelivery
	}
	input := RemovalRequest{BundleIdentifier: *bundle, TargetKind: "enrolment", TargetID: t.enrolment}
	if !s.validRemoval(input) {
		return DirectRemovalPreview{}, uuid.Nil, ErrDirectRemovalDelivery
	}
	preview := removalPreview(input, []removalTarget{{ID: t.enrolment, Generation: *generation}})
	// A manual-uninstall confirmation (or a retired assignment's review)
	// cannot authorise withdrawal of the currently active assignment.
	digest := sha256.Sum256([]byte("direct-app-assignment-withdrawal\n" + assignment.String() + "\n" + preview.Confirmation))
	return DirectRemovalPreview{hex.EncodeToString(digest[:]), *bundle, t.enrolment}, assignment, nil
}

func (s *CatalogueService) confirmDirectRemoval(ctx context.Context, session auth.Session, target directAssignmentTarget, confirmation string) (DeviceAssignmentResult, error) {
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return DeviceAssignmentResult{}, ErrAssignmentForbidden
	}
	receipt := RemovalReceipt{RequestID: uuid.New(), ChecksQueued: 1}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := readDirectRemovalAuthority(ctx, tx, session); err != nil {
			return err
		}
		scope, err := lockDirectAssignmentTarget(ctx, tx, target.enrolment)
		if err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := requireDeviceAssignmentAuthority(ctx, tx, session, actor, sid, now, true); err != nil {
			return err
		}
		if err := lockDirectAssignmentUnit(ctx, tx, target.unit); err != nil {
			return err
		}
		selection, assignment, err := s.directRemovalSelection(ctx, tx, target)
		if errors.Is(err, ErrDirectRemovalOff) || errors.Is(err, ErrDirectRemovalDelivery) || err == nil && selection.Confirmation != confirmation {
			return ErrRemovalChanged
		}
		if err != nil {
			return err
		}
		retired, err := tx.Exec(ctx, `UPDATE mdm_apps_books_enrolment_assignments SET removed_at=clock_timestamp() WHERE id=$1 AND removed_at IS NULL`, assignment)
		if err != nil {
			return err
		}
		if retired.RowsAffected() != 1 {
			return ErrRemovalChanged
		}
		// The existing blocker checks now see only surviving intent. Any refusal
		// rolls back the retirement as well as the queue and audit writes.
		if err := queueAuditedAppRemoval(ctx, tx, scope, actor, receipt.RequestID, target.enrolment, selection.BundleIdentifier, now); errors.Is(err, command.ErrManagedAppRemovalIneligible) {
			return ErrRemovalNoTargets
		} else if err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, receipt.RequestID.String())
	})
	if err != nil {
		return DeviceAssignmentResult{}, err
	}
	return DeviceAssignmentResult{Receipt: &receipt}, nil
}
