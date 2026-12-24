package appsbooks

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SetDeviceAssignment adds a required app for one device and authorises the
// existing licence worker to allocate its device licence. Withdrawing retires
// only the direct assignment; group coverage is unchanged.
func (s *CatalogueService) SetDeviceAssignment(ctx context.Context, session auth.Session, unit uuid.UUID, asset Asset, enrolment uuid.UUID, assigned bool) error {
	_, err := s.EditDeviceAssignment(ctx, session, unit, asset, enrolment, DeviceAssignmentEdit{Assigned: assigned})
	return err
}

// DeviceAssignmentEdit either changes the direct assignment or reviews or
// confirms command-route removal. Omitted intent preserves an existing choice.
type DeviceAssignmentEdit struct {
	Assigned         bool
	RemoveOnUnassign *bool
	RemoveOnUnenrol  *bool
	AutomaticUpdates *string
	PreviewRemoval   bool
	Confirmation     string
}

// DeviceAssignmentResult includes at most one body. An ordinary edit has none.
type DeviceAssignmentResult struct {
	Preview *DirectRemovalPreview
	Receipt *RemovalReceipt
}

// EditDeviceAssignment changes only one exact direct assignment. Ordinary
// withdrawal never admits an uninstall, even when the saved option is on.
func (s *CatalogueService) EditDeviceAssignment(ctx context.Context, session auth.Session, unit uuid.UUID, asset Asset, enrolment uuid.UUID, edit DeviceAssignmentEdit) (DeviceAssignmentResult, error) {
	adam, err := strconv.ParseInt(asset.AdamID, 10, 64)
	if s == nil || ctx == nil || unit == uuid.Nil || enrolment == uuid.Nil || err != nil || adam <= 0 || strconv.FormatInt(adam, 10) != asset.AdamID || len(asset.AdamID) > s.assign.AdamIDBytes || asset.PricingParam == "" || len(asset.PricingParam) > s.assign.PricingParamBytes {
		return DeviceAssignmentResult{}, ErrInvalid
	}
	if edit.Assigned && (edit.PreviewRemoval || edit.Confirmation != "") || !edit.Assigned && (edit.RemoveOnUnassign != nil || edit.RemoveOnUnenrol != nil || edit.AutomaticUpdates != nil) || edit.PreviewRemoval && edit.Confirmation != "" {
		return DeviceAssignmentResult{}, ErrInvalid
	}
	if edit.AutomaticUpdates != nil && !slices.Contains(AutomaticUpdateChoices(), *edit.AutomaticUpdates) {
		return DeviceAssignmentResult{}, ErrInvalid
	}
	target := directAssignmentTarget{unit, asset, enrolment}
	if edit.PreviewRemoval {
		return s.previewDirectRemoval(ctx, session, target)
	}
	if edit.Confirmation != "" {
		return s.confirmDirectRemoval(ctx, session, target, edit.Confirmation)
	}
	return DeviceAssignmentResult{}, s.setDeviceAssignment(ctx, session, target, edit)
}

func (s *CatalogueService) setDeviceAssignment(ctx context.Context, session auth.Session, target directAssignmentTarget, edit DeviceAssignmentEdit) error {
	user, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return ErrAssignmentForbidden
	}
	unit, asset, enrolment := target.unit, target.asset, target.enrolment
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrAssignmentUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsCreate); err != nil {
			return deviceAssignmentAuthorityError(err)
		}
		if edit.Assigned {
			if _, err := lockDirectAssignmentTarget(ctx, tx, enrolment); err != nil {
				return err
			}
			if now, err = store.DatabaseNow(ctx, tx); err != nil {
				return ErrAssignmentUnavailable
			}
		}
		optIn := edit.RemoveOnUnassign != nil && *edit.RemoveOnUnassign || edit.RemoveOnUnenrol != nil && *edit.RemoveOnUnenrol
		if err := requireDeviceAssignmentAuthority(ctx, tx, session, user, sid, now, optIn); err != nil {
			return err
		}
		if err := lockDirectAssignmentUnit(ctx, tx, unit); err != nil {
			return err
		}
		if edit.Assigned {
			if err := s.assignDevice(ctx, tx, unit, asset, enrolment, user, edit); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `UPDATE mdm_apps_books_enrolment_assignments SET removed_at=clock_timestamp()
 WHERE (unit_id,adam_id,pricing_param,enrolment_id)=($1,$2,$3,$4) AND removed_at IS NULL`, unit, asset.AdamID, asset.PricingParam, enrolment); err != nil {
			return ErrAssignmentUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, unit.String()); err != nil {
			return ErrAssignmentUnavailable
		}
		return nil
	})
}

func requireDeviceAssignmentAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, user, sid uuid.UUID, now time.Time, destructive bool) error {
	if session.AgentGrant != nil {
		var extra []authz.Capability
		if destructive {
			extra = append(extra, authz.DeviceDestructive)
		}
		return deviceAssignmentAuthorityError(auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true, extra...))
	}
	if err := auth.RequireRoutineSessionCapability(ctx, tx, user, sid, now, authz.OperationsCreate); err != nil {
		return deviceAssignmentAuthorityError(err)
	}
	if destructive {
		return deviceAssignmentAuthorityError(requireRemovalAuthority(ctx, tx, session, user, sid, now))
	}
	return nil
}

func deviceAssignmentAuthorityError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrAssignmentForbidden
	}
	return ErrAssignmentUnavailable
}

func lockDirectAssignmentTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (*mdm.TargetMutationScope, error) {
	scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdm.ErrEnrolmentRetired) {
		return nil, ErrAssignmentNotFound
	}
	if err != nil {
		return nil, ErrAssignmentUnavailable
	}
	return scope, nil
}

func lockDirectAssignmentUnit(ctx context.Context, tx pgx.Tx, unit uuid.UUID) error {
	if _, err := lockUnit(ctx, tx, unit); errors.Is(err, pgx.ErrNoRows) {
		return ErrAssignmentNotFound
	} else if err != nil {
		return ErrAssignmentUnavailable
	}
	return nil
}

func (s *CatalogueService) assignDevice(ctx context.Context, tx pgx.Tx, unit uuid.UUID, asset Asset, enrolment, user uuid.UUID, edit DeviceAssignmentEdit) error {
	_, platform, blocker, err := licenceHolder(ctx, tx, licenceKey{unit: unit, asset: asset, enrolment: enrolment})
	if err != nil {
		return ErrAssignmentUnavailable
	}
	if blocker == managedAccountPending {
		blocker = "" // The licence worker registers the person once the app is assigned.
	}
	var eligible bool
	if blocker != "" {
		return ErrDeviceLicenceAsset
	}
	if err := tx.QueryRow(ctx, licenceAssetSQL, unit, asset.AdamID, asset.PricingParam, time.Time{}, []string{platform}).Scan(&eligible); err != nil {
		return ErrAssignmentUnavailable
	}
	if !eligible {
		return ErrDeviceLicenceAsset
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, assignmentCapLockKey); err != nil {
		return ErrAssignmentUnavailable
	}
	var full bool
	if err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_apps_books_group_assignments WHERE removed_at IS NULL) +
 (SELECT count(*) FROM mdm_apps_books_enrolment_assignments WHERE removed_at IS NULL
  AND (unit_id,adam_id,pricing_param,enrolment_id)<>($1,$2,$3,$4)) >= $5`,
		unit, asset.AdamID, asset.PricingParam, enrolment, s.assign.AssignmentRows).Scan(&full); err != nil {
		return ErrAssignmentUnavailable
	}
	if full {
		return ErrAssignmentCapReached
	}
	// The options are immutable on a row, like its assignment author.
	// Changing one retires and replaces it, invalidating old removal reviews.
	var unassign, unenrol bool
	updates := AutomaticUpdatesAlwaysOn
	err = tx.QueryRow(ctx, `UPDATE mdm_apps_books_enrolment_assignments SET removed_at=clock_timestamp()
 WHERE (unit_id,adam_id,pricing_param,enrolment_id)=($1,$2,$3,$4) AND removed_at IS NULL
  AND (install_mode<>'required' OR ($5::boolean IS NOT NULL AND remove_on_unassign<>$5)
   OR ($6::boolean IS NOT NULL AND remove_on_unenroll<>$6)
   OR ($7::text IS NOT NULL AND automatic_updates<>$7))
 RETURNING remove_on_unassign,remove_on_unenroll,automatic_updates`, unit, asset.AdamID, asset.PricingParam, enrolment, edit.RemoveOnUnassign, edit.RemoveOnUnenrol, edit.AutomaticUpdates).Scan(&unassign, &unenrol, &updates)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ErrAssignmentUnavailable
	}
	if edit.RemoveOnUnassign != nil {
		unassign = *edit.RemoveOnUnassign
	}
	if edit.RemoveOnUnenrol != nil {
		unenrol = *edit.RemoveOnUnenrol
	}
	if edit.AutomaticUpdates != nil {
		updates = *edit.AutomaticUpdates
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at,install_mode,remove_on_unassign,remove_on_unenroll,automatic_updates)
 VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),'required',$7,$8,$9)
 ON CONFLICT (unit_id,adam_id,pricing_param,enrolment_id) WHERE removed_at IS NULL DO NOTHING`, uuid.New(), unit, asset.AdamID, asset.PricingParam, enrolment, user, unassign, unenrol, updates); err != nil {
		return ErrAssignmentUnavailable
	}
	// This is only the foreign-key parent of the device's licence target. A
	// direct assignment does not switch on allocation for passive groups.
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_licence_plans(unit_id,adam_id,pricing_param,enabled) VALUES($1,$2,$3,false)
 ON CONFLICT DO NOTHING`, unit, asset.AdamID, asset.PricingParam); err != nil {
		return ErrAssignmentUnavailable
	}
	return nil
}
