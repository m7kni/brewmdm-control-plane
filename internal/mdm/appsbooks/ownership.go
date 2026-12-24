package appsbooks

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// OwnershipTx reads the one-way latch under the caller's lifecycle scope. Losing
// DDM capabilities, an omitted app, or Authenticate cannot authorize fallback.
func OwnershipTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, bundle string) (bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return false, err
	}
	var owned bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_app_management_ownership WHERE enrolment_id=$1 AND bundle_identifier=$2)`, enrolment, bundle).Scan(&owned)
	return owned, err
}

// ConfirmOwnershipTx only latches a server-assigned declaration after the shared
// status reader proves the current authentication generation and every retained
// report witness. An acknowledged command or saved declaration is insufficient.
func ConfirmOwnershipTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, bundle, declaration string) error {
	if bundle == "" || declaration == "" {
		return ErrInvalid
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	var assigned bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments assigned JOIN mdm_declarations declaration ON declaration.id=assigned.declaration_id WHERE assigned.enrolment_id=$1 AND declaration.identifier=$2 AND declaration.declaration_type='com.apple.configuration.app.managed' AND declaration.current_revision_id IS NOT NULL)`, enrolment, declaration).Scan(&assigned); err != nil {
		return err
	}
	if !assigned {
		return ErrUnavailable
	}
	facts, available, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, enrolment)
	if err != nil {
		return err
	}
	if !available {
		return ErrUnavailable
	}
	for _, item := range facts.Items {
		if item.StatusItem != "app.managed.list" || (item.State != "reported" && item.State != "partial") {
			continue
		}
		var apps []struct {
			Identifier  string    `json:"identifier"`
			Declaration string    `json:"declaration-identifier"`
			State       string    `json:"state"`
			ReportID    string    `json:"reportId"`
			ObservedAt  time.Time `json:"observedAt"`
		}
		if json.Unmarshal(item.Value, &apps) != nil {
			return ErrUnavailable
		}
		for _, app := range apps {
			if app.Identifier != bundle || app.Declaration != declaration || (app.State != "managed" && app.State != "managed-but-uninstalled") || app.ObservedAt.IsZero() {
				continue
			}
			report, err := canonicalid.Read(app.ReportID)
			if err != nil {
				return ErrUnavailable
			}
			result, err := tx.Exec(ctx, `INSERT INTO mdm_app_management_ownership(enrolment_id,bundle_identifier,declaration_identifier,authentication_generation,report_id,confirmed_at)
 SELECT enrolment.id,$2,$3,device.authentication_generation,report.id,$5 FROM mdm_enrolments enrolment JOIN mdm_devices device USING(device_channel_id) JOIN mdm_declaration_status_reports report ON report.enrolment_id=enrolment.id AND report.authentication_generation=device.authentication_generation
 WHERE enrolment.id=$1 AND report.id=$4 AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL
 ON CONFLICT (enrolment_id,bundle_identifier) DO NOTHING`, enrolment, bundle, declaration, report, app.ObservedAt)
			if err != nil {
				return err
			}
			if result.RowsAffected() == 0 {
				owned, err := OwnershipTx(ctx, tx, scope, enrolment, bundle)
				if err != nil {
					return err
				}
				if !owned {
					return ErrUnavailable
				}
			}
			return nil
		}
	}
	return ErrUnavailable
}

// LatchReportedOwnershipTx is safe to invoke before any app publication, including
// after capability loss. It discovers a current assigned declaration from status
// rather than relying on an acknowledged request to claim the transfer happened.
func LatchReportedOwnershipTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, bundle string) (bool, error) {
	owned, err := OwnershipTx(ctx, tx, scope, enrolment, bundle)
	if err != nil || owned {
		return owned, err
	}
	facts, available, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, enrolment)
	if err != nil {
		return false, err
	}
	if !available {
		return false, nil
	}
	for _, item := range facts.Items {
		if item.StatusItem == "app.managed.list" && item.State == "invalid" {
			return false, ErrUnavailable
		}
		if item.StatusItem != "app.managed.list" || (item.State != "reported" && item.State != "partial") {
			continue
		}
		var apps []struct {
			Identifier  string `json:"identifier"`
			Declaration string `json:"declaration-identifier"`
			State       string `json:"state"`
		}
		if json.Unmarshal(item.Value, &apps) != nil {
			return false, ErrUnavailable
		}
		for _, app := range apps {
			if app.Identifier != bundle || app.Declaration == "" || (app.State != "managed" && app.State != "managed-but-uninstalled") {
				continue
			}
			if err := ConfirmOwnershipTx(ctx, tx, scope, enrolment, bundle, app.Declaration); err != nil {
				return false, err
			}
			return true, nil
		}
	}
	return false, nil
}
