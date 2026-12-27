package profiles

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// FileVaultRotationSchedule is the scheduled personal recovery key rotation
// set on one FileVault document (BMC-0385). A nil interval is no schedule.
type FileVaultRotationSchedule struct {
	DocumentID     string `json:"documentId"`
	IntervalMonths *int   `json:"intervalMonths"`
}

// SetFileVaultRotationSchedule sets or clears the rotation interval, in whole
// months bounded by the limits file, of one FileVault document. It requires
// fresh operations.create authority covering the document's target, re-proved
// before commit, because the server then rotates the document's devices' keys
// on its own. An exclusion document carries no schedule. Setting the interval
// it already has writes nothing; every change writes one value-free
// mdm.filevault.rotation-schedule-set fact.
func (service *Service) SetFileVaultRotationSchedule(ctx context.Context, session auth.Session, documentID string, months *int) (FileVaultRotationSchedule, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(documentID) {
		return FileVaultRotationSchedule{}, ErrInvalidDelivery
	}
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		return FileVaultRotationSchedule{}, err
	}
	minimum, maximum := limits.IntervalMonthsBounds()
	if months != nil && (*months < minimum || *months > maximum) {
		return FileVaultRotationSchedule{}, ErrInvalidProfile
	}
	owner, sessionID, identityErr := auth.OperationIdentity(session)
	if identityErr != nil {
		return FileVaultRotationSchedule{}, ErrForbidden
	}
	document := mustUUID(documentID)
	result := FileVaultRotationSchedule{DocumentID: documentID}
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireFreshFileVaultScheduleAuthorityTx(ctx, tx, session, owner, sessionID); err != nil {
			return err
		}
		// Read only the immutable identity before taking the same lock as
		// direct, layered and exclusion saves. Read the live mode afterwards.
		var identifier string
		err := tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profile_documents WHERE id=$1 AND editor_kind='filevault'`, document).Scan(&identifier)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := LockLibraryIdentifier(ctx, tx, identifier); err != nil {
			return err
		}
		var mode string
		var enrolmentID uuid.UUID
		err = tx.QueryRow(ctx, `SELECT COALESCE(r.canonical_payload->>'mode',''), d.enrolment_id FROM mdm_profile_documents d JOIN mdm_profile_document_revisions r ON r.id=d.current_revision_id AND r.document_id=d.id WHERE d.id=$1 AND d.editor_kind='filevault' AND d.profile_identifier=$2 FOR UPDATE OF d`, document, identifier).Scan(&mode, &enrolmentID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsCreate, auth.LockNone)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		op := auth.OperationFor("mdm.filevault.rotation-schedule.set", authz.OperationsCreate)
		qualified, err := auth.QualifyForList(ctx, tx, actor, op)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return err
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return err
		}
		if restricted {
			visible, err := DocumentVisibleTx(ctx, tx, actor.Principal.UserID, qualified, document)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
			if err := RequireLocalDeviceProfileEditAuthorityTx(ctx, tx, session, identifier, enrolmentID); err != nil {
				return err
			}
		}
		if months != nil && mode == "exclude" {
			return ErrConflict
		}
		var current *int
		err = tx.QueryRow(ctx, `SELECT interval_months FROM mdm_filevault_rotation_schedules WHERE document_id=$1 FOR UPDATE`, document).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		result.IntervalMonths = months
		if (current == nil && months == nil) || (current != nil && months != nil && *current == *months) {
			return requireFreshFileVaultScheduleAuthorityTx(ctx, tx, session, owner, sessionID)
		}
		now, err = storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		interval := "null"
		if months == nil {
			_, err = tx.Exec(ctx, `DELETE FROM mdm_filevault_rotation_schedules WHERE document_id=$1`, document)
		} else {
			interval = fmt.Sprint(*months)
			_, err = tx.Exec(ctx, `INSERT INTO mdm_filevault_rotation_schedules(document_id,interval_months,set_by_user_id,set_at) VALUES($1,$2,$3,$4) ON CONFLICT (document_id) DO UPDATE SET interval_months=EXCLUDED.interval_months,set_by_user_id=EXCLUDED.set_by_user_id,set_at=EXCLUDED.set_at`, document, *months, owner, now)
		}
		if err != nil {
			return err
		}
		var event uuid.UUID
		if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('mdm.filevault.rotation-schedule-set',$1,$2,$3::jsonb) RETURNING id`, owner, now, fmt.Sprintf(`{"schemaVersion":1,"documentId":%q,"intervalMonths":%s}`, documentID, interval)).Scan(&event); err != nil {
			return err
		}
		if err = audit.LinkAgentEvent(ctx, tx, event); err != nil {
			return err
		}
		// Row locks may outlast the freshness window: re-prove before commit.
		return requireFreshFileVaultScheduleAuthorityTx(ctx, tx, session, owner, sessionID)
	})
	if err != nil {
		return FileVaultRotationSchedule{}, err
	}
	return result, nil
}

func requireFreshFileVaultScheduleAuthorityTx(ctx context.Context, tx pgx.Tx, session auth.Session, owner, sid uuid.UUID) error {
	if session.AgentGrant != nil {
		err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if auth.RequireFreshSessionCapability(ctx, tx, owner, sid, now, authz.OperationsCreate) != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		// A failed statement aborts the transaction: that is a dependency
		// failure, not a refusal.
		if _, probe := tx.Exec(ctx, `SELECT 1`); probe != nil {
			return fmt.Errorf("FileVault rotation schedule authority check failed: %w", probe)
		}
		return ErrForbidden
	}
	return nil
}

// clearFileVaultRotationScheduleTx deletes a document's schedule, if any, and
// records the clearing as the session's Owner.
func clearFileVaultRotationScheduleTx(ctx context.Context, tx pgx.Tx, document uuid.UUID, session auth.Session) error {
	tag, err := tx.Exec(ctx, `DELETE FROM mdm_filevault_rotation_schedules WHERE document_id=$1`, document)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	owner, err := canonicalid.Read(session.UserID)
	if err != nil {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	var event uuid.UUID
	if err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('mdm.filevault.rotation-schedule-set',$1,$2,$3::jsonb) RETURNING id`, owner, now, fmt.Sprintf(`{"schemaVersion":1,"documentId":%q,"intervalMonths":null}`, document.String())).Scan(&event); err != nil {
		return err
	}
	return audit.LinkAgentEvent(ctx, tx, event)
}

// fileVaultRotationIntervalTx reads one document's interval; nil is none.
func fileVaultRotationIntervalTx(ctx context.Context, reader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, document uuid.UUID) (*int, error) {
	var months *int
	err := reader.QueryRow(ctx, `SELECT interval_months FROM mdm_filevault_rotation_schedules WHERE document_id=$1`, document).Scan(&months)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return months, err
}
