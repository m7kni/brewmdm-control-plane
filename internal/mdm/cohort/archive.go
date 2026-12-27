package cohort

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrConfigurationInUse means archiving would conceal a live reference or a
// profile removal that has yet to settle.
var ErrConfigurationInUse = errors.New("configuration is still in use")

// Archive removes a library item from authoring, leaving its revisions and
// delivery history in place. It never withdraws targets or sends a command.
func (w *Withdrawer) Archive(ctx context.Context, session auth.Session, kind, sourceID string) error {
	if w == nil || w.service == nil || w.appender == nil {
		return ErrUnavailable
	}
	if !canonicalid.Valid(sourceID) || (kind != audit.ConfigurationKindDeclaration && kind != audit.ConfigurationKindProfile) {
		return ErrInvalid
	}
	actor, sid, err := writerIDs(session)
	if err != nil {
		return err
	}
	s := w.service
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	return withSourceLockRetry(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.timeouts(ctx, tx); err != nil {
			return err
		}
		now, err := requireArchiveAuthority(ctx, tx, session, actor, sid)
		if err != nil {
			return err
		}
		id := uuid.MustParse(sourceID)
		var identifier string
		if kind == audit.ConfigurationKindDeclaration {
			if _, err := resolveWithdrawalConfiguration(ctx, tx, kind, sourceID); err != nil {
				return err
			}
			err = tx.QueryRow(ctx, `UPDATE mdm_declarations SET archived_at=$2
				WHERE id=$1 AND archived_at IS NULL AND current_revision_id IS NOT NULL
				AND declaration_class IN ('configuration','activation') RETURNING identifier`, id, now).Scan(&identifier)
		} else {
			err = tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profiles WHERE id=$1 AND archived_at IS NULL AND source<>'layer_compiled'`, id).Scan(&identifier)
			if err == nil {
				changed, updateErr := tx.Exec(ctx, `UPDATE mdm_profiles SET archived_at=$2 WHERE profile_identifier=$1 AND archived_at IS NULL AND source<>'layer_compiled'`, identifier, now)
				if updateErr == nil && changed.RowsAffected() == 0 {
					return ErrConflict
				}
				err = updateErr
			}
		}
		if err != nil {
			return err
		}
		// The same fence used by publication closes the check against all
		// direct, cohort and layer writers. A competing writer rolls us back.
		if _, err = tx.Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
			if busy := sourceLockRefusal(err); busy != nil {
				return busy
			}
			return err
		}
		if kind == audit.ConfigurationKindProfile {
			var head uuid.UUID
			var activeVersion bool
			if err = tx.QueryRow(ctx, `SELECT id, EXISTS(SELECT FROM mdm_profiles
				WHERE profile_identifier=$1 AND source<>'layer_compiled' AND archived_at IS NULL)
				FROM mdm_profiles WHERE profile_identifier=$1 AND source<>'layer_compiled'
				ORDER BY created_at DESC,id DESC LIMIT 1`, identifier).Scan(&head, &activeVersion); err != nil {
				return err
			}
			if head != id || activeVersion {
				return ErrConflict
			}
		}
		used, err := configurationInUse(ctx, tx, kind, id, identifier)
		if err != nil {
			return err
		}
		if used {
			return ErrConfigurationInUse
		}
		now, err = requireArchiveAuthority(ctx, tx, session, actor, sid)
		if err != nil {
			return err
		}
		newEvent := audit.NewMDMProfileArchived
		if kind == audit.ConfigurationKindDeclaration {
			newEvent = audit.NewMDMDeclarationArchived
		}
		entry, err := newEvent(actor, id, now)
		if err != nil {
			return err
		}
		if err := w.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, sourceID)
	})
}

func requireArchiveAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, err
	}
	if session.AgentGrant != nil {
		err = auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true)
	} else {
		err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sid, now, authz.OperationsCreate)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, ErrForbidden
	}
	return now, err
}

func configurationInUse(ctx context.Context, tx pgx.Tx, kind string, id uuid.UUID, identifier string) (bool, error) {
	var used bool
	if kind == audit.ConfigurationKindDeclaration {
		reserved, err := declarative.CohortUpdateSourceReservedTx(ctx, tx, id)
		if err != nil || reserved {
			return reserved, err
		}
		err = tx.QueryRow(ctx, `SELECT
			EXISTS(SELECT FROM mdm_declaration_assignments WHERE declaration_id=$1)
			OR EXISTS(SELECT FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r
				ON r.assignment_id=a.id AND r.revision=a.current_revision
				JOIN mdm_declaration_revisions d ON d.id=r.declaration_revision_id
				WHERE r.state='claim' AND d.declaration_id=$1)
			OR EXISTS(SELECT FROM mdm_cohort_desired_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id
				WHERE r.kind IN ('declaration','update-policy') AND r.body #>> '{proposal,sourceId}'=$3
				AND NOT EXISTS(SELECT FROM mdm_configuration_withdrawal_receipts w WHERE w.publication_id=h.publication_id))
			OR EXISTS(SELECT FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
				WHERE d.declaration_class='activation' AND d.archived_at IS NULL AND r.payload->'StandardConfigurations' ? $2)`, id, identifier, id.String()).Scan(&used)
		return used, err
	}
	err := tx.QueryRow(ctx, `SELECT
		EXISTS(SELECT FROM mdm_profile_assignments WHERE profile_identifier=$1 AND owner='direct'
			AND (desired_present OR transition_state<>'absent'))
		OR EXISTS(SELECT FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r
			ON r.assignment_id=a.id AND r.revision=a.current_revision JOIN mdm_profiles p ON p.id=r.profile_id
			WHERE r.state='claim' AND p.profile_identifier=$1)
		OR EXISTS(SELECT FROM mdm_cohort_desired_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id
			JOIN mdm_profiles p ON p.id::text=r.body #>> '{proposal,sourceId}'
			WHERE r.kind='profile' AND p.profile_identifier=$1
			AND NOT EXISTS(SELECT FROM mdm_configuration_withdrawal_receipts w WHERE w.publication_id=h.publication_id))`, identifier).Scan(&used)
	return used, err
}
