package cohort

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type Materializer struct {
	Profiles       *layercompose.Authoring
	ProfileRouting *profiles.PostgresStore
	Declarations   *declarative.PostgresEngine
	Applications   *appinstall.Service
}

func (s *Service) WithMaterializer(m Materializer) *Service { s.materializer = &m; return s }

// MaterialiseOne processes a bounded, exact accepted item. Contention and
// cancellation roll back the whole transaction, retaining pending work. Other
// adapter refusals roll back to the savepoint before recording blocked; the native
// result and completion receipt share the transaction. No browser freshness is
// manufactured, no group membership is re-evaluated, and no network is called.
func (s *Service) MaterialiseOne(ctx context.Context, id string) error {
	if !canonicalid.Valid(id) || s.materializer == nil {
		return ErrInvalid
	}
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.timeouts(ctx, tx); err != nil {
			return err
		}
		var enrolment, workload, revisionID, actor uuid.UUID
		var credential, identity, agentUse uuid.NullUUID
		var publishedApp bool
		item := uuid.MustParse(id)
		err := tx.QueryRow(ctx, `SELECT o.enrolment_id,r.workload_id,r.id,p.actor_user_id,p.credential_id,COALESCE(p.oidc_identity_id,pilot.oidc_identity_id),p.agent_use_id,r.kind='app' FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id JOIN mdm_cohort_publications p ON p.id=r.publication_id
 LEFT JOIN mdm_configuration_rollouts rollout ON rollout.id=p.staged_rollout_id AND rollout.final_publication_id=p.id
 LEFT JOIN mdm_cohort_publications pilot ON pilot.id=rollout.pilot_publication_id AND pilot.actor_user_id=p.actor_user_id
 WHERE o.id=$1`, item).Scan(&enrolment, &workload, &revisionID, &actor, &credential, &identity, &agentUse, &publishedApp)
		if err != nil {
			return err
		}
		// Match publication's authorization prefix before entering lifecycle locks.
		// A publication accepted by an OIDC session has no credential to lock, and
		// no session here to hold off its namespace's retirement, so its connection
		// is held first, in the sign-in lock order.
		var agentRefused bool
		// The publication authorises app installs. The outbox, head
		// and device generation are still checked below.
		if !publishedApp {
			if agentUse.Valid {
				err = mdm.LockAcceptedCohortAgentTx(ctx, tx, item)
				if errors.Is(err, auth.ErrSessionUnavailable) {
					// First classify the exact item as pending or superseded. A
					// refused grant cannot be revived by a later read in this pass.
					agentRefused, err = true, nil
				}
			} else if credential.Valid {
				// A publication an old passkey proved. The authority check below
				// refuses it: that proof is gone.
				_, err = tx.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, actor)
			} else if err = auth.LockOIDCIdentityConnection(ctx, tx, identity.UUID); err == nil {
				_, err = tx.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, actor)
			}
		}
		if err != nil {
			return err
		}
		scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if err != nil {
			return err
		}
		head, err := readTarget(ctx, tx, workload.String(), enrolment.String(), true)
		if err != nil {
			return err
		}
		if s.afterTargetLocked != nil {
			if err = s.afterTargetLocked(ctx, tx); err != nil {
				return err
			}
		}
		var state string
		var present bool
		var raw []byte
		if err = tx.QueryRow(ctx, `SELECT o.state,o.desired_present,r.body FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE o.id=$1 FOR UPDATE OF o`, id).Scan(&state, &present, &raw); err != nil {
			return err
		}
		if state != "pending" {
			return nil
		}
		if head == nil || head.Revision != revisionID.String() || head.Authority != id {
			return markItem(ctx, tx, id, "superseded", "A later accepted desired revision superseded this work.", uuid.Nil)
		}
		var authority *mdm.AcceptedCohortAuthority
		if !agentRefused {
			authority, err = mdm.RequireAcceptedCohortAuthorityTx(ctx, tx, scope, item)
		}
		if agentRefused || err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if ordinaryContention(err) {
				return err
			}
			return markItem(ctx, tx, id, "blocked", "Current lifecycle, authentication generation or accepted Owner authority is unavailable.", uuid.Nil)
		}
		var body Body
		if json.Unmarshal(raw, &body) != nil || contentRevision(body) != body.Proposal.Revision {
			return markItem(ctx, tx, id, "blocked", "The accepted workload body failed its immutable revision check.", uuid.Nil)
		}
		if _, err = tx.Exec(ctx, `SAVEPOINT cohort_native_effect`); err != nil {
			return err
		}
		native, err := s.applyWithReceipt(ctx, tx, scope, authority, body, head, id, present)
		if err != nil {
			if s.materialiseError != nil {
				s.materialiseError(err)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if ordinaryContention(err) {
				return err
			}
			if _, rollbackErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT cohort_native_effect`); rollbackErr != nil {
				return rollbackErr
			}
			return markItem(ctx, tx, id, "blocked", "The workload adapter refused current target, rights, custody or immutable source revision.", uuid.Nil)
		}
		if _, err = tx.Exec(ctx, `RELEASE SAVEPOINT cohort_native_effect`); err != nil {
			return err
		}
		return markItem(ctx, tx, id, "materialised", "Accepted desired state was materialised; delivery and observation remain separate.", native)
	})
}
func markItem(ctx context.Context, tx pgx.Tx, id, state, reason string, native uuid.UUID) error {
	var nativeID any
	if native != uuid.Nil {
		nativeID = native
	}
	_, err := tx.Exec(ctx, `UPDATE mdm_cohort_outbox SET state=$2,reason=$3,native_id=$4,updated_at=clock_timestamp() WHERE id=$1`, id, state, reason, nativeID)
	return err
}

// MaterialisePending is one bounded maintenance pass, not a watcher or retry
// loop. Persisted terminal states make duplicate passes harmless.
func (s *Service) MaterialisePending(ctx context.Context) error {
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_target_heads h ON h.authority_outbox_id=o.id WHERE o.state='pending' ORDER BY o.updated_at,o.id LIMIT $1`, signedBound(s.limits.PageItems))
	if err != nil {
		return err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err = s.MaterialiseOne(ctx, id); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if ordinaryContention(err) {
				continue
			}
			return err
		}
	}
	return nil
}
func ordinaryContention(err error) bool {
	var pgError *pgconn.PgError
	return errors.As(err, &pgError) && (pgError.Code == "40001" || pgError.Code == "40P01" || pgError.Code == "55P03" || pgError.Code == "57014")
}
