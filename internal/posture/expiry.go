package posture

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type expiredGrant struct {
	id, subject         uuid.UUID
	scope, policy, rule string
	expires             time.Time
	revision            int64
}

// Sweep expiry is independent of a verdict: it reports immutable Owner intent
// ending, never interprets facts or turns an expired exception into recovery.
// The database activation instant silences pre-feature history. Keyset pages
// bound each transaction. Every successfully examined grant receives one closed
// emitted/ineligible disposition; retries and restarts cannot reopen that expiry.
func (service *Service) sweepExpiredExceptions(ctx context.Context) (int, error) {
	var after time.Time
	afterID, afterScope := uuid.Nil, ""
	total := 0
	page := int64(service.limits.FleetDevices) // #nosec G115 -- fleetDevices is schema-bounded below MaxInt32.
	for {
		var grants []expiredGrant
		emitted := 0
		err := service.run(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(ctx context.Context, tx pgx.Tx) error {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			// All custody comes from the grant itself. In particular there is no
			// authentication-generation attribution: a grant is not a DDM fact.
			rows, err := tx.Query(ctx, `WITH candidates AS (
 SELECT id,enrolment_id AS subject,'device'::text AS scope,policy_id,rule_id,expires_at,0::bigint AS revision FROM posture_exceptions WHERE revoked_at IS NULL
 UNION ALL
 SELECT id,group_id,'cohort',policy_id,rule_id,expires_at,group_revision FROM posture_cohort_exceptions WHERE revoked_at IS NULL
 ) SELECT id,subject,scope,policy_id,rule_id,expires_at,revision FROM candidates
 WHERE expires_at > (SELECT activated_at FROM posture_notification_activation WHERE singleton)
 AND expires_at <= $1 AND ($2::timestamptz IS NULL OR (expires_at,id,scope)>($2,$3,$4))
 AND NOT EXISTS (SELECT 1 FROM posture_exception_expiry_receipts receipt WHERE receipt.scope=candidates.scope AND receipt.exception_id=candidates.id AND receipt.expires_at=candidates.expires_at)
 ORDER BY expires_at,id,scope LIMIT $5`, now, nullableTime(after), afterID, afterScope, page)
			if err != nil {
				return err
			}
			for rows.Next() {
				var grant expiredGrant
				if err := rows.Scan(&grant.id, &grant.subject, &grant.scope, &grant.policy, &grant.rule, &grant.expires, &grant.revision); err != nil {
					rows.Close()
					return err
				}
				grants = append(grants, grant)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, grant := range grants {
				applicable, err := expiredGrantApplicable(ctx, tx, grant, page)
				if err != nil {
					return err
				}
				disposition := "ineligible"
				if applicable {
					disposition = "emitted"
				}
				observedAt, err := store.DatabaseNow(ctx, tx)
				if err != nil {
					return err
				}
				// Both successful outcomes are terminal. Errors above are not an
				// ineligible result; any failed commit rolls this entire page back.
				// The emitted receipt, typed audit and outbox intent are one unit.
				tag, err := tx.Exec(ctx, `INSERT INTO posture_exception_expiry_receipts(scope,exception_id,expires_at,recorded_at,disposition) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, grant.scope, grant.id, grant.expires, observedAt, disposition)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 1 || !applicable {
					continue
				}
				entry, err := audit.NewPostureExceptionExpiredEvent(audit.Server(), grant.subject.String(), grant.id.String(), grant.policy, grant.rule, grant.scope, grant.expires, grant.revision)
				if err != nil {
					return err
				}
				if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
					return err
				}
				emitted++
			}
			return nil
		})
		if err != nil {
			return total, err
		}
		total += emitted
		if int64(len(grants)) < page {
			return total, nil
		}
		last := grants[len(grants)-1]
		after, afterID, afterScope = last.expires, last.id, last.scope
	}
}

func nullableTime(at time.Time) any {
	if at.IsZero() {
		return nil
	}
	return at
}

// Preserve grant/revoke target-first ordering. Locking a stored target and its
// grant prevents concurrent revocation/deletion from committing a stale expiry.
// Cohorts use the retained live binding and pinned revision, never group names.
func expiredGrantApplicable(ctx context.Context, tx pgx.Tx, grant expiredGrant, page int64) (bool, error) {
	policy, ok := policyByID(grant.policy)
	if !ok {
		return false, nil
	}
	known, err := inventoryRuleKnown(ctx, tx, policy, grant.rule)
	if err != nil || !known {
		return false, err
	}
	if grant.scope == ScopeDevice {
		platform, err := lockDevice(ctx, tx, grant.subject)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if platform != policy.Platform {
			return false, nil
		}
		var id uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM posture_exceptions WHERE id=$1 AND enrolment_id=$2 AND revoked_at IS NULL AND expires_at=$3 FOR SHARE`, grant.id, grant.subject, grant.expires).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		assigned, err := inventoryRuleAssigned(ctx, tx, policy, grant.subject, grant.rule)
		if err != nil || !assigned {
			return false, err
		}
		inapplicable, err := notApplicable(ctx, tx, policy, grant.subject)
		if err != nil {
			return false, err
		}
		for _, rule := range inapplicable {
			if rule == grant.rule {
				return false, nil
			}
		}
		return true, nil
	}
	var revision int64
	err = tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1 FOR SHARE`, grant.subject).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if revision != grant.revision {
		return false, nil
	}
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT exception.id FROM posture_cohort_exceptions exception
 WHERE exception.id=$1 AND exception.live_group_id=$2 AND exception.group_revision=$3 AND exception.revoked_at IS NULL AND exception.expires_at=$4
 AND NOT EXISTS(SELECT 1 FROM device_group_rules rule WHERE rule.group_id=exception.live_group_id) FOR SHARE`, grant.id, grant.subject, grant.revision, grant.expires).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Reuse the evaluator's exact static-membership/correlation proof. One
	// qualifying current target suffices for the one group-scoped grant event.
	after := uuid.Nil
	for {
		// Bound memory and each membership read by the existing device page.
		// The service transaction deadline also bounds this eligibility search.
		rows, err := tx.Query(ctx, `WITH live AS (SELECT id,group_id,group_revision FROM posture_cohort_exceptions WHERE id=$2), `+cohortMembershipSQL+`
 SELECT enrolment.id FROM member JOIN mdm_enrolments enrolment ON enrolment.id=member.enrolment_id
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 WHERE enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL AND device.platform=$3
 AND enrolment.id>$4 ORDER BY enrolment.id LIMIT $5`, nil, grant.id, policy.Platform, after, page)
		if err != nil {
			return false, err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return false, err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return false, err
		}
		for _, id := range ids {
			if _, err := lockDevice(ctx, tx, id); errors.Is(err, ErrNotFound) {
				continue
			} else if err != nil {
				return false, err
			}
			assigned, err := inventoryRuleAssigned(ctx, tx, policy, id, grant.rule)
			if err != nil {
				return false, err
			}
			if !assigned {
				continue
			}
			inapplicable, err := notApplicable(ctx, tx, policy, id)
			if err != nil {
				return false, err
			}
			applies := true
			for _, rule := range inapplicable {
				if rule == grant.rule {
					applies = false
					break
				}
			}
			if applies {
				return true, nil
			}
		}
		if int64(len(ids)) < page {
			return false, nil
		}
		after = ids[len(ids)-1]
	}
}
