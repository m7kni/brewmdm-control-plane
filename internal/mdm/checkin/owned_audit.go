package checkin

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type rtsAuditPostimage struct {
	id       pgtype.UUID
	expected []byte
}

func rtsAudit(ctx context.Context, tx pgx.Tx, event string, enrolment, plan pgtype.UUID, enabled bool, reason string, bootstrap, fallback bool) (*rtsAuditPostimage, error) {
	if !nonzeroProducerID(enrolment) {
		return nil, ErrUnauthenticated
	}
	var planID any
	if plan.Valid {
		if !nonzeroProducerID(plan) {
			return nil, ErrUnauthenticated
		}
		planID = uuid.UUID(plan.Bytes).String()
	}
	data, err := json.Marshal(map[string]any{"schemaVersion": 1, "actorKind": "mdm-enrolment", "planId": planID, "enabled": enabled, "reason": reason, "bootstrapIncluded": bootstrap, "fullEraseFallback": fallback})
	if err != nil {
		return nil, err
	}
	// Declare the entire audit row BEFORE INSERT. No returned event, actor,
	// subject or payload is allowed to teach this expectation after the write.
	expected := &rtsAuditPostimage{}
	if err = tx.QueryRow(ctx, `SELECT to_jsonb(jsonb_populate_record(NULL::audit_events,jsonb_build_object('event_type',$1::text,'actor_user_id',NULL,'actor_device_id',NULL,'subject_id',$2::uuid,'data',$3::jsonb)))`, event, enrolment, data).Scan(&expected.expected); err != nil {
		return nil, err
	}
	outcome, err := mdmdb.New(tx).InsertMDMReturnToServiceAudit(ctx, mdmdb.InsertMDMReturnToServiceAuditParams{EventType: event, EnrolmentID: enrolment, Data: data})
	if err != nil {
		return nil, err
	}
	if !nonzeroProducerID(outcome.ID) || !finiteProducerTime(outcome.OccurredAt) {
		return nil, ErrUnauthenticated
	}
	expected.id = outcome.ID
	if err = tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('id',$2::uuid,'occurred_at',$3::timestamptz)`, expected.expected, outcome.ID, outcome.OccurredAt).Scan(&expected.expected); err != nil {
		return nil, err
	}
	return expected, nil
}
func (a *rtsAuditPostimage) compare(ctx context.Context, tx pgx.Tx) error {
	if a == nil || !nonzeroProducerID(a.id) {
		return ErrUnauthenticated
	}
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events a WHERE id=$1 AND to_jsonb(a)=$2::jsonb)`, a.id, a.expected).Scan(&exact); err != nil {
		return err
	}
	if !exact {
		return ErrUnauthenticated
	}
	return nil
}
