package checkin

import (
	"bytes"
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type rtsVoidRow struct {
	enrolment pgtype.UUID
	expected  []byte
	bound     bool
}
type rtsVoidPostimages struct {
	channel string
	plans   map[uuid.UUID]*rtsVoidRow
	audits  []*rtsAuditPostimage
}

func voidReturnToServicePlansForAuthenticate(ctx context.Context, tx pgx.Tx, channel string) (*rtsVoidPostimages, error) {
	result := &rtsVoidPostimages{channel: channel, plans: make(map[uuid.UUID]*rtsVoidRow)}
	// Read only the exact native UPDATE set, not retained terminal history.
	// Expected state and all non-default columns are declared before that UPDATE.
	rows, err := tx.Query(ctx, `SELECT id,enrolment_id,to_jsonb(p)||jsonb_build_object('state','voided','terminal_at',NULL) FROM mdm_return_to_service_plans p WHERE device_channel_id=$1 AND state='approved'`, channel)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id uuid.UUID
		row := &rtsVoidRow{}
		if err = rows.Scan(&id, &row.enrolment, &row.expected); err != nil {
			rows.Close()
			return nil, err
		}
		if id == uuid.Nil || !nonzeroProducerID(row.enrolment) {
			rows.Close()
			return nil, ErrUnauthenticated
		}
		result.plans[id] = row
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	q := mdmdb.New(tx)
	plans, err := q.VoidMDMReturnToServicePlansForAuthenticate(ctx, channel)
	if err != nil {
		return nil, err
	}
	if len(plans) != len(result.plans) {
		return nil, ErrUnauthenticated
	}
	for _, plan := range plans {
		if !nonzeroProducerID(plan.ID) || !finiteProducerTime(plan.TerminalAt) {
			return nil, ErrUnauthenticated
		}
		row := result.plans[uuid.UUID(plan.ID.Bytes)]
		if row == nil || row.bound || row.enrolment != plan.EnrolmentID {
			return nil, ErrUnauthenticated
		}
		if err = tx.QueryRow(ctx, `SELECT $1::jsonb || jsonb_build_object('terminal_at',$2::timestamptz)`, row.expected, plan.TerminalAt).Scan(&row.expected); err != nil {
			return nil, err
		}
		row.bound = true
		if err = q.DeleteMDMReturnToServiceWiFi(ctx, plan.ID); err != nil {
			return nil, err
		}
		audit, err := rtsAudit(ctx, tx, "mdm.return-to-service.voided", row.enrolment, plan.ID, false, "authenticate", false, false)
		if err != nil {
			return nil, err
		}
		result.audits = append(result.audits, audit)
	}
	return result, nil
}
func (p *rtsVoidPostimages) compare(ctx context.Context, tx pgx.Tx) error {
	if p == nil {
		return ErrUnauthenticated
	}
	for id, expected := range p.plans {
		if !expected.bound {
			return ErrUnauthenticated
		}
		var actual []byte
		var deleted bool
		if err := tx.QueryRow(ctx, `SELECT to_jsonb(p),NOT EXISTS(SELECT 1 FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans p WHERE id=$1`, id).Scan(&actual, &deleted); err != nil {
			return err
		}
		if !deleted || !bytes.Equal(actual, expected.expected) {
			return ErrUnauthenticated
		}
	}
	for _, audit := range p.audits {
		if err := audit.compare(ctx, tx); err != nil {
			return err
		}
	}
	var none bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM mdm_return_to_service_plans WHERE device_channel_id=$1 AND state='approved')`, p.channel).Scan(&none); err != nil {
		return err
	}
	if !none {
		return ErrUnauthenticated
	}
	return nil
}
