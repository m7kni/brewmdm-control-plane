package notification

import (
	"context"
	"encoding/binary"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The certificate alerts of one maintenance pass have ids that differ only in
// their last four bytes. A notification names one of them, and the primary key
// finds the rest without reading the other alerts.

// NewCertificateAlarmIDs returns ids for the alerts of one pass.
func NewCertificateAlarmIDs(count int) []uuid.UUID {
	pass := uuid.New()
	ids := make([]uuid.UUID, count)
	for i := range ids {
		ids[i] = pass
		binary.BigEndian.PutUint32(ids[i][12:], uint32(i)) // #nosec G115 -- a pass is bounded by the certificate alarm batch.
	}
	return ids
}

// certificatePass is the range of ids that holds the pass of one alert.
func certificatePass(id uuid.UUID) (first, last uuid.UUID) {
	first, last = id, id
	binary.BigEndian.PutUint32(first[12:], 0)
	binary.BigEndian.PutUint32(last[12:], ^uint32(0))
	return first, last
}

// certificateSubscriptionsInScope returns the group-scoped subscriptions that
// have a device of the alert's pass in their groups, in one statement however
// many subscriptions and certificates there are.
func certificateSubscriptionsInScope(ctx context.Context, tx pgx.Tx, alarm uuid.UUID) (map[uuid.UUID]bool, error) {
	first, last := certificatePass(alarm)
	rows, err := tx.Query(ctx, `SELECT subscription.id FROM notification_subscriptions subscription
		WHERE subscription.event_type=$1 AND subscription.group_scoped AND EXISTS (
			SELECT 1 FROM notification_subscription_groups sg
			JOIN device_groups g ON g.id=sg.group_id
			JOIN mdm_device_certificate_expiry_alarms alarm ON alarm.id BETWEEN $2 AND $3
			WHERE sg.subscription_id=subscription.id AND (`+enrolmentInGroup+`alarm.enrolment_id`+enrolmentInGroupEnd+`))`,
		string(MDMDeviceCertificateExpiry), first, last)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, err
	}
	inScope := make(map[uuid.UUID]bool, len(found))
	for _, id := range found {
		inScope[id] = true
	}
	return inScope, nil
}
