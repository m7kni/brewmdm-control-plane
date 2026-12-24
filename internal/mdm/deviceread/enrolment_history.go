package deviceread

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EnrolmentHistoryEvent describes a retained server-side transition on this
// record. It never exposes the device channel or management credentials.
type EnrolmentHistoryEvent struct {
	Kind string    `json:"kind"`
	At   time.Time `json:"at"`
}

func readEnrolmentHistory(ctx context.Context, tx pgx.Tx, id uuid.UUID, maximumItems uint64) ([]EnrolmentHistoryEvent, bool, error) {
	// A rights archive records when Authenticate superseded the previous
	// profile, not when the device removed it. Retirement also archives
	// rights; report that transition once, from its actual receipt. Only
	// signed CheckOut events naming this enrolment count, never its flags.
	rows, err := tx.Query(ctx, `WITH retirements AS (
 SELECT receipt.id, receipt.retired_at
 FROM mdm_retirement_enrolments retired
 JOIN mdm_enrolment_retirement_receipts receipt ON receipt.id=retired.retirement_id
 WHERE retired.enrolment_id=$1
 )
 SELECT event.kind, event.at FROM (
   SELECT 'released' AS kind, released_at AS at FROM mdm_device_channel_release_receipts WHERE target_enrolment_id=$1
   UNION
   SELECT 'retired', retired_at FROM retirements
   UNION
   SELECT 'reinstated', reinstated_at FROM mdm_device_channel_reinstatements WHERE retirement_id IN (SELECT id FROM retirements)
   UNION
   SELECT 'checked-out', occurred_at FROM mdm_signed_checkout_events WHERE enrolment_id=$1
   UNION
   SELECT 'checked-out', occurred_at FROM mdm_ade_bridge_events WHERE actual_enrolment_id=$1 AND kind='checked-out' AND reason='signed-checkout'
   UNION
   SELECT 'profile-replaced', archived_at FROM mdm_issued_access_rights_archive archive
   WHERE archive.enrolment_id=$1 AND NOT EXISTS (SELECT 1 FROM retirements WHERE retired_at=archive.archived_at)
 ) event ORDER BY event.at DESC, event.kind LIMIT $2`, id, maximumItems+1)
	if err != nil {
		return nil, false, ErrUnavailable
	}
	defer rows.Close()
	var history []EnrolmentHistoryEvent
	for rows.Next() {
		var event EnrolmentHistoryEvent
		if err := rows.Scan(&event.Kind, &event.At); err != nil {
			return nil, false, ErrUnavailable
		}
		event.At = event.At.UTC()
		history = append(history, event)
	}
	if rows.Err() != nil {
		return nil, false, ErrUnavailable
	}
	if uint64(len(history)) > maximumItems {
		return history[:maximumItems], true, nil
	}
	return history, false, nil
}
