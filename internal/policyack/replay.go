package policyack

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The ordered JSON tuple preserves nulls, field boundaries and the exact
// timestamp spelling. The acknowledgement ID is the global lookup key.
func replayDigest(device uuid.UUID, revision int64, outcome string, reason *string, occurredWire string, delivery pgtype.UUID) ([]byte, error) {
	var deliveryID *uuid.UUID
	if delivery.Valid {
		deliveryID = (*uuid.UUID)(&delivery.Bytes)
	}
	data, err := json.Marshal([]any{device, revision, outcome, reason, occurredWire, deliveryID})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}

// Under the endpoint lock, seed the window once, before the first post-upgrade
// eviction. Old receipts use the projection's ordering. Never refresh a pinned
// receipt merely because it has survived longer than the compact window.
func rememberReplay(ctx context.Context, tx pgx.Tx, device, id uuid.UUID, digest []byte, now time.Time, capacity int) error {
	rows, err := tx.Query(ctx, `SELECT acknowledgement_id,effective_revision,outcome,reason,occurred_at_wire,policy_delivery_id,received_at
		FROM policy_application_acknowledgements WHERE endpoint_id=$1
		AND NOT EXISTS (SELECT 1 FROM policy_application_replays WHERE endpoint_id=$1)
		ORDER BY received_at DESC, acknowledgement_id DESC LIMIT $2`, device, capacity-1)
	if err != nil {
		return err
	}
	defer rows.Close()
	ids, digests, times := []uuid.UUID{id}, [][]byte{digest}, []time.Time{now}
	for rows.Next() {
		var oldID uuid.UUID
		var revision int64
		var outcome, wire string
		var reason *string
		var delivery pgtype.UUID
		var received time.Time
		if err := rows.Scan(&oldID, &revision, &outcome, &reason, &wire, &delivery, &received); err != nil {
			return err
		}
		oldDigest, err := replayDigest(device, revision, outcome, reason, wire, delivery)
		if err != nil {
			return err
		}
		ids, digests, times = append(ids, oldID), append(digests, oldDigest), append(times, received)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// The delete sees only previously committed records. Reserve one slot
	// for each insertion and assign the newest record the highest order.
	_, err = tx.Exec(ctx, `WITH incoming AS (
		INSERT INTO policy_application_replays(acknowledgement_id,endpoint_id,content_digest,received_at)
		SELECT id,$1,digest,received FROM unnest($2::uuid[], $3::bytea[], $4::timestamptz[])
			WITH ORDINALITY AS r(id,digest,received,position) ORDER BY position DESC
	) DELETE FROM policy_application_replays AS replay USING (
		SELECT acknowledgement_id FROM policy_application_replays WHERE endpoint_id=$1 ORDER BY receipt_order DESC OFFSET $5
	) AS expired WHERE replay.endpoint_id=$1 AND replay.acknowledgement_id=expired.acknowledgement_id`,
		device, ids, digests, times, capacity-len(ids))
	return err
}
