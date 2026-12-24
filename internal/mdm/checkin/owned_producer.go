package checkin

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func finiteProducerTime(stamp pgtype.Timestamptz) bool {
	return stamp.Valid && stamp.InfinityModifier == pgtype.Finite && !stamp.Time.IsZero()
}
func nonzeroProducerID(id pgtype.UUID) bool { return id.Valid && uuid.UUID(id.Bytes) != uuid.Nil }

// Only native producer-default fields may be bound after the write. Every
// other column is already declared from the preimage/request. Existing rows
// must retain their exact original creation timestamp, not adopt a replacement.
func bindCreatedAt(ctx context.Context, tx pgx.Tx, expected []byte, stamp pgtype.Timestamptz, existing bool) ([]byte, error) {
	if !finiteProducerTime(stamp) {
		return nil, ErrUnauthenticated
	}
	var agrees bool
	var bound []byte
	err := tx.QueryRow(ctx, `SELECT NOT $3::boolean OR ($1::jsonb->>'created_at')::timestamptz=$2::timestamptz,$1::jsonb || jsonb_build_object('created_at',$2::timestamptz)`, expected, stamp, existing).Scan(&agrees, &bound)
	if err != nil {
		return nil, err
	}
	if !agrees {
		return nil, ErrUnauthenticated
	}
	return bound, nil
}
