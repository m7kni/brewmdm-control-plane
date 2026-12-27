// Package pgconv converts Go primitives into pgtype values with explicit SQL
// NULL semantics and without altering time zones.
package pgconv

import (
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// UUID returns a valid pgtype.UUID for value, including uuid.Nil.
func UUID(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: true}
}

// ZeroToNullUUID returns a pgtype.UUID that is SQL NULL when value is uuid.Nil.
func ZeroToNullUUID(value uuid.UUID) pgtype.UUID {
	if value == uuid.Nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: value, Valid: true}
}

// OptionalUUID returns a pgtype.UUID that is SQL NULL when value is nil, and
// valid otherwise (including when *value is uuid.Nil).
func OptionalUUID(value *uuid.UUID) pgtype.UUID {
	if value == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *value, Valid: true}
}

// Text returns a valid pgtype.Text for value, including the empty string.
func Text(value string) pgtype.Text {
	return pgtype.Text{String: value, Valid: true}
}

// EmptyToNullText returns a pgtype.Text that is SQL NULL when value is empty.
func EmptyToNullText(value string) pgtype.Text {
	if value == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: value, Valid: true}
}

// OptionalText returns a pgtype.Text that is SQL NULL when value is nil, and
// valid otherwise (including when *value is "").
func OptionalText(value *string) pgtype.Text {
	if value == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *value, Valid: true}
}

// Timestamptz returns a valid pgtype.Timestamptz for value, including the zero
// time, preserving value's Location.
func Timestamptz(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value, Valid: true}
}

// ZeroToNullTimestamptz returns a pgtype.Timestamptz that is SQL NULL when
// value.IsZero(), and valid otherwise, preserving value's Location.
func ZeroToNullTimestamptz(value time.Time) pgtype.Timestamptz {
	if value.IsZero() {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: value, Valid: true}
}

// OptionalTimestamptz returns a pgtype.Timestamptz that is SQL NULL when value
// is nil, and valid otherwise (including a zero *value), preserving
// (*value).Location().
func OptionalTimestamptz(value *time.Time) pgtype.Timestamptz {
	if value == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: *value, Valid: true}
}
