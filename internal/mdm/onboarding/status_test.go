package onboarding

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func TestPushStatusExpiryBoundary(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		delta  time.Duration
		status string
	}{{"after", time.Nanosecond, "active"}, {"equal", 0, "expired"}, {"before", -time.Nanosecond, "expired"}} {
		t.Run(tc.name, func(t *testing.T) {
			row := statusTestRow(now)
			row.ExpiresAt.Time = now.Add(tc.delta)
			result, err := projectStatus([]mdmdb.ReadMDMPushOnboardingStatusRow{row})
			if err != nil || result.Certificate == nil || result.Certificate.Status != tc.status || !result.Pending {
				t.Fatalf("expiry classification=%+v err=%v want %s/pending", result, err, tc.status)
			}
		})
	}
}

// PG enforces singleton/current uniqueness and nonnull current hints. These are
// defensive projection checks, not fabricated constraint-weakened PG states.
func TestPushStatusProjectionRefusesAmbiguityAndMalformedFacts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		mutate func(*mdmdb.ReadMDMPushOnboardingStatusRow)
	}{
		{"current multiplicity", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.CurrentCount = 2 }},
		{"pending multiplicity", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.PendingCount = 2 }},
		{"absent row with facts", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.CurrentCount = 0 }},
		{"nonfinite observation", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.ReadAt.InfinityModifier = pgtype.Infinity }},
		{"absent observation", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.ReadAt.Valid = false }},
		{"zero observation", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.ReadAt.Time = time.Time{} }},
		{"unserializable observation", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) {
			r.ReadAt.Time = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
		{"absent expiry", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.ExpiresAt.Valid = false }},
		{"zero expiry", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.ExpiresAt.Time = time.Time{} }},
		{"nonfinite expiry", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.ExpiresAt.InfinityModifier = pgtype.Infinity }},
		{"wrong topic", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.PushTopic.String = "not-push" }},
		{"invalid hint", func(r *mdmdb.ReadMDMPushOnboardingStatusRow) { r.AccountHint.String = "bad\nhint" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := statusTestRow(now)
			tc.mutate(&row)
			result, err := projectStatus([]mdmdb.ReadMDMPushOnboardingStatusRow{row})
			if !errors.Is(err, ErrUnavailable) || result.Certificate != nil || !result.ReadAt.IsZero() {
				t.Fatalf("malformed metadata escaped: %+v %v", result, err)
			}
		})
	}
	row := statusTestRow(now)
	for _, rows := range [][]mdmdb.ReadMDMPushOnboardingStatusRow{nil, {row, row}} {
		if _, err := projectStatus(rows); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("row cardinality %d accepted", len(rows))
		}
	}
	row.AccountHint = pgtype.Text{}
	result, err := projectStatus([]mdmdb.ReadMDMPushOnboardingStatusRow{row})
	if err != nil || result.Certificate == nil || result.Certificate.AccountHint != nil {
		t.Fatalf("defensive null hint=%+v %v", result, err)
	}
}
func statusTestRow(now time.Time) mdmdb.ReadMDMPushOnboardingStatusRow {
	return mdmdb.ReadMDMPushOnboardingStatusRow{ReadAt: pgtype.Timestamptz{Time: now, Valid: true}, CurrentCount: 1, PendingCount: 1, PushTopic: pgtype.Text{String: "com.apple.mgmt.External.fixture", Valid: true}, ExpiresAt: pgtype.Timestamptz{Time: now.Add(time.Hour), Valid: true}, AccountHint: pgtype.Text{String: "self-reported fixture", Valid: true}}
}
