package pgconv

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestUUIDConversions(t *testing.T) {
	sample := uuid.MustParse("12345678-9abc-4def-8123-456789abcdef")

	t.Run("UUID", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			input uuid.UUID
			want  pgtype.UUID
		}{
			{
				name:  "non-zero",
				input: sample,
				want:  pgtype.UUID{Bytes: sample, Valid: true},
			},
			{
				name:  "zero stays valid",
				input: uuid.Nil,
				want:  pgtype.UUID{Bytes: uuid.Nil, Valid: true},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := UUID(tc.input); got != tc.want {
					t.Fatalf("UUID(%v) = %+v, want %+v", tc.input, got, tc.want)
				}
			})
		}
	})

	t.Run("ZeroToNullUUID", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			input uuid.UUID
			want  pgtype.UUID
		}{
			{
				name:  "non-zero",
				input: sample,
				want:  pgtype.UUID{Bytes: sample, Valid: true},
			},
			{
				name:  "zero becomes null",
				input: uuid.Nil,
				want:  pgtype.UUID{},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := ZeroToNullUUID(tc.input); got != tc.want {
					t.Fatalf("ZeroToNullUUID(%v) = %+v, want %+v", tc.input, got, tc.want)
				}
			})
		}
	})

	t.Run("OptionalUUID", func(t *testing.T) {
		zero := uuid.Nil
		for _, tc := range []struct {
			name  string
			input *uuid.UUID
			want  pgtype.UUID
		}{
			{
				name:  "nil becomes null",
				input: nil,
				want:  pgtype.UUID{},
			},
			{
				name:  "non-nil zero stays valid",
				input: &zero,
				want:  pgtype.UUID{Bytes: uuid.Nil, Valid: true},
			},
			{
				name:  "non-nil non-zero",
				input: &sample,
				want:  pgtype.UUID{Bytes: sample, Valid: true},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := OptionalUUID(tc.input); got != tc.want {
					t.Fatalf("OptionalUUID(%v) = %+v, want %+v", tc.input, got, tc.want)
				}
			})
		}
	})
}

func TestTextConversions(t *testing.T) {
	empty := ""
	space := " "
	value := "brewmdm"

	t.Run("Text", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			input string
			want  pgtype.Text
		}{
			{
				name:  "non-empty",
				input: value,
				want:  pgtype.Text{String: value, Valid: true},
			},
			{
				name:  "empty stays valid",
				input: empty,
				want:  pgtype.Text{String: "", Valid: true},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := Text(tc.input); got != tc.want {
					t.Fatalf("Text(%q) = %+v, want %+v", tc.input, got, tc.want)
				}
			})
		}
	})

	t.Run("EmptyToNullText", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			input string
			want  pgtype.Text
		}{
			{
				name:  "non-empty",
				input: value,
				want:  pgtype.Text{String: value, Valid: true},
			},
			{
				name:  "whitespace stays valid",
				input: space,
				want:  pgtype.Text{String: space, Valid: true},
			},
			{
				name:  "empty becomes null",
				input: empty,
				want:  pgtype.Text{},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := EmptyToNullText(tc.input); got != tc.want {
					t.Fatalf("EmptyToNullText(%q) = %+v, want %+v", tc.input, got, tc.want)
				}
			})
		}
	})

	t.Run("OptionalText", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			input *string
			want  pgtype.Text
		}{
			{
				name:  "nil becomes null",
				input: nil,
				want:  pgtype.Text{},
			},
			{
				name:  "non-nil empty stays valid",
				input: &empty,
				want:  pgtype.Text{String: "", Valid: true},
			},
			{
				name:  "non-nil non-empty",
				input: &value,
				want:  pgtype.Text{String: value, Valid: true},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := OptionalText(tc.input); got != tc.want {
					t.Fatalf("OptionalText(%v) = %+v, want %+v", tc.input, got, tc.want)
				}
			})
		}
	})
}

func TestTimestamptzConversions(t *testing.T) {
	fixedPlusTwo := time.FixedZone("UTC+2", 2*3600)
	nyLoc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("load America/New_York location: %v", err)
	}

	utcTime := time.Date(2026, 12, 25, 10, 15, 30, 123456000, time.UTC)
	fixedTime := time.Date(2026, 12, 25, 12, 15, 30, 123456000, fixedPlusTwo)
	nyTime := time.Date(2026, 12, 25, 5, 15, 30, 123456000, nyLoc)
	zeroUTC := time.Time{}
	zeroFixed := time.Time{}.In(fixedPlusTwo)

	assertZonePreserved := func(t *testing.T, got pgtype.Timestamptz, wantTime time.Time) {
		t.Helper()
		if !got.Valid {
			t.Fatalf("expected Valid=true, got %+v", got)
		}
		if !got.Time.Equal(wantTime) {
			t.Fatalf("Time = %v, want instant %v", got.Time, wantTime)
		}
		if got.Time.Location() != wantTime.Location() {
			t.Fatalf("Location = %v, want %v", got.Time.Location(), wantTime.Location())
		}
		gotName, gotOffset := got.Time.Zone()
		wantName, wantOffset := wantTime.Zone()
		if gotName != wantName || gotOffset != wantOffset {
			t.Fatalf("Zone = (%s, %d), want (%s, %d)", gotName, gotOffset, wantName, wantOffset)
		}
	}

	t.Run("Timestamptz", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			input time.Time
		}{
			{name: "utc non-zero", input: utcTime},
			{name: "fixed offset non-zero preserves zone", input: fixedTime},
			{name: "iana non-zero preserves zone", input: nyTime},
			{name: "zero stays valid", input: zeroUTC},
			{name: "zero in fixed offset stays valid and preserves zone", input: zeroFixed},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := Timestamptz(tc.input)
				assertZonePreserved(t, got, tc.input)
			})
		}
	})

	t.Run("ZeroToNullTimestamptz", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			input    time.Time
			wantNull bool
		}{
			{name: "utc non-zero", input: utcTime},
			{name: "fixed offset non-zero preserves zone", input: fixedTime},
			{name: "iana non-zero preserves zone", input: nyTime},
			{name: "zero utc becomes null", input: zeroUTC, wantNull: true},
			{name: "zero non-utc becomes null", input: zeroFixed, wantNull: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := ZeroToNullTimestamptz(tc.input)
				if tc.wantNull {
					if got != (pgtype.Timestamptz{}) {
						t.Fatalf("ZeroToNullTimestamptz(%v) = %+v, want zero null Timestamptz", tc.input, got)
					}
					return
				}
				assertZonePreserved(t, got, tc.input)
			})
		}
	})

	t.Run("OptionalTimestamptz", func(t *testing.T) {
		t.Run("nil becomes null", func(t *testing.T) {
			if got := OptionalTimestamptz(nil); got != (pgtype.Timestamptz{}) {
				t.Fatalf("OptionalTimestamptz(nil) = %+v, want zero null Timestamptz", got)
			}
		})

		for _, tc := range []struct {
			name  string
			input time.Time
		}{
			{name: "non-nil zero stays valid", input: zeroUTC},
			{name: "non-nil utc", input: utcTime},
			{name: "non-nil fixed offset preserves zone", input: fixedTime},
			{name: "non-nil iana preserves zone", input: nyTime},
		} {
			t.Run(tc.name, func(t *testing.T) {
				value := tc.input
				got := OptionalTimestamptz(&value)
				assertZonePreserved(t, got, tc.input)
			})
		}
	})
}
