package profiles

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// Exercise the shared pre-effect boundary using only static claim and receipt
// results. Neither removal path nor a database, queue or device is invoked.
func TestDirectProfileClaimPublicationAuthority(t *testing.T) {
	workload := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	enrolment := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	assignment := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	publication := uuid.MustParse("44444444-4444-4444-8444-444444444444")
	const identifier = "com.example.synthetic-profile"
	const revision int64 = 3
	readFailure := errors.New("receipt read failed")
	for _, tt := range []struct {
		name            string
		matches         int
		readErr         error
		denyOnCheck     int
		wantErr         error
		wantPublication uuid.UUID
		wantEvents      []string
	}{
		{name: "ordinary claim", wantEvents: []string{"lock claim", "authority"}},
		{name: "published claim", matches: 1, wantErr: ErrConflict, wantPublication: publication, wantEvents: []string{"lock claim", "authority", "read receipt", "authority"}},
		{name: "published claim without receipt", matches: 1, readErr: pgx.ErrNoRows, wantErr: ErrConflict, wantEvents: []string{"lock claim", "authority", "read receipt", "authority"}},
		{name: "receipt read fails closed", matches: 1, readErr: readFailure, wantErr: readFailure, wantEvents: []string{"lock claim", "authority", "read receipt"}},
		{name: "ambiguous owner never names a publication", matches: 2, wantErr: ErrConflict, wantEvents: []string{"lock claim", "authority"}},
		{name: "authority expired waiting for the claim", matches: 1, denyOnCheck: 1, wantErr: ErrForbidden, wantEvents: []string{"lock claim", "authority"}},
		{name: "authority expired during the receipt read", matches: 1, denyOnCheck: 2, wantErr: ErrForbidden, wantEvents: []string{"lock claim", "authority", "read receipt", "authority"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var events []string
			rows := &publicationClaimRows{remaining: tt.matches, scan: func(dest ...any) error {
				*dest[0].(*uuid.UUID) = workload
				*dest[1].(*uuid.UUID) = assignment
				*dest[2].(*int64) = revision
				return nil
			}}
			tx := publicationClaimTx{
				claims: func(args ...any) pgx.Rows {
					events = append(events, "lock claim")
					if !slices.Equal(args, []any{enrolment, identifier}) {
						t.Fatalf("claim lookup inputs = %v, want exact enrolment and profile identifier", args)
					}
					return rows
				},
				receipt: func(args ...any) pgx.Row {
					events = append(events, "read receipt")
					if !slices.Equal(args, []any{workload, enrolment, assignment, revision}) {
						t.Fatalf("receipt lookup inputs = %v, want exact workload, enrolment, assignment and revision", args)
					}
					return publicationReceiptRow(func(dest ...any) error {
						if tt.readErr != nil {
							return tt.readErr
						}
						*dest[0].(*uuid.UUID) = publication
						return nil
					})
				},
			}
			checks := 0
			err := guardDirectProfileRemoval(t.Context(), tx, enrolment, identifier, func() error {
				events = append(events, "authority")
				if !rows.closed {
					t.Fatal("authority checked before completing the locked claim read")
				}
				checks++
				if checks == tt.denyOnCheck {
					return ErrForbidden
				}
				return nil
			})
			if !slices.Equal(events, tt.wantEvents) || !errors.Is(err, tt.wantErr) {
				t.Fatalf("decision = %v in steps %v, want %v in steps %v", err, events, tt.wantErr, tt.wantEvents)
			}
			var conflict *PublishedClaimConflict
			if errors.Is(tt.wantErr, ErrConflict) {
				if !errors.As(err, &conflict) || conflict.PublicationID != tt.wantPublication {
					t.Fatalf("expected typed conflict for publication %s, got %v", tt.wantPublication, err)
				}
			} else if errors.As(err, &conflict) {
				t.Fatal("returned publication metadata without a publication conflict")
			}
		})
	}
}

// Exercise the authoring guard without making a direct revision request.
func TestDirectProfileRevisionRefusesPublishedClaim(t *testing.T) {
	workload, enrolment, assignment := uuid.New(), uuid.New(), uuid.New()
	const revision int64 = 1
	tx := publicationClaimTx{receipt: func(args ...any) pgx.Row {
		if !slices.Equal(args, []any{workload, enrolment, assignment, revision}) {
			t.Fatalf("receipt lookup inputs = %v, want the exact claim identity", args)
		}
		return publicationReceiptRow(func(...any) error { return pgx.ErrNoRows })
	}}
	err := RefusePublishedProfileClaim(t.Context(), tx, auth.Session{}, &workload, &enrolment, assignment, revision, func() error { return nil })
	var conflict *PublishedClaimConflict
	if !errors.Is(err, ErrConflict) || !errors.As(err, &conflict) || conflict.PublicationID != uuid.Nil {
		t.Fatalf("published claim without a receipt: want a conflict without publication metadata, got %v", err)
	}
}

type publicationClaimTx struct {
	pgx.Tx
	claims  func(...any) pgx.Rows
	receipt func(...any) pgx.Row
}

func (f publicationClaimTx) Query(_ context.Context, _ string, args ...any) (pgx.Rows, error) {
	return f.claims(args...), nil
}

func (f publicationClaimTx) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	return f.receipt(args...)
}

type publicationClaimRows struct {
	pgx.Rows
	remaining int
	closed    bool
	scan      func(...any) error
}

func (f *publicationClaimRows) Next() bool {
	if f.remaining == 0 {
		return false
	}
	f.remaining--
	return true
}

func (f *publicationClaimRows) Scan(dest ...any) error { return f.scan(dest...) }
func (f *publicationClaimRows) Err() error             { return nil }
func (f *publicationClaimRows) Close()                 { f.closed = true }

type publicationReceiptRow func(...any) error

func (f publicationReceiptRow) Scan(dest ...any) error { return f(dest...) }
