package httpapi

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestEnrollmentClaimQueueUsesExclusiveSearchModes(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := t.Context()
	owner, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	const fixtureCode = "0123ABCD"
	wantClaim := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, fixtureCode)
	wantDigest := ownerEnrollmentLocator(fixtureCode)

	var exact, fuzzy, digestBound bool
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = enrollmentClaimQueueQueryTrace(func(data pgx.TraceQueryStartData) {
		if !strings.Contains(data.SQL, "FROM device_enrollment_claims") {
			return
		}
		exact = strings.Contains(data.SQL, "locator_digest =")
		fuzzy = strings.Contains(data.SQL, " ILIKE ")
		for _, arg := range data.Args {
			if digest, ok := arg.([]byte); ok && bytes.Equal(digest, wantDigest) {
				digestBound = true
			}
		}
	})
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := NewEnrollmentClaimQueueService(pool, 1)

	for _, test := range []struct {
		name, search string
		byLocator    bool
	}{
		{name: "locator", search: " " + strings.ToLower(fixtureCode) + " ", byLocator: true},
		{name: "text", search: "build mac"},
	} {
		t.Run(test.name, func(t *testing.T) {
			exact, fuzzy, digestBound = false, false, false
			page, err := service.ListEnrollmentClaimsQuery(t.Context(), owner, EnrollmentClaimQueueQuery{Search: test.search})
			if err != nil || len(page.Items) != 1 || page.Items[0].ClaimID != wantClaim || page.NextCursor != nil {
				t.Fatalf("queue search did not return just the fixture claim: %v", err)
			}
			if exact != test.byLocator || fuzzy == test.byLocator || digestBound != test.byLocator {
				t.Errorf("query used locator=%t, fuzzy=%t, expected digest=%t; want only the selected search mode", exact, fuzzy, digestBound)
			}
		})
	}
}

// Observe which predicates were sent to PostgreSQL without retaining query arguments.
type enrollmentClaimQueueQueryTrace func(pgx.TraceQueryStartData)

func (trace enrollmentClaimQueueQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	trace(data)
	return ctx
}

func (enrollmentClaimQueueQueryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}
