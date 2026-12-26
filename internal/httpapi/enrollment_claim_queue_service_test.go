package httpapi

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestEnrollmentClaimQueueQueryRejectsNULTextBeforeDatabaseUse(t *testing.T) {
	t.Parallel()
	for _, query := range []EnrollmentClaimQueueQuery{
		{Search: "Mac\x00name"},
		{Filters: map[string]string{"placement": "lab\x00west"}},
	} {
		if _, err := normalizeEnrollmentClaimQueueQuery(query); !errors.Is(err, ErrEnrollmentClaimQueueInvalid) {
			t.Fatalf("normalize query %#v error = %v, want invalid input", query, err)
		}
	}
}

func TestEnrollmentClaimQueueBoundCursorRejectsLegacyOffsetAndBindsKeyset(t *testing.T) {
	t.Parallel()
	query, err := normalizeEnrollmentClaimQueueQuery(EnrollmentClaimQueueQuery{Sort: "createdAt", Direction: "desc", Filters: map[string]string{"state": "proof-verified"}})
	if err != nil {
		t.Fatal(err)
	}
	cursor := enrollmentClaimQueueBoundCursor{Key: "2026-08-08T10:00:00Z", ID: "11111111-1111-4111-8111-111111111111"}
	encoded := encodeEnrollmentClaimQueueBoundCursor(cursor, query)
	parsed, err := parseEnrollmentClaimQueueBoundCursor(encoded, query)
	if err != nil || parsed.Key != cursor.Key || parsed.ID != cursor.ID {
		t.Fatalf("parse bound cursor = %#v, %v", parsed, err)
	}
	legacy := base64.RawURLEncoding.EncodeToString([]byte(`{"offset":1,"query":{"sort":"createdAt","direction":"desc","filters":{"state":"proof-verified"}}}`))
	if _, err := parseEnrollmentClaimQueueBoundCursor(legacy, query); err == nil {
		t.Fatal("legacy offset cursor was accepted")
	}
	clause, args := enrollmentClaimQueueKeyset(query, cursor)
	if clause != "AND (created_at, id) < ($3::timestamptz, $4::uuid)" || len(args) != 2 || args[0] != cursor.Key || args[1] != cursor.ID {
		t.Fatalf("keyset = %q %#v", clause, args)
	}
}

func TestEscapeEnrollmentClaimQueueILIKE(t *testing.T) {
	t.Parallel()
	if got, want := escapeEnrollmentClaimQueueILIKE(`a\b%_`), `a\\b\%\_`; got != want {
		t.Fatalf("escape enrollment claim search = %q, want %q", got, want)
	}
}

func TestEnrollmentClaimQueueSearchEscapesILIKECharactersWithOneBackslashEscape(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	// PostgreSQL 19 forces standard_conforming_strings on, so one backslash is
	// the only string syntax the search can meet.
	_, err := harness.AdminPool().Exec(ctx, "ALTER ROLE brewmdm_app SET standard_conforming_strings TO off")
	var refused *pgconn.PgError
	if !errors.As(err, &refused) || refused.Code != "0A000" {
		t.Fatalf("set legacy string syntax = %v, want the server to refuse it", err)
	}

	owner, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	service := NewEnrollmentClaimQueueService(harness.ApplicationPool(), 10)
	for _, test := range []struct {
		name   string
		search string
	}{
		{name: "backslash", search: `\`},
		{name: "percent", search: "%"},
		{name: "underscore", search: "_"},
	} {
		t.Run(test.name, func(t *testing.T) {
			claimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCD")
			controlID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCE")
			if _, err := harness.ApplicationPool().Exec(ctx, "UPDATE device_enrollment_claims SET proposed_name = $2 WHERE id = $1", claimID, "Build"+test.search+"Mac"); err != nil {
				t.Fatalf("set proposed device name: %v", err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, "UPDATE device_enrollment_claims SET key_fingerprint = decode(repeat('00', 32), 'hex') WHERE id = $1", controlID); err != nil {
				t.Fatalf("set control fingerprint: %v", err)
			}
			page, err := service.ListEnrollmentClaimsQuery(ctx, owner, EnrollmentClaimQueueQuery{Search: test.search})
			if err != nil || len(page.Items) != 1 || page.Items[0].ClaimID != claimID {
				t.Fatalf("literal %q search = %#v, %v", test.search, page, err)
			}
			if _, err := harness.AdminPool().Exec(ctx, "DELETE FROM device_enrollment_claims WHERE id = ANY($1)", []string{claimID, controlID}); err != nil {
				t.Fatalf("delete test claims: %v", err)
			}
		})
	}
}

func TestEnrollmentClaimQueueShowsClosedBlockedReasonOnlyToOwner(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	owner, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	service := NewEnrollmentClaimQueueService(harness.ApplicationPool(), 10)

	reviewClaimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCD")
	blockedClaimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCE")
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_enrollment_claims
		SET status = 'approved', completion_refusal_reason = 'active-name-conflict', completion_refused_at = clock_timestamp()
		WHERE id = $1`, blockedClaimID); err != nil {
		t.Fatalf("seed blocked completion: %v", err)
	}

	page, err := service.ListEnrollmentClaimsQuery(ctx, owner, EnrollmentClaimQueueQuery{})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("mixed action-required queue = %#v, %v", page, err)
	}
	items := map[string]EnrollmentClaimQueueItem{}
	for _, item := range page.Items {
		items[item.ClaimID] = item
	}
	if item := items[reviewClaimID]; item.State != "proof-verified" || item.RefusalReason != nil || item.RefusedAt != nil {
		t.Fatalf("reviewable item = %#v, want proof-verified without refusal", item)
	}
	if item := items[blockedClaimID]; item.State != "blocked" || item.RefusalReason == nil || *item.RefusalReason != "active-name-conflict" || item.RefusedAt == nil {
		t.Fatalf("blocked item = %#v, want closed active-name-conflict refusal", item)
	}

	blocked, err := service.ListEnrollmentClaimsQuery(ctx, owner, EnrollmentClaimQueueQuery{Filters: map[string]string{"state": "blocked"}})
	if err != nil || len(blocked.Items) != 1 || blocked.Items[0].ClaimID != blockedClaimID {
		t.Fatalf("blocked-only queue = %#v, %v", blocked, err)
	}
	admin, _ := seedOwnerEnrollmentSession(ctx, t, harness, "admin")
	if list, err := service.ListEnrollmentClaimsQuery(ctx, admin, EnrollmentClaimQueueQuery{Filters: map[string]string{"state": "blocked"}}); err != nil || len(list.Items) != 1 || list.Items[0].ClaimID != blockedClaimID {
		t.Fatalf("Admin blocked queue = %#v, %v", list, err)
	}
	operator, _ := seedOwnerEnrollmentSession(ctx, t, harness, "operator")
	if _, err := service.ListEnrollmentClaimsQuery(ctx, operator, EnrollmentClaimQueueQuery{}); !errors.Is(err, ErrEnrollmentClaimQueueForbidden) {
		t.Fatalf("operator blocked queue error = %v, want forbidden", err)
	}
}
