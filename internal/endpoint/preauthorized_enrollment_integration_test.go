package endpoint_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type preauthorizedEnrollmentFixture struct {
	harness   *testdb.Harness
	session   auth.Session
	groupID   uuid.UUID
	lookupKey []byte
}

func TestPreauthorizedEnrollmentMintAtomicAndSecretSafe(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatalf("NewPreauthorizedEnrollmentService: %v", err)
	}
	first, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	if err != nil {
		t.Fatalf("Mint(1): %v", err)
	}
	if len(first.Authorizations) != 1 {
		t.Fatalf("Mint(1) returned %d authorizations", len(first.Authorizations))
	}
	capability := first.Authorizations[0].Capability
	rawCapability, err := base64.RawURLEncoding.DecodeString(capability)
	if err != nil || len(rawCapability) != sha256.Size || base64.RawURLEncoding.EncodeToString(rawCapability) != capability {
		t.Fatalf("capability=%q decode=%x error=%v", capability, rawCapability, err)
	}
	var storedMAC []byte
	var storedVersion int16
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT lookup_key_version, lookup_mac FROM preauthorized_enrollment_authorizations WHERE id = $1`, first.Authorizations[0].ID).Scan(&storedVersion, &storedMAC); err != nil {
		t.Fatalf("read lookup material: %v", err)
	}
	if storedVersion != 7 || !bytes.Equal(storedMAC, endpoint.PreauthorizedEnrollmentLookupMAC(fixture.lookupKey, 7, rawCapability)) || bytes.Equal(storedMAC, rawCapability) {
		t.Fatalf("stored lookup material version=%d mac=%x", storedVersion, storedMAC)
	}
	for _, value := range first.Authorizations {
		if len(value.Capability) != 43 || value.Platform != endpoint.PreauthorizedEnrollmentPlatform || value.DeviceIdentityCustody != endpoint.PreauthorizedEnrollmentDeviceCustody || value.State != "active" || value.MaximumUses != 1 || value.UseCount != 0 {
			t.Fatalf("mint projection = %#v", value)
		}
	}

	large, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, endpoint.PreauthorizedEnrollmentMaximumCount))
	if err != nil {
		t.Fatalf("Mint(500): %v", err)
	}
	if len(large.Authorizations) != endpoint.PreauthorizedEnrollmentMaximumCount {
		t.Fatalf("Mint(500) returned %d authorizations", len(large.Authorizations))
	}
	seen := make(map[string]struct{}, len(large.Authorizations))
	for _, value := range large.Authorizations {
		if _, exists := seen[value.Capability]; exists || len(value.Capability) != 43 {
			t.Fatalf("duplicate or malformed capability %q", value.Capability)
		}
		seen[value.Capability] = struct{}{}
	}
	var rows, events, outbox int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM preauthorized_enrollment_authorizations), (SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.minted'), (SELECT count(*) FROM outbox_events WHERE topic = 'audit.event-recorded')`).Scan(&rows, &events, &outbox); err != nil {
		t.Fatal(err)
	}
	if rows != 501 || events != 501 || outbox != 501 {
		t.Fatalf("atomic mint counts rows=%d events=%d outbox=%d", rows, events, outbox)
	}

	failing, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), preauthorizedFailingAppender{}, 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failing.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1)); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentUnavailable) {
		t.Fatalf("failing Mint() error=%v, want unavailable", err)
	}
	var afterRows, afterEvents, afterOutbox int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM preauthorized_enrollment_authorizations), (SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.minted'), (SELECT count(*) FROM outbox_events WHERE topic = 'audit.event-recorded')`).Scan(&afterRows, &afterEvents, &afterOutbox); err != nil {
		t.Fatal(err)
	}
	if afterRows != rows || afterEvents != events || afterOutbox != outbox {
		t.Fatalf("failed mint left effects rows=%d events=%d outbox=%d, want %d/%d/%d", afterRows, afterEvents, afterOutbox, rows, events, outbox)
	}
}

func TestPreauthorizedEnrollmentListIsBoundedAndSecretFree(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 3))
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	capabilities := make([]string, 0, len(minted.Authorizations))
	for _, value := range minted.Authorizations {
		capabilities = append(capabilities, value.Capability)
	}
	page, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 2})
	if err != nil {
		t.Fatalf("List(2): %v", err)
	}
	if len(page.Items) != 2 || page.NextAuthorizationID == "" {
		t.Fatalf("List(2) = items=%d next=%q", len(page.Items), page.NextAuthorizationID)
	}
	for index := 1; index < len(page.Items); index++ {
		previous, current := page.Items[index-1], page.Items[index]
		if previous.CreatedAt.Before(current.CreatedAt) || previous.CreatedAt.Equal(current.CreatedAt) && previous.ID < current.ID {
			t.Fatalf("list order is not (created_at DESC,id DESC): %#v", page.Items)
		}
	}
	pageJSON, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range capabilities {
		if bytes.Contains(pageJSON, []byte(secret)) {
			t.Fatalf("list response contains capability %q: %s", secret, pageJSON)
		}
	}
	for _, value := range page.Items {
		if value.Capability != "" || len(value.BoundDeviceKeyFingerprint) != 0 || value.BoundAt != nil || value.ReservedAt != nil || value.ConsumedAt != nil || value.RevokedAt != nil || value.ExpiredAt != nil {
			t.Fatalf("list projection disclosed secret or unexpected nullable state: %#v", value)
		}
	}
	last, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 2, AfterAuthorizationID: page.NextAuthorizationID})
	if err != nil {
		t.Fatalf("List(cursor): %v", err)
	}
	if len(last.Items) != 1 || last.NextAuthorizationID != "" {
		t.Fatalf("List(cursor) = items=%d next=%q", len(last.Items), last.NextAuthorizationID)
	}
	defaultPage, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: endpoint.PreauthorizedEnrollmentDefaultLimit})
	if err != nil {
		t.Fatalf("List(default): %v", err)
	}
	if len(defaultPage.Items) != 3 || defaultPage.NextAuthorizationID != "" {
		t.Fatalf("List(default) = items=%d next=%q", len(defaultPage.Items), defaultPage.NextAuthorizationID)
	}
	var listed int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.listed'`).Scan(&listed); err != nil {
		t.Fatal(err)
	}
	if listed != 3 {
		t.Fatalf("listed audit count=%d, want 3", listed)
	}
}

func TestPreauthorizedEnrollmentListCountsBatchesAcrossPagesAndFilters(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	primary, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 3))
	if err != nil {
		t.Fatalf("Mint(primary): %v", err)
	}
	secondaryGroupID := preauthorizedEnrollmentFixtureGroup(ctx, t, fixture)
	if _, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(secondaryGroupID, 1)); err != nil {
		t.Fatalf("Mint(secondary): %v", err)
	}
	first, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 2, TargetGroupID: fixture.groupID.String()})
	if err != nil {
		t.Fatalf("List(primary first page): %v", err)
	}
	if first.Total != 3 || len(first.Items) != 2 || first.NextAuthorizationID == "" {
		t.Fatalf("first page total=%d items=%d next=%q, want 3/2/nonempty", first.Total, len(first.Items), first.NextAuthorizationID)
	}
	assertPreauthorizedEnrollmentBatchPage(t, first.Items, primary.Authorizations[0].MintBatchID, fixture.groupID.String(), "Preauthorized test "+fixture.groupID.String(), 3)
	second, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 2, TargetGroupID: fixture.groupID.String(), AfterAuthorizationID: first.NextAuthorizationID})
	if err != nil {
		t.Fatalf("List(primary second page): %v", err)
	}
	if second.Total != 3 || len(second.Items) != 1 || second.NextAuthorizationID != "" {
		t.Fatalf("second page total=%d items=%d next=%q, want 3/1/empty", second.Total, len(second.Items), second.NextAuthorizationID)
	}
	assertPreauthorizedEnrollmentBatchPage(t, second.Items, primary.Authorizations[0].MintBatchID, fixture.groupID.String(), "Preauthorized test "+fixture.groupID.String(), 3)
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state = 'revoked', revoked_at = clock_timestamp(), revoked_by_user_id = $2 WHERE id = $1`, primary.Authorizations[0].ID, fixture.session.UserID); err != nil {
		t.Fatalf("seed revoked authorization: %v", err)
	}
	active, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 2, State: "active", TargetGroupID: fixture.groupID.String()})
	if err != nil {
		t.Fatalf("List(active primary): %v", err)
	}
	if active.Total != 2 || len(active.Items) != 2 {
		t.Fatalf("active primary total=%d items=%d, want 2/2", active.Total, len(active.Items))
	}
	assertPreauthorizedEnrollmentBatchPage(t, active.Items, primary.Authorizations[0].MintBatchID, fixture.groupID.String(), "Preauthorized test "+fixture.groupID.String(), 3)
	revoked, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 2, State: "revoked", TargetGroupID: fixture.groupID.String()})
	if err != nil {
		t.Fatalf("List(revoked primary): %v", err)
	}
	if revoked.Total != 1 || len(revoked.Items) != 1 {
		t.Fatalf("revoked primary total=%d items=%d, want 1/1", revoked.Total, len(revoked.Items))
	}
	assertPreauthorizedEnrollmentBatchPage(t, revoked.Items, primary.Authorizations[0].MintBatchID, fixture.groupID.String(), "Preauthorized test "+fixture.groupID.String(), 3)
	secondary, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 2, TargetGroupID: secondaryGroupID.String()})
	if err != nil {
		t.Fatalf("List(secondary): %v", err)
	}
	if secondary.Total != 1 || len(secondary.Items) != 1 || secondary.Items[0].TargetGroupID != secondaryGroupID.String() {
		t.Fatalf("secondary list=%#v", secondary)
	}
}

func assertPreauthorizedEnrollmentBatchPage(t *testing.T, items []endpoint.PreauthorizedEnrollmentAuthorization, mintBatchID, targetGroupID, targetGroupName string, batchSize int64) {
	t.Helper()
	for _, item := range items {
		if item.MintBatchID != mintBatchID || item.TargetGroupID != targetGroupID || item.TargetGroupName != targetGroupName || item.BatchSize != batchSize {
			t.Fatalf("batch page item=%#v", item)
		}
	}
}

func TestPreauthorizedEnrollmentRevokeIsIdempotentAndTerminal(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	active, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	if err != nil {
		t.Fatal(err)
	}
	activeID := active.Authorizations[0].ID
	first, err := service.Revoke(ctx, fixture.session, activeID)
	if err != nil {
		t.Fatalf("Revoke(active): %v", err)
	}
	second, err := service.Revoke(ctx, fixture.session, activeID)
	if err != nil {
		t.Fatalf("Revoke(revoked): %v", err)
	}
	if first.AlreadyRevoked || !second.AlreadyRevoked || first.ID != second.ID || first.State != second.State || first.Generation != second.Generation || first.RevokedAt != second.RevokedAt || first.UseCount != second.UseCount || first.State != "revoked" || first.Generation != 2 || first.UseCount != 0 {
		t.Fatalf("revoke replay first=%#v second=%#v", first, second)
	}
	var successAudits int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.revoked' AND subject_id = $1`, activeID).Scan(&successAudits); err != nil {
		t.Fatal(err)
	}
	if successAudits != 1 {
		t.Fatalf("revoke success audits=%d, want 1", successAudits)
	}
	var eligible int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE id = $1 AND state IN ('active','reserved') AND expires_at > clock_timestamp() AND use_count < maximum_uses`, activeID).Scan(&eligible); err != nil {
		t.Fatal(err)
	}
	if eligible != 0 {
		t.Fatalf("revoked authorization remained eligible for consumption")
	}

	reserved, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	if err != nil {
		t.Fatal(err)
	}
	reservedID := reserved.Authorizations[0].ID
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state = 'reserved', reserved_at = clock_timestamp() WHERE id = $1`, reservedID); err != nil {
		t.Fatalf("seed reserved row: %v", err)
	}
	reservedResult, err := service.Revoke(ctx, fixture.session, reservedID)
	if err != nil || reservedResult.State != "revoked" || reservedResult.Generation != 2 {
		t.Fatalf("Revoke(reserved) result=%#v error=%v", reservedResult, err)
	}

	consumed, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	if err != nil {
		t.Fatal(err)
	}
	consumedID := consumed.Authorizations[0].ID
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state = 'consumed', use_count = 1, reserved_at = clock_timestamp(), consumed_at = clock_timestamp() WHERE id = $1`, consumedID); err != nil {
		t.Fatalf("seed consumed row: %v", err)
	}
	if _, err := service.Revoke(ctx, fixture.session, consumedID); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentConflict) {
		t.Fatalf("Revoke(consumed) error=%v, want conflict", err)
	}
	expired, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	if err != nil {
		t.Fatal(err)
	}
	expiredID := expired.Authorizations[0].ID
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations SET state = 'expired', expired_at = clock_timestamp() WHERE id = $1`, expiredID); err != nil {
		t.Fatalf("seed expired row: %v", err)
	}
	if _, err := service.Revoke(ctx, fixture.session, expiredID); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentConflict) {
		t.Fatalf("Revoke(expired) error=%v, want conflict", err)
	}
	missingID := uuid.NewString()
	if _, err := service.Revoke(ctx, fixture.session, missingID); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentNotFound) {
		t.Fatalf("Revoke(missing) error=%v, want not found", err)
	}
	var refusals int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.revoke-refused'`).Scan(&refusals); err != nil {
		t.Fatal(err)
	}
	if refusals != 3 {
		t.Fatalf("revoke refusal audits=%d, want 3", refusals)
	}

	rollbackTarget, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	if err != nil {
		t.Fatal(err)
	}
	failing, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), preauthorizedFailingAppender{}, 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failing.Revoke(ctx, fixture.session, rollbackTarget.Authorizations[0].ID); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentUnavailable) {
		t.Fatalf("failing Revoke() error=%v, want unavailable", err)
	}
	var state string
	var generation int64
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT state, generation FROM preauthorized_enrollment_authorizations WHERE id = $1`, rollbackTarget.Authorizations[0].ID).Scan(&state, &generation); err != nil {
		t.Fatal(err)
	}
	if state != "active" || generation != 1 {
		t.Fatalf("failed revoke mutated state=%q generation=%d", state, generation)
	}
}

func TestPreauthorizedEnrollmentServiceRefusalsUseLiveAuthority(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		name   string
		mutate func(context.Context, *testdb.Harness, *preauthorizedEnrollmentFixture) error
	}{
		{name: "operator lacks approval capability", mutate: func(ctx context.Context, harness *testdb.Harness, fixture *preauthorizedEnrollmentFixture) error {
			_, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role = 'operator' WHERE user_id = $1`, fixture.session.UserID)
			return err
		}},
		// Mint, List and Revoke are routine (#1550), so the one session every
		// call here refuses is an idled-out one; the day-old proof case is below.
		{name: "idled-out owner", mutate: func(ctx context.Context, harness *testdb.Harness, fixture *preauthorizedEnrollmentFixture) error {
			_, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 hour', idle_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`, fixture.session.ID)
			return err
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newPreauthorizedEnrollmentFixture(t)
			ctx := context.Background()
			if err := testCase.mutate(ctx, fixture.harness, fixture); err != nil {
				t.Fatalf("mutate authority: %v", err)
			}
			service, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1)); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("Mint refusal error=%v, want forbidden", err)
			}
			if _, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 1}); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("List refusal error=%v, want forbidden", err)
			}
			if _, err := service.Revoke(ctx, fixture.session, "33333333-3333-4333-8333-333333333333"); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("Revoke refusal error=%v, want forbidden", err)
			}
			var refusalCount int
			if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.mint-refused'`).Scan(&refusalCount); err != nil {
				t.Fatal(err)
			}
			if refusalCount != 1 {
				t.Fatalf("mint refusal audits=%d, want 1", refusalCount)
			}
			for _, eventType := range []string{
				"device.enrollment.preauthorization.list-refused",
				"device.enrollment.preauthorization.revoke-refused",
			} {
				if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = $1`, eventType).Scan(&refusalCount); err != nil {
					t.Fatal(err)
				}
				if refusalCount != 1 {
					t.Fatalf("%s audits=%d, want 1", eventType, refusalCount)
				}
			}
			var actor, subject, reason string
			if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT actor_user_id::text, COALESCE(subject_id::text, ''), data->>'reason' FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.mint-refused'`).Scan(&actor, &subject, &reason); err != nil {
				t.Fatal(err)
			}
			if actor != fixture.session.UserID || subject != "" || reason != "authority-refused" {
				t.Fatalf("refusal actor=%q subject=%q reason=%q", actor, subject, reason)
			}
			var rows int
			if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM preauthorized_enrollment_authorizations`).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			if rows != 0 {
				t.Fatalf("refused mint created %d authorization rows", rows)
			}
		})
	}
}

// Enrolment credentials are routine (owner ruling 2026-11-29, #1550): an
// Owner whose sign-in proof is a day old mints and revokes a pre-authorisation
// on the normal signed-in session, unmarked, and List answers too.
func TestPreauthorizedEnrollmentMintAndRevokeAreRoutine(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 day' WHERE id = $1`, fixture.session.ID); err != nil {
		t.Fatal(err)
	}
	mint := auth.WithStepUpSignal(ctx)
	minted, err := service.Mint(mint, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	if err != nil || len(minted.Authorizations) != 1 || auth.StepUpRequired(mint) {
		t.Fatalf("day-old proof Mint() = %#v, %v, marked=%t; want routine success", minted, err, auth.StepUpRequired(mint))
	}
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	revoke := auth.WithStepUpSignal(ctx)
	if _, err := service.Revoke(revoke, fixture.session, minted.Authorizations[0].ID); err != nil || auth.StepUpRequired(revoke) {
		t.Fatalf("day-old proof Revoke() = %v, marked=%t; want routine success", err, auth.StepUpRequired(revoke))
	}
	var state string
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM preauthorized_enrollment_authorizations WHERE id = $1`, minted.Authorizations[0].ID).Scan(&state); err != nil || state != "revoked" {
		t.Fatalf("routine revoke left state=%q err=%v", state, err)
	}
	listed, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 10})
	if err != nil || len(listed.Items) != 1 {
		t.Fatalf("routine List() on the day-old session = %#v, %v", listed, err)
	}
}

func TestPreauthorizedEnrollmentListAuditFailureSuppressesResponse(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1)); err != nil {
		t.Fatalf("seed Mint: %v", err)
	}
	failing, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), preauthorizedFailingAppender{}, 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	result, err := failing.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 1})
	if !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentUnavailable) {
		t.Fatalf("failing List error=%v, want unavailable", err)
	}
	if len(result.Items) != 0 || result.NextAuthorizationID != "" {
		t.Fatalf("failing List returned response projection=%#v", result)
	}
	var rows, listedAudits, listedOutbox int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM preauthorized_enrollment_authorizations),
		       (SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.listed'),
		       (SELECT count(*) FROM outbox_events WHERE topic = 'audit.event-recorded' AND payload->>'auditEventId' IN (SELECT id::text FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.listed'))`).Scan(&rows, &listedAudits, &listedOutbox); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || listedAudits != 0 || listedOutbox != 0 {
		t.Fatalf("failed List effects rows=%d audits=%d outbox=%d, want 1/0/0", rows, listedAudits, listedOutbox)
	}
}

func TestPreauthorizedEnrollmentRefusalAuditFailureTakesPrecedence(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role = 'operator' WHERE user_id = $1`, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	service, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), preauthorizedFailingAppender{}, 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1)); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentUnavailable) {
		t.Fatalf("failing Mint refusal error=%v, want unavailable", err)
	}
	if _, err := service.List(ctx, fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 1}); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentUnavailable) {
		t.Fatalf("failing List refusal error=%v, want unavailable", err)
	}
	if _, err := service.Revoke(ctx, fixture.session, "33333333-3333-4333-8333-333333333333"); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentUnavailable) {
		t.Fatalf("failing Revoke refusal error=%v, want unavailable", err)
	}
	var refusals, rows int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_events WHERE event_type LIKE 'device.enrollment.preauthorization.%refused'),
		       (SELECT count(*) FROM preauthorized_enrollment_authorizations)`).Scan(&refusals, &rows); err != nil {
		t.Fatal(err)
	}
	if refusals != 0 || rows != 0 {
		t.Fatalf("refusal-audit failure left refusals=%d rows=%d, want 0/0", refusals, rows)
	}
}

func TestPreauthorizedEnrollmentRandomnessFailureRollsBackAllEffects(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service, err := endpoint.NewPreauthorizedEnrollmentServiceWithRandom(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey, &preauthorizedFailingAfterFirstRead{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, 2)); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentUnavailable) {
		t.Fatalf("randomness failure error=%v, want unavailable", err)
	}
	var rows, audits, outbox int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM preauthorized_enrollment_authorizations),
		       (SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.preauthorization.minted'),
		       (SELECT count(*) FROM outbox_events WHERE topic = 'audit.event-recorded')`).Scan(&rows, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if rows != 0 || audits != 0 || outbox != 0 {
		t.Fatalf("randomness failure left rows=%d audits=%d outbox=%d, want 0/0/0", rows, audits, outbox)
	}
}

type preauthorizedFailingAppender struct{}

func (preauthorizedFailingAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("preauthorized audit unavailable")
}

type preauthorizedFailingAfterFirstRead struct {
	reads int
}

func (reader *preauthorizedFailingAfterFirstRead) Read(buffer []byte) (int, error) {
	if reader.reads > 0 {
		return 0, errors.New("preauthorized randomness unavailable")
	}
	reader.reads++
	for index := range buffer {
		buffer[index] = byte(index + 1)
	}
	return len(buffer), nil
}

func newPreauthorizedEnrollmentFixture(t *testing.T) *preauthorizedEnrollmentFixture {
	t.Helper()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load authoritative schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)
	userID, sessionID, groupID := uuid.New(), uuid.New(), uuid.New()
	tokenDigest := sha256.Sum256([]byte("preauthorized-session-token-" + sessionID.String()))
	csrfDigest := sha256.Sum256([]byte("preauthorized-session-csrf-" + sessionID.String()))
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id, name, description, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, $2, 'test group', 0, $3, clock_timestamp(), clock_timestamp())`, groupID, "Preauthorized test "+groupID.String(), userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id, revision, name_snapshot, description_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1, 1, $2, 'test group', $3, $4, clock_timestamp())`, groupID, "Preauthorized test "+groupID.String(), bytes.Repeat([]byte{0x17}, sha256.Size), userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision = 1, updated_at = clock_timestamp() WHERE id = $1`, groupID)
		return err
	}); err != nil {
		t.Fatalf("seed Owner/session/group: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return &preauthorizedEnrollmentFixture{
		harness: harness,
		session: auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: auth.GeneralSession},
		groupID: groupID, lookupKey: bytes.Repeat([]byte{0x4d}, sha256.Size),
	}
}

func preauthorizedEnrollmentFixtureGroup(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture) uuid.UUID {
	t.Helper()
	groupID := uuid.New()
	userID, err := uuid.Parse(fixture.session.UserID)
	if err != nil {
		t.Fatalf("parse fixture user ID: %v", err)
	}
	groupName := "Preauthorized test " + groupID.String()
	if err := store.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id, name, description, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, $2, 'test group', 0, $3, clock_timestamp(), clock_timestamp())`, groupID, groupName, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id, revision, name_snapshot, description_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1, 1, $2, 'test group', $3, $4, clock_timestamp())`, groupID, groupName, bytes.Repeat([]byte{0x17}, sha256.Size), userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision = 1, updated_at = clock_timestamp() WHERE id = $1`, groupID)
		return err
	}); err != nil {
		t.Fatalf("seed secondary group: %v", err)
	}
	return groupID
}

func preauthorizedMintRequest(groupID uuid.UUID, count int) endpoint.PreauthorizedEnrollmentMintRequest {
	return endpoint.PreauthorizedEnrollmentMintRequest{
		Count: count, EndpointUpdateVariant: "test", TargetGroupID: groupID.String(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
}

func TestAccessGroupPreauthorisation(t *testing.T) {
	f, _, prepare, authorizations := newPreparedLifecycleEnvironment(t, 1)
	ctx := t.Context()
	claim := initiateLifecycleClaim(t, prepare, lifecycleCoordinate(t, authorizations[0]))
	secret := consumeLifecycleClaimProof(t, f, claim)
	policy := testEnrollmentPolicyRecorder()
	id := claim.Message["claimId"].(string)
	challenge, err := endpoint.NewClaimConsumptionChallengeService(f.harness.ApplicationPool(), policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: id, SecretDigest: secret, UnsignedBody: platformPrefixProposalBody()})
	if err != nil {
		t.Fatal(err)
	}
	owner := uuid.NewString()
	if _, err = f.harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err = f.harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.session.UserID); err != nil {
		t.Fatal(err)
	}
	root := testdb.DeviceAccessGroup(t, f.harness, owner, f.session.UserID, "")
	testdb.SetAccessRule(t, f.harness, owner, root, `{"predicate":{"fact":"device_group","op":"absent","value":"`+f.groupID.String()+`"}}`)
	_, err = endpoint.NewClaimCompletionService(f.harness.ApplicationPool(), audit.NewPostgresAppender(), policy).Complete(ctx, completionRequest(id, secret, fixedDigest(0x47)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
	if !errors.Is(err, endpoint.ErrPreauthorizedPlacementUnavailable) {
		t.Errorf("placement in excluded access group: %v", err)
	}
}
