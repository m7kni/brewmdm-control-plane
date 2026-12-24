package quota

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestGlobalAdmissionConcurrentRequestsConsumeExactlyTheInjectedBurst(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := &OIDCAdmissionController{policy: BucketPolicy{Burst: 2, RefillEvery: time.Hour}}

	start := make(chan struct{})
	errs := make(chan error, 3)
	var wait sync.WaitGroup
	for range 3 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			errs <- storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				return controller.AdmitOIDCAuthorizationStart(ctx, tx)
			})
		}()
	}
	close(start)
	wait.Wait()
	close(errs)

	admitted, retried := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			admitted++
		case errors.Is(err, ErrExhausted):
			retried++
		default:
			t.Fatalf("concurrent global admission: %v", err)
		}
	}
	if admitted != 2 || retried != 1 {
		t.Fatalf("concurrent global decisions admitted=%d retried=%d", admitted, retried)
	}

	var globalRows, identityRows int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM admission_global_quota_buckets),
		  (SELECT count(*) FROM admission_resolved_identity_quota_buckets)`).
		Scan(&globalRows, &identityRows); err != nil {
		t.Fatalf("read quota rows: %v", err)
	}
	if globalRows != 1 || identityRows != 0 {
		t.Fatalf("global admission rows global=%d identity=%d", globalRows, identityRows)
	}
}

func TestResolvedIdentityBudgetsAreSeparatePerIdentity(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := newCatalogueAdmission(t, BucketPolicy{Burst: 2, RefillEvery: time.Hour})
	device := uuid.New()

	for range 2 {
		if err := admitIdentity(ctx, harness, controller, device, 501); err != nil {
			t.Fatalf("first identity admission: %v", err)
		}
	}
	if err := admitIdentity(ctx, harness, controller, device, 501); !errors.Is(err, ErrExhausted) {
		t.Fatalf("first identity exhaustion = %v", err)
	}
	if err := admitIdentity(ctx, harness, controller, device, 502); err != nil {
		t.Fatalf("second identity admission: %v", err)
	}

	var globalRows, identityRows int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM admission_global_quota_buckets),
		  (SELECT count(*) FROM admission_resolved_identity_quota_buckets)`).
		Scan(&globalRows, &identityRows); err != nil {
		t.Fatalf("read quota rows: %v", err)
	}
	if globalRows != 0 || identityRows != 2 {
		t.Fatalf("post-resolution key separation rows global=%d identity=%d", globalRows, identityRows)
	}
}

func TestAdmissionStateRollsBackWithCallerTransaction(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := &OIDCAdmissionController{policy: BucketPolicy{Burst: 3, RefillEvery: time.Hour}}
	wantRollback := errors.New("rollback caller business effect")

	err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := controller.AdmitOIDCAuthorizationStart(ctx, tx); err != nil {
			return err
		}
		return wantRollback
	})
	if !errors.Is(err, wantRollback) {
		t.Fatalf("caller rollback = %v", err)
	}
	var rows int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM admission_global_quota_buckets`).Scan(&rows); err != nil {
		t.Fatalf("read rolled-back global quotas: %v", err)
	}
	if rows != 0 {
		t.Fatalf("caller rollback retained %d quota rows", rows)
	}
}

func TestAdmissionUsesPostgreSQLTimeForRefillAndCooldown(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := newCatalogueAdmission(t, BucketPolicy{Burst: 2, RefillEvery: time.Hour, Cooldown: time.Hour})
	device := uuid.New()
	identity := catalogueRequestIdentity(device, 501)

	if err := admitIdentity(ctx, harness, controller, device, 501); err != nil {
		t.Fatalf("first admission: %v", err)
	}
	if err := admitIdentity(ctx, harness, controller, device, 501); !errors.Is(err, ErrExhausted) {
		t.Fatalf("cooldown rejection = %v", err)
	}
	makeIdentityBudgetSemanticallyAbsent(ctx, t, harness, identity)
	if err := admitIdentity(ctx, harness, controller, device, 501); err != nil {
		t.Fatalf("database-time refill: %v", err)
	}
}

func TestResolvedIdentityBudgetCanBePrunedAndRecreatedWithoutLosingAdmission(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := newPruningController(t)
	admission := newCatalogueAdmission(t, controller.catalogue)
	device := uuid.New()
	identity := catalogueRequestIdentity(device, 501)

	if err := admitIdentity(ctx, harness, admission, device, 501); err != nil {
		t.Fatalf("seed identity budget: %v", err)
	}
	makeIdentityBudgetSemanticallyAbsent(ctx, t, harness, identity)
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		deleted, err := controller.PruneResolvedIdentity(ctx, tx, IdentityClassAuthenticatedDeviceLocalUser, identity)
		if err != nil {
			return err
		}
		if !deleted {
			t.Fatal("semantically absent identity budget was not pruned")
		}
		return nil
	}); err != nil {
		t.Fatalf("prune identity budget: %v", err)
	}
	if err := admitIdentity(ctx, harness, admission, device, 501); err != nil {
		t.Fatalf("recreate identity budget: %v", err)
	}
	var rows, available int64
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*), min(available_tokens)
		FROM admission_resolved_identity_quota_buckets
		WHERE identity_id = $1`, identity).Scan(&rows, &available); err != nil {
		t.Fatalf("read recreated identity budget: %v", err)
	}
	if rows != 1 || available != 1 {
		t.Fatalf("recreated identity budget rows=%d available=%d", rows, available)
	}
}

func TestConcurrentPruneAndAdmissionLeaveExactlyOneConsumedIdentityBudget(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := newPruningController(t)
	admission := newCatalogueAdmission(t, controller.catalogue)
	device := uuid.New()
	identity := catalogueRequestIdentity(device, 501)
	if err := admitIdentity(ctx, harness, admission, device, 501); err != nil {
		t.Fatalf("seed identity budget: %v", err)
	}
	makeIdentityBudgetSemanticallyAbsent(ctx, t, harness, identity)

	start := make(chan struct{})
	errs := make(chan error, 2)
	go func() {
		<-start
		errs <- admitIdentity(ctx, harness, admission, device, 501)
	}()
	go func() {
		<-start
		errs <- storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := controller.PruneResolvedIdentity(ctx, tx, IdentityClassAuthenticatedDeviceLocalUser, identity)
			return err
		})
	}()
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent prune/admission: %v", err)
		}
	}

	var rows, available int64
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*), min(available_tokens)
		FROM admission_resolved_identity_quota_buckets
		WHERE identity_id = $1`, identity).Scan(&rows, &available); err != nil {
		t.Fatalf("read concurrent identity budget: %v", err)
	}
	if rows != 1 || available != 1 {
		t.Fatalf("concurrent final budget rows=%d available=%d", rows, available)
	}
}

func TestResolvedIdentityMaintenanceCursorCannotStarvePrunableSuffix(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := newPruningController(t)
	identities := []uuid.UUID{
		uuid.MustParse("00000000-0000-0000-0000-000000000001"),
		uuid.MustParse("00000000-0000-0000-0000-000000000002"),
		uuid.MustParse("00000000-0000-0000-0000-000000000003"),
		uuid.MustParse("00000000-0000-0000-0000-000000000004"),
		uuid.MustParse("00000000-0000-0000-0000-000000000005"),
	}
	for index, identityID := range identities {
		available := int64(0)
		prunable := index >= 2
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO admission_resolved_identity_quota_buckets (
			bucket_name, identity_class, identity_id, available_tokens, refilled_at, cooldown_until
		) VALUES (
			$1, $2, $3, $4,
			CASE WHEN $5::boolean THEN clock_timestamp() - interval '2 hours' ELSE clock_timestamp() END,
			CASE WHEN $5::boolean THEN clock_timestamp() - interval '1 second' ELSE clock_timestamp() + interval '1 hour' END
		)`, string(BucketCatalogueRequestLocalUser), string(IdentityClassAuthenticatedDeviceLocalUser), identityID, available, prunable); err != nil {
			t.Fatalf("seed maintenance identity %s: %v", identityID, err)
		}
	}

	var cursor *ResolvedIdentityQuotaKey
	visited := make([]uuid.UUID, 0, len(identities))
	for {
		err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			page, err := controller.ListResolvedIdentityQuotaBuckets(ctx, tx, cursor, 2)
			if err != nil {
				return err
			}
			for _, key := range page.Buckets {
				visited = append(visited, key.IdentityID)
				if _, err := controller.PruneResolvedIdentity(ctx, tx, key.IdentityClass, key.IdentityID); err != nil {
					return err
				}
			}
			cursor = page.Next
			if page.End {
				cursor = nil
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan/prune quota page: %v", err)
		}
		if cursor == nil {
			break
		}
	}
	if len(visited) != len(identities) {
		t.Fatalf("maintenance visited %d identities, want %d", len(visited), len(identities))
	}

	var remaining []uuid.UUID
	rows, err := harness.ApplicationPool().Query(ctx, `
		SELECT identity_id FROM admission_resolved_identity_quota_buckets ORDER BY identity_id`)
	if err != nil {
		t.Fatalf("read remaining identity quotas: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var identityID uuid.UUID
		if err := rows.Scan(&identityID); err != nil {
			t.Fatalf("scan remaining identity quota: %v", err)
		}
		remaining = append(remaining, identityID)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate remaining identity quotas: %v", err)
	}
	if len(remaining) != 2 || remaining[0] != identities[0] || remaining[1] != identities[1] {
		t.Fatalf("remaining prefix = %v", remaining)
	}

	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		page, err := controller.ListResolvedIdentityQuotaBuckets(ctx, tx, nil, 2)
		if err != nil {
			return err
		}
		if !page.End || page.Next != nil || len(page.Buckets) != 2 ||
			page.Buckets[0].IdentityID != identities[0] || page.Buckets[1].IdentityID != identities[1] {
			t.Fatalf("wrapped page = %#v", page)
		}
		endCursor := page.Buckets[len(page.Buckets)-1]
		end, err := controller.ListResolvedIdentityQuotaBuckets(ctx, tx, &endCursor, 2)
		if err != nil {
			return err
		}
		if !end.End || end.Next != nil || len(end.Buckets) != 0 {
			t.Fatalf("terminal page = %#v", end)
		}
		return nil
	}); err != nil {
		t.Fatalf("verify cursor wrap/end: %v", err)
	}
}

func TestRunResolvedIdentityPruningIsReceiptIdempotentAndAdvancesOneDurablePage(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := newPruningController(t)
	identities := []uuid.UUID{
		uuid.MustParse("00000000-0000-0000-0000-000000000101"),
		uuid.MustParse("00000000-0000-0000-0000-000000000102"),
		uuid.MustParse("00000000-0000-0000-0000-000000000103"),
	}
	for _, identityID := range identities {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO admission_resolved_identity_quota_buckets (
			bucket_name, identity_class, identity_id, available_tokens, refilled_at, cooldown_until
		) VALUES ($1, $2, $3, 2, clock_timestamp() - interval '2 hours', clock_timestamp() - interval '1 second')`,
			string(BucketCatalogueRequestLocalUser), string(IdentityClassAuthenticatedDeviceLocalUser), identityID); err != nil {
			t.Fatalf("seed prunable identity budget %s: %v", identityID, err)
		}
	}

	runID := uuid.NewString()
	first, err := controller.RunResolvedIdentityPruning(ctx, harness.ApplicationPool(), runID, 2)
	if err != nil || first.RunID != runID || first.AffectedCount != 2 || first.CompletedAt.IsZero() {
		t.Fatalf("first durable pruning = %#v, %v", first, err)
	}
	second, err := controller.RunResolvedIdentityPruning(ctx, harness.ApplicationPool(), runID, 2)
	if err != nil || second != first {
		t.Fatalf("replayed durable pruning = %#v, %v; want %#v", second, err, first)
	}

	var remaining, receipts int
	var cursorID *uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM admission_resolved_identity_quota_buckets),
			(SELECT count(*) FROM quota_maintenance_receipts WHERE run_id = $1),
			(SELECT identity_id FROM quota_maintenance_cursors WHERE maintenance_class = 'resolved-identity-pruning')`, runID).Scan(&remaining, &receipts, &cursorID); err != nil {
		t.Fatalf("read durable pruning state: %v", err)
	}
	if remaining != 1 || receipts != 1 || cursorID == nil || *cursorID != identities[1] {
		t.Fatalf("durable pruning remaining=%d receipts=%d cursor=%v", remaining, receipts, cursorID)
	}
}

// The catalogue bucket is kept until it has refilled. Buckets the retired local
// sign-in left behind go on the first pass, spent or not.
func TestResolvedIdentityMaintenanceHandlesEveryStoredBucketShape(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller := newPruningController(t)

	// An empty bucket with no cooldown, as the catalogue policy leaves one, is
	// kept only because it has not refilled.
	spent := func(bucket BucketName, class IdentityClass, identity uuid.UUID) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO admission_resolved_identity_quota_buckets (
			bucket_name, identity_class, identity_id, available_tokens, refilled_at, cooldown_until
		) VALUES ($1, $2, $3, 0, clock_timestamp(), clock_timestamp())`, string(bucket), string(class), identity); err != nil {
			t.Fatalf("seed %s bucket: %v", class, err)
		}
	}
	spent(BucketRecoveryRequestAddress, IdentityClassOpaqueRecoveryAddress, uuid.New())
	spent(BucketTenantEmailLoginIdentity, IdentityClassActiveEmailIdentity, uuid.New())
	spent(BucketTenantEmailLoginIdentity, IdentityClassPendingInvitation, uuid.New())
	live, refilledIdentity := uuid.New(), uuid.New()
	spent(BucketCatalogueRequestLocalUser, IdentityClassAuthenticatedDeviceLocalUser, live)
	spent(BucketCatalogueRequestLocalUser, IdentityClassAuthenticatedDeviceLocalUser, refilledIdentity)
	makeIdentityBudgetSemanticallyAbsent(ctx, t, harness, refilledIdentity)

	runID := uuid.NewString()
	first, err := controller.RunResolvedIdentityPruning(ctx, harness.ApplicationPool(), runID, 6)
	if err != nil || first.RunID != runID || first.AffectedCount != 4 || first.CompletedAt.IsZero() {
		t.Fatalf("maintenance = %#v, %v; want four pruned", first, err)
	}
	second, err := controller.RunResolvedIdentityPruning(ctx, harness.ApplicationPool(), runID, 6)
	if err != nil || second != first {
		t.Fatalf("replayed maintenance = %#v, %v; want %#v", second, err, first)
	}

	var remaining, kept int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE identity_id = $1)
		FROM admission_resolved_identity_quota_buckets`, live).Scan(&remaining, &kept); err != nil {
		t.Fatalf("read maintenance state: %v", err)
	}
	if remaining != 1 || kept != 1 {
		t.Fatalf("remaining=%d live=%d, want the spent catalogue bucket alone", remaining, kept)
	}
}

func newPruningController(t *testing.T) *Controller {
	t.Helper()
	controller, err := NewResolvedIdentityMaintenanceController(CatalogueRequestPolicy{LocalUserMaximum: 2, LocalUserWindow: 2 * time.Hour})
	if err != nil {
		t.Fatalf("NewResolvedIdentityMaintenanceController: %v", err)
	}
	return controller
}

func newCatalogueAdmission(t *testing.T, policy BucketPolicy) *CatalogueRequestController {
	t.Helper()
	if !validBucketPolicy(policy) {
		t.Fatal("invalid test bucket policy")
	}
	return &CatalogueRequestController{policy: policy}
}

func admitIdentity(ctx context.Context, harness *testdb.Harness, controller *CatalogueRequestController, device uuid.UUID, uid uint64) error {
	return storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return controller.AdmitCatalogueRequest(ctx, tx, device.String(), uid)
	})
}

func makeIdentityBudgetSemanticallyAbsent(ctx context.Context, t *testing.T, harness *testdb.Harness, identityID uuid.UUID) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE admission_resolved_identity_quota_buckets
		SET refilled_at = clock_timestamp() - interval '2 hours',
		    cooldown_until = clock_timestamp() - interval '1 second'
		WHERE identity_id = $1`, identityID); err != nil {
		t.Fatalf("age identity budget: %v", err)
	}
}
