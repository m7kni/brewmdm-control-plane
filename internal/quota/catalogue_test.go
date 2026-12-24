package quota

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestCatalogueRequestAdmissionUsesOneOpaqueDeviceUserBucket(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller, err := NewCatalogueRequestController(CatalogueRequestPolicy{LocalUserMaximum: 2, LocalUserWindow: time.Hour})
	if err != nil {
		t.Fatalf("NewCatalogueRequestController: %v", err)
	}
	deviceID := uuid.New()
	if catalogueRequestIdentity(deviceID, 501) == catalogueRequestIdentity(deviceID, 502) {
		t.Fatal("distinct daemon-derived UIDs produced one opaque quota identity")
	}
	if catalogueRequestIdentity(deviceID, 501) == catalogueRequestIdentity(uuid.New(), 501) {
		t.Fatal("distinct devices produced one opaque quota identity")
	}

	for range []struct{}{{}, {}} {
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			return controller.AdmitCatalogueRequest(ctx, tx, deviceID.String(), 501)
		}); err != nil {
			t.Fatalf("admit catalogue request: %v", err)
		}
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return controller.AdmitCatalogueRequest(ctx, tx, deviceID.String(), 501)
	}); !errors.Is(err, ErrExhausted) {
		t.Fatalf("catalogue request ceiling error = %v, want exhausted", err)
	}

	var bucketName, identityClass string
	var identityID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT bucket_name, identity_class, identity_id
		FROM admission_resolved_identity_quota_buckets`).Scan(&bucketName, &identityClass, &identityID); err != nil {
		t.Fatalf("read opaque catalogue quota bucket: %v", err)
	}
	if bucketName != string(BucketCatalogueRequestLocalUser) || identityClass != string(IdentityClassAuthenticatedDeviceLocalUser) || identityID != catalogueRequestIdentity(deviceID, 501) {
		t.Fatalf("catalogue quota bucket = %q/%q/%s", bucketName, identityClass, identityID)
	}
}

func TestCatalogueRequestAdmissionRejectsNonCanonicalDeviceIdentity(t *testing.T) {
	controller, err := NewCatalogueRequestController(CatalogueRequestPolicy{LocalUserMaximum: 1, LocalUserWindow: time.Hour})
	if err != nil {
		t.Fatalf("NewCatalogueRequestController: %v", err)
	}
	if err := controller.AdmitCatalogueRequest(context.Background(), nil, uuid.NewString(), 501); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil transaction error = %v, want unavailable", err)
	}
}

func TestResolvedIdentityMaintenancePrunesInjectedCatalogueBucket(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	policy := CatalogueRequestPolicy{LocalUserMaximum: 1, LocalUserWindow: time.Hour}
	catalogue, err := NewCatalogueRequestController(policy)
	if err != nil {
		t.Fatalf("NewCatalogueRequestController: %v", err)
	}
	maintenance, err := NewResolvedIdentityMaintenanceController(policy)
	if err != nil {
		t.Fatalf("NewResolvedIdentityMaintenanceController: %v", err)
	}
	deviceID := uuid.New()
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return catalogue.AdmitCatalogueRequest(ctx, tx, deviceID.String(), 501)
	}); err != nil {
		t.Fatalf("seed catalogue bucket: %v", err)
	}
	identity := catalogueRequestIdentity(deviceID, 501)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE admission_resolved_identity_quota_buckets
		SET available_tokens = $1, refilled_at = clock_timestamp(), cooldown_until = clock_timestamp()
		WHERE bucket_name = $2 AND identity_class = $3 AND identity_id = $4`,
		policy.LocalUserMaximum, string(BucketCatalogueRequestLocalUser), string(IdentityClassAuthenticatedDeviceLocalUser), identity); err != nil {
		t.Fatalf("make catalogue bucket pruneable: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		deleted, err := maintenance.PruneResolvedIdentity(ctx, tx, IdentityClassAuthenticatedDeviceLocalUser, identity)
		if err != nil || !deleted {
			t.Fatalf("PruneResolvedIdentity() deleted=%t err=%v", deleted, err)
		}
		return nil
	}); err != nil {
		t.Fatalf("prune catalogue bucket: %v", err)
	}
	var rows int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM admission_resolved_identity_quota_buckets WHERE identity_id = $1`, identity).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("catalogue quota rows=%d err=%v", rows, err)
	}
}
