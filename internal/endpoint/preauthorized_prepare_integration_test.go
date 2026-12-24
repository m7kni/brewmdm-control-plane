package endpoint_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type preparedLifecycleCoordinate struct {
	authorization endpoint.PreauthorizedEnrollmentAuthorization
	deviceKey     *ecdsa.PrivateKey
	publicKey     []byte
	fingerprint   []byte
}

func newPreparedLifecycleEnvironment(t *testing.T, count int) (*preauthorizedEnrollmentFixture, *endpoint.PreauthorizedEnrollmentService, *endpoint.PreauthorizedEnrollmentPrepareService, []endpoint.PreauthorizedEnrollmentAuthorization) {
	t.Helper()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	owner, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	minted, err := owner.Mint(ctx, fixture.session, preauthorizedMintRequest(fixture.groupID, count))
	if err != nil || len(minted.Authorizations) != count {
		t.Fatalf("Mint(%d)=%#v err=%v", count, minted, err)
	}
	service, err := endpoint.NewPreauthorizedEnrollmentPrepareService(fixture.harness.ApplicationPool(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	return fixture, owner, service, minted.Authorizations
}

// lifecycleCoordinate gives one enrolment token to one new device key.
func lifecycleCoordinate(t *testing.T, authorization endpoint.PreauthorizedEnrollmentAuthorization) preparedLifecycleCoordinate {
	t.Helper()
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return lifecycleCoordinateWithKey(t, authorization, deviceKey)
}

func lifecycleCoordinateWithKey(t *testing.T, authorization endpoint.PreauthorizedEnrollmentAuthorization, deviceKey *ecdsa.PrivateKey) preparedLifecycleCoordinate {
	t.Helper()
	publicKey, err := deviceKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(publicKey)
	return preparedLifecycleCoordinate{authorization: authorization, deviceKey: deviceKey, publicKey: publicKey, fingerprint: fingerprint[:]}
}

func initiateLifecycleClaim(t *testing.T, service *endpoint.PreauthorizedEnrollmentPrepareService, coordinate preparedLifecycleCoordinate) endpoint.PreauthorizedClaimInitiationResult {
	t.Helper()
	claim, err := service.InitiatePreauthorized(context.Background(), endpoint.PreauthorizedClaimInitiationInput{EndpointUpdateVariant: "test", ProposedName: "postgres-lock-regression", PublicKey: base64.RawURLEncoding.EncodeToString(coordinate.publicKey), PreAuthorization: coordinate.authorization.Capability})
	if err != nil || !claim.Created {
		t.Fatalf("InitiatePreauthorized()=%#v err=%v", claim, err)
	}
	return claim
}

func consumeLifecycleClaimProof(t *testing.T, fixture *preauthorizedEnrollmentFixture, claim endpoint.PreauthorizedClaimInitiationResult) []byte {
	t.Helper()
	return consumeLifecycleClaimProofWithPool(t, fixture.harness.ApplicationPool(), claim)
}

func consumeLifecycleClaimProofWithPool(t *testing.T, pool *pgxpool.Pool, claim endpoint.PreauthorizedClaimInitiationResult) []byte {
	t.Helper()
	secret, err := base64.RawURLEncoding.DecodeString(claim.Message["claimSecret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(secret)
	err = store.WithTx(context.Background(), pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		refused, transitionErr := endpoint.VerifyPendingClaimProofTransition(context.Background(), tx, endpoint.ClaimProofRequest{ClaimID: claim.Message["claimId"].(string), SecretDigest: digest[:], UnsignedBody: []byte(`{"proof":"read-only-state"}`)}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
		if refused {
			return endpoint.ErrClaimUnavailable
		}
		return transitionErr
	})
	if err != nil {
		t.Fatalf("VerifyPendingClaimProofTransition: %v", err)
	}
	return digest[:]
}

type lifecycleTableVersion struct{ Count, MaximumXmin int64 }

// The fixture observes xmin to detect even a same-value rewrite. The
// application has column grants on claims and challenges that exclude xmin.
func lifecycleVersionPool(fixture *preauthorizedEnrollmentFixture, table string) *pgxpool.Pool {
	switch table {
	case "device_enrollment_claims", "device_authentication_challenges":
		return fixture.harness.MigrationPool()
	default:
		return fixture.harness.ApplicationPool()
	}
}

// An absent store rules out both a signed response and a new prepare outcome.
func requireNoSignedPrepareTables(t *testing.T, fixture *preauthorizedEnrollmentFixture) {
	t.Helper()
	var absent bool
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT
		to_regclass('public.preauthorized_enrollment_prepare_outcomes') IS NULL AND
		to_regclass('public.preauthorized_enrollment_response_signing_keys') IS NULL AND
		to_regclass('public.preauthorized_enrollment_repair_links') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatalf("retired signed prepare tables must be absent: %v", err)
	}
}

func lifecycleVersions(t *testing.T, fixture *preauthorizedEnrollmentFixture) map[string]lifecycleTableVersion {
	t.Helper()
	requireNoSignedPrepareTables(t, fixture)
	result := make(map[string]lifecycleTableVersion)
	for _, table := range []string{"preauthorized_enrollment_authorizations", "preauthorized_enrollment_authorization_uses", "device_enrollment_claims", "device_authentication_challenges", "preauthorized_enrollment_prepare_audit_events"} {
		var version lifecycleTableVersion
		query := `SELECT count(*),COALESCE(max(xmin::text::bigint),0) FROM ` + table // #nosec G202 -- table names are the fixed literals above.
		if err := lifecycleVersionPool(fixture, table).QueryRow(context.Background(), query).Scan(&version.Count, &version.MaximumXmin); err != nil {
			t.Fatal(err)
		}
		result[table] = version
	}
	return result
}

func preauthorizedBoundaryVersions(t *testing.T, fixture *preauthorizedEnrollmentFixture) map[string]lifecycleTableVersion {
	t.Helper()
	requireNoSignedPrepareTables(t, fixture)
	result := make(map[string]lifecycleTableVersion)
	for _, table := range []string{
		"preauthorized_enrollment_authorizations",
		"preauthorized_enrollment_authorization_uses", "preauthorized_enrollment_prepare_audit_events",
		"device_enrollment_claims", "device_authentication_challenges", "device_authority_receipts",
		"managed_endpoints", "device_keys", "device_sessions", "device_groups", "device_group_revisions",
		"device_group_membership_spans", "audit_events", "outbox_events",
	} {
		var version lifecycleTableVersion
		query := `SELECT count(*),COALESCE(max(xmin::text::bigint),0) FROM ` + table // #nosec G202 -- table names are the fixed literals above.
		if err := lifecycleVersionPool(fixture, table).QueryRow(context.Background(), query).Scan(&version.Count, &version.MaximumXmin); err != nil {
			t.Fatal(err)
		}
		result[table] = version
	}
	return result
}

func TestStartupRefusesOrphanedPreauthorizedKeyVersions(t *testing.T) {
	t.Parallel()
	fixture, _, _, _ := newPreparedLifecycleEnvironment(t, 1)
	ctx := context.Background()
	if err := endpoint.ValidateStoredLookupKeyVersions(ctx, fixture.harness.ApplicationPool(), 8); err == nil {
		t.Fatal("orphaned lookup-key version passed startup validation")
	}
	if err := endpoint.ValidateStoredLookupKeyVersions(ctx, fixture.harness.ApplicationPool(), 8, 7); err != nil {
		t.Fatalf("held lookup-key version refused at startup: %v", err)
	}
	if err := endpoint.ValidateStoredLookupKeyVersions(ctx, fixture.harness.ApplicationPool(), math.MaxInt16+1); err == nil {
		t.Fatal("lookup-key version outside the database range passed startup validation")
	}
}
