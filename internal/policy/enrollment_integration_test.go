package policy

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestEnrollmentCommitmentProposalCreatesFreshPolicyAuthority(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	var proposal *int64
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		proposal, err = service.LockEnrollmentPolicyCommitment(ctx, tx)
		return err
	}); err != nil {
		t.Fatalf("lock enrollment proposal: %v", err)
	}
	if proposal == nil || *proposal != 1 {
		t.Fatalf("fresh policy authority proposed epoch %v, want 1", proposal)
	}
	var activeEpoch int64
	var roots int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT active_signing_epoch, (SELECT count(*) FROM policy_signing_roots) FROM policy_state WHERE singleton`).Scan(&activeEpoch, &roots); err != nil {
		t.Fatal(err)
	}
	if activeEpoch != 1 || roots != 1 {
		t.Fatalf("fresh policy authority active=%d roots=%d, want 1/1", activeEpoch, roots)
	}
}

func TestFreshEnrollmentCommitmentPersistsBootstrapAuthority(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	fixture := newPolicyEnrollmentFixture()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		insertPolicyEnrollmentHierarchy(ctx, t, tx, owner.userID, fixture, "claim-consumption")
		proposal, err := service.LockEnrollmentPolicyCommitment(ctx, tx)
		if err != nil || proposal == nil || *proposal != 1 {
			return errors.New("fresh policy authority did not produce epoch 1")
		}
		var authorityVersion int64
		if err := tx.QueryRow(ctx, `SELECT authority_version FROM managed_endpoints WHERE id=$1`, fixture.deviceID).Scan(&authorityVersion); err != nil {
			return err
		}
		stored, err := service.RecordEnrollmentPolicyBootstrap(ctx, tx, fixture.deviceID, fixture.keyID, fixture.sessionID, endpoint.EnrollmentPolicyCommitment{DeviceAuthorityVersion: authorityVersion, ExpectedPolicyKeyEpoch: proposal})
		if err != nil || stored.DeviceAuthorityVersion != authorityVersion || stored.ExpectedPolicyKeyEpoch == nil || *stored.ExpectedPolicyKeyEpoch != 1 {
			return errors.New("fresh enrollment commitment was not persisted exactly")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var activeEpoch int64
	var roots int
	var storedEpoch *int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state.active_signing_epoch, (SELECT count(*) FROM policy_signing_roots), entitlement.expected_policy_key_epoch FROM policy_state AS state JOIN policy_bootstrap_entitlements AS entitlement ON true WHERE state.singleton AND entitlement.device_id=$1`, fixture.deviceID).Scan(&activeEpoch, &roots, &storedEpoch); err != nil {
		t.Fatal(err)
	}
	if activeEpoch != 1 || roots != 1 || storedEpoch == nil || *storedEpoch != 1 {
		t.Fatalf("fresh commitment bootstrap authority active=%d roots=%d stored=%v, want 1/1/1", activeEpoch, roots, storedEpoch)
	}
	if transport, err := service.Bootstrap(ctx, endpoint.SessionTokenDigest(fixture.tokenDigest)); err != nil || len(transport) == 0 {
		t.Fatalf("fresh commitment Bootstrap() transport bytes=%d error=%v", len(transport), err)
	}
}

func TestRecordEnrollmentPolicyBootstrapRejectsNilEpoch(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	fixture := newPolicyEnrollmentFixture()
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		insertPolicyEnrollmentHierarchy(ctx, t, tx, owner.userID, fixture, "claim-consumption")
		_, err := service.RecordEnrollmentPolicyBootstrap(ctx, tx, fixture.deviceID, fixture.keyID, fixture.sessionID, endpoint.EnrollmentPolicyCommitment{DeviceAuthorityVersion: 1})
		return err
	})
	if !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("RecordEnrollmentPolicyBootstrap() nil epoch = %v, want unavailable", err)
	}
	var entitlements, roots int
	var activeEpoch int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_bootstrap_entitlements), (SELECT count(*) FROM policy_signing_roots), active_signing_epoch FROM policy_state WHERE singleton`).Scan(&entitlements, &roots, &activeEpoch); err != nil {
		t.Fatal(err)
	}
	if entitlements != 0 || roots != 0 || activeEpoch != 0 {
		t.Fatalf("nil epoch effects entitlements=%d roots=%d active=%d", entitlements, roots, activeEpoch)
	}
}

func TestPolicyBootstrapEntitlementRequiresExpectedEpoch(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	fixture := newPolicyEnrollmentFixture()
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		insertPolicyEnrollmentHierarchy(ctx, t, tx, owner.userID, fixture, "claim-consumption")
		service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
		if _, err := service.LockEnrollmentPolicyCommitment(ctx, tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO policy_bootstrap_entitlements (
				device_id, key_id, enrollment_session_id, key_fingerprint,
				device_authority_version, expected_policy_key_epoch, canonical_origin, created_at
			) VALUES ($1, $2, $3, decode(repeat('01', 32), 'hex'), 1, NULL, 'https://control.example.test', clock_timestamp())`,
			fixture.deviceID, fixture.keyID, fixture.sessionID)
		return err
	})
	if err == nil {
		t.Fatal("policy bootstrap entitlement accepted a null expected epoch")
	}
}

func TestEnrollmentBootstrapHookIsGoOwnedAndAtomicWithCompletionTransaction(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	fixture := newPolicyEnrollmentFixture()
	rollback := errors.New("force completion rollback")
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		insertPolicyEnrollmentHierarchy(ctx, t, tx, owner.userID, fixture, "claim-consumption")
		if err := recordTestEnrollmentPolicyBootstrap(ctx, t, tx, fixture); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("completion transaction = %v, want forced rollback", err)
	}
	var endpoints, entitlements, roots int
	var activeEpoch int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM managed_endpoints), (SELECT count(*) FROM policy_bootstrap_entitlements), (SELECT count(*) FROM policy_signing_roots), active_signing_epoch FROM policy_state WHERE singleton`).Scan(&endpoints, &entitlements, &roots, &activeEpoch); err != nil {
		t.Fatal(err)
	}
	if endpoints != 0 || entitlements != 0 || roots != 0 || activeEpoch != 0 {
		t.Fatalf("completion rollback endpoints=%d entitlements=%d roots=%d active-epoch=%d", endpoints, entitlements, roots, activeEpoch)
	}

	var policyTriggers, securityDefiners, policyPLpgSQL int
	if err := startPolicyFragmentSchema(t).MigrationPool().QueryRow(ctx, `
		SELECT
		 (SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgname LIKE '%policy%'),
		 (SELECT count(*) FROM pg_proc WHERE prosecdef AND pronamespace='public'::regnamespace),
		 (SELECT count(*) FROM pg_proc AS procedure JOIN pg_language AS language ON language.oid=procedure.prolang WHERE procedure.pronamespace='public'::regnamespace AND procedure.proname LIKE 'brewmdm%' AND language.lanname='plpgsql')`).Scan(&policyTriggers, &securityDefiners, &policyPLpgSQL); err != nil {
		t.Fatal(err)
	}
	if policyTriggers != 0 || securityDefiners != 0 || policyPLpgSQL != 0 {
		t.Fatalf("forbidden SQL authority triggers=%d security-definers=%d plpgsql=%d", policyTriggers, securityDefiners, policyPLpgSQL)
	}
}

// startPolicyFragmentSchema holds only the fragments that policy storage is
// built from, with a stand-in for device groups. The rule that policy authority
// has no trigger, SECURITY DEFINER function or PL/pgSQL covers these; other
// features in the full schema have their own. Nobody signs in against it.
func startPolicyFragmentSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000042_device_lifecycle.sql", "000000000050_inventory.sql", "000000000060_policy.sql", "000000000084_endpoint_liveness.sql", "000000000098_endpoint_first_activity.sql", "000000000113_brewfiles.sql", "000000000124_brewfile_scoped_policy_authority.sql", "000000000125_brewfile_delivery_history.sql", "000000000128_policy_application_acknowledgements.sql", "000000000129_policy_application_state_projection.sql", "000000000135_policy_delivery_record.sql", "000000000140_policy_administrator_contact.sql", "000000000164_version_lock_visibility.sql", "000000000173_device_session_reader_capabilities.sql", "000000000180_mdm_enrolments.sql", "000000001147_policy_bundle_reader_capability_set.sql", "000000001196_device_reader_capability_sets.sql", "000000001325_policy_version_ceilings.sql", "000000001602_agent_origin_and_notices.sql", "000000001628_mdm_setup_agent_evidence.sql", "000000001629_policy_preissue_provenance.sql", "000000001672_policy_upgrade_safety.sql", "000000001673_policy_setup_deliveries.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned names.
		if err != nil {
			t.Fatalf("read schema %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	files["000000000082_device_groups.sql"] = &fstest.MapFile{Data: []byte(`
CREATE TABLE device_groups (id uuid PRIMARY KEY, name text NOT NULL, current_revision bigint NOT NULL DEFAULT 0, created_by_user_id uuid NOT NULL REFERENCES users(id), created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL);
CREATE TABLE device_group_revisions (group_id uuid NOT NULL REFERENCES device_groups(id), revision bigint NOT NULL CHECK(revision>0), name_snapshot text NOT NULL, membership_digest bytea NOT NULL CHECK(octet_length(membership_digest)=32), created_by_user_id uuid NOT NULL REFERENCES users(id), created_at timestamptz NOT NULL, PRIMARY KEY(group_id,revision));
ALTER TABLE device_groups ADD CONSTRAINT device_groups_current_revision_fkey FOREIGN KEY(id,current_revision) REFERENCES device_group_revisions(group_id,revision) DEFERRABLE INITIALLY DEFERRED;
CREATE TABLE device_group_memberships (group_id uuid NOT NULL, revision bigint NOT NULL, endpoint_id uuid NOT NULL REFERENCES managed_endpoints(id), PRIMARY KEY(group_id,revision,endpoint_id), FOREIGN KEY(group_id,revision) REFERENCES device_group_revisions(group_id,revision));
GRANT SELECT, INSERT, UPDATE ON device_groups TO brewmdm_app;
GRANT SELECT, INSERT ON device_group_revisions, device_group_memberships TO brewmdm_app;
`)}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build policy schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func TestEnrollmentBootstrapHookRejectsNonEnrollmentSessionWithoutEntitlement(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx := context.Background()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	fixture := newPolicyEnrollmentFixture()
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		insertPolicyEnrollmentHierarchy(ctx, t, tx, owner.userID, fixture, "device-session")
		return recordTestEnrollmentPolicyBootstrap(ctx, t, tx, fixture)
	})
	if !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("ordinary-session enrollment hook = %v, want unavailable", err)
	}
	var entitlements int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_bootstrap_entitlements`).Scan(&entitlements); err != nil {
		t.Fatal(err)
	}
	if entitlements != 0 {
		t.Fatalf("ordinary session created %d entitlements", entitlements)
	}
}

func recordTestEnrollmentPolicyBootstrap(ctx context.Context, t *testing.T, tx pgx.Tx, fixture rawPolicyEnrollmentFixture) error {
	t.Helper()
	service := NewService(nil, testWrappingKeyProvider(t), nil)
	epoch, err := service.LockEnrollmentPolicyCommitment(ctx, tx)
	if err != nil {
		return err
	}
	var authorityVersion int64
	if err := tx.QueryRow(ctx, `SELECT authority_version FROM managed_endpoints WHERE id=$1`, fixture.deviceID).Scan(&authorityVersion); err != nil {
		return err
	}
	expected := endpoint.EnrollmentPolicyCommitment{DeviceAuthorityVersion: authorityVersion, ExpectedPolicyKeyEpoch: epoch}
	stored, err := service.RecordEnrollmentPolicyBootstrap(ctx, tx, fixture.deviceID, fixture.keyID, fixture.sessionID, expected)
	if err != nil {
		return err
	}
	if stored.DeviceAuthorityVersion != expected.DeviceAuthorityVersion || !equalPolicyEpoch(stored.ExpectedPolicyKeyEpoch, expected.ExpectedPolicyKeyEpoch) {
		return errors.New("stored enrollment commitment differs from locked proposal")
	}
	return nil
}

func equalPolicyEpoch(left, right *int64) bool {
	if (left == nil) != (right == nil) {
		return false
	}
	return left == nil || *left == *right
}

type rawPolicyEnrollmentFixture struct {
	deviceID, keyID, sessionID, challengeID string
	tokenDigest                             []byte
}

func newPolicyEnrollmentFixture() rawPolicyEnrollmentFixture {
	sessionID := uuid.NewString()
	digest := sha256.Sum256([]byte("raw-policy-enrollment-" + sessionID))
	return rawPolicyEnrollmentFixture{
		deviceID: uuid.NewString(), keyID: uuid.NewString(), sessionID: sessionID,
		challengeID: uuid.NewString(), tokenDigest: digest[:],
	}
}

func insertPolicyEnrollmentHierarchy(ctx context.Context, t *testing.T, tx pgx.Tx, ownerID string, fixture rawPolicyEnrollmentFixture, purpose string) {
	t.Helper()
	if _, err := tx.Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at) VALUES ($1::uuid,'Policy enrollment endpoint ' || $1::uuid::text,'test','active',$2,clock_timestamp())`, fixture.deviceID, ownerID); err != nil {
		t.Fatalf("insert endpoint: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',clock_timestamp())`, fixture.keyID, fixture.deviceID, []byte("raw-policy-key-"+fixture.keyID)); err != nil {
		t.Fatalf("insert key: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,platform,homebrew_prefix,purpose,status,issued_at,expires_at) VALUES ($1,$2,$3,$4,$5,CASE WHEN $6::text='claim-consumption' THEN 'macos' END,CASE WHEN $6::text='claim-consumption' THEN '/opt/homebrew' END,$6,'pending',clock_timestamp(),clock_timestamp() + make_interval(secs => $7))`, fixture.challengeID, fixture.deviceID, fixture.keyID, []byte("raw-policy-challenge"), []byte("raw-policy-body"), purpose, int64(deviceauthv2.DeviceAuthenticationV2ClaimConsumptionChallengeLifetimeSeconds)); err != nil {
		t.Fatalf("insert challenge: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp() + make_interval(secs => $6),clock_timestamp() + make_interval(secs => $7))`, fixture.sessionID, fixture.deviceID, fixture.keyID, fixture.challengeID, fixture.tokenDigest, int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds), int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)); err != nil {
		t.Fatalf("insert session: %v", err)
	}
}
