package tap

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
)

// A tap operation leaves out only the Mac whose policy signing key was lost.
func TestCreateLeavesOutOnlyTheMacsOnALostKey(t *testing.T) {
	ctx := context.Background()
	harness := startTapSchema(t)
	pool := harness.ApplicationPool()
	ownerID, sessionID := seedTapOwner(ctx, t, harness)
	lost, _, _ := seedTapEndpoint(ctx, t, harness, ownerID)
	seedTapPolicy(ctx, t, harness, lost, ownerID)
	policykeytest.Replace(ctx, t, pool)
	served, key := uuid.NewString(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'served','test','active',$2,clock_timestamp(),'macos','/opt/homebrew');
		INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($3,$1,1,$4,'active',clock_timestamp());
		INSERT INTO policy_key_changes(from_epoch,to_epoch,document,changed_at) VALUES(1,2,NULL,clock_timestamp());
		INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($5,2,$2,clock_timestamp(),2,$6,$7);
		INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest) VALUES($1,2,2,2,clock_timestamp(),$8,$9,$10,$11);
		UPDATE policy_state SET current_baseline_revision=2 WHERE singleton`, pgx.QueryExecModeSimpleProtocol, served, ownerID, key, []byte("served-device-public-key"),
		uuid.New(), []byte("policy"), testDigest("served-baseline"), testDigest("served-effective"), testDigest("served-envelope"), []byte("transport"), testDigest("served-transport")); err != nil {
		t.Fatal(err)
	}
	recorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(pool, recorder, 16)
	create := func(name string, macs ...string) (Operation, error) {
		return store.Create(ctx, CreateInput{
			OwnerUserID: ownerID, SessionID: sessionID,
			IdempotencyDigest: testDigest(name + "-idempotency"), RequestFingerprint: testDigest(name + "-fingerprint"),
			TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: macs,
		})
	}
	created, err := create("mixed", lost, served)
	if err != nil || len(created.Targets) != 1 || created.Targets[0].TargetBinding.EndpointID != served ||
		!slices.Equal(created.LeftOut, []policy.LeftOutMac{{EndpointID: lost, Reason: "policy-key-lost"}}) {
		t.Fatalf("Create() = %+v, %v", created, err)
	}
	if _, err := create("lost", lost); !errors.Is(err, policy.ErrPolicyKeyLost) || !errors.Is(err, ErrConflict) {
		t.Fatalf("Create() with no Mac left = %v", err)
	}
}
