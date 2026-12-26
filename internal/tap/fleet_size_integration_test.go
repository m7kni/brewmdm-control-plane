package tap

import (
	"context"
	"crypto/sha256"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// seedTapFleet seeds as many active Macs as a tap may have, on the fleet policy.
func seedTapFleet(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) []string {
	t.Helper()
	first, _, _ := seedTapEndpoint(ctx, t, harness, ownerID)
	seedTapPolicy(ctx, t, harness, first, ownerID)
	var macs []string
	if err := harness.ApplicationPool().QueryRow(ctx, `WITH mac AS (
			INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',$1,clock_timestamp(),'macos','/opt/homebrew'
			FROM generate_series(2,$2::integer) AS number RETURNING id
		), device_key AS (
			INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
			SELECT gen_random_uuid(),id,1,convert_to(id::text,'UTF8'),'active',clock_timestamp() FROM mac
		), bundle AS (
			INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
			SELECT id,1,1,1,clock_timestamp(),sha256(convert_to('effective'||id,'UTF8')),sha256(convert_to('envelope'||id,'UTF8')),'transport',sha256(convert_to('transport'||id,'UTF8')) FROM mac
		) SELECT array_agg(id::text) FROM mac`, ownerID, int64(protocol.OperationCommandOperationTargets)).Scan(&macs); err != nil { // #nosec G115 -- a small protocol limit.
		t.Fatal(err)
	}
	return append(macs, first)
}

type statementCounter struct{ count atomic.Int64 }

func (counter *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}

func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Creating a tap takes the same number of statements for one device as for the
// most it may have. A person without software.manage is also checked against
// the policy that each device follows.
func TestTapCreateStatementsDoNotGrowWithDevices(t *testing.T) {
	t.Parallel()
	harness := startTapSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ownerID, ownerSession := seedTapOwner(ctx, t, harness)
	macs := seedTapFleet(ctx, t, harness, ownerID)
	var operatorID, operatorSession string
	if err := harness.ApplicationPool().QueryRow(ctx, `WITH person AS (INSERT INTO users(state) VALUES ('active') RETURNING id),
		user_record AS (
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person RETURNING user_id AS id
	) INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		SELECT id,'general',$1,$2,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour' FROM user_record
		RETURNING user_id::text,id::text`, testDigest("tap-operator-token"), testDigest("tap-operator-csrf")).Scan(&operatorID, &operatorSession); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), operatorSession)
	// The fleet policy trusts these taps with their default remotes.
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	policy, err := protocol.CanonicalizeEffectivePolicyPayloadV2(protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2", Formulae: open, Casks: open, AllowedTaps: &[]string{"owner/all", "owner/one", "owner/warm"},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(policy)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE policy_baselines SET canonical_payload=$1,canonical_payload_digest=$2 WHERE revision=1`, policy, digest[:]); err != nil {
		t.Fatal(err)
	}
	config := harness.ApplicationPool().Config()
	counter := &statementCounter{}
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	recorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	service := NewStore(pool, recorder, protocol.OperationCommandOperationTargets)
	for _, person := range []struct{ role, user, session string }{{"operator", operatorID, operatorSession}, {"owner", ownerID, ownerSession}} {
		create := func(name string, targets []string) int64 {
			t.Helper()
			before := counter.count.Load()
			if _, err := service.Create(ctx, CreateInput{OwnerUserID: person.user, SessionID: person.session,
				IdempotencyDigest: testDigest(person.role + name), RequestFingerprint: testDigest("request-" + person.role + name),
				TapName: "owner/" + name, GitRemoteURL: "https://github.com/owner/homebrew-" + name, TargetEndpointIDs: targets}); err != nil {
				t.Fatalf("%s create %s: %v", person.role, name, err)
			}
			count := counter.count.Load() - before
			t.Logf("%s: %d devices, %d statements", person.role, len(targets), count)
			return count
		}
		create("warm", macs[:1])
		if one, all := create("one", macs[:1]), create("all", macs); one != all {
			t.Errorf("%s create took %d statements for %d devices, %d for one", person.role, all, len(macs), one)
		}
		// A tap that another person added needs no look at the devices.
		if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM tap_operations`); err != nil {
			t.Fatal(err)
		}
	}
}

// A repeated create of a tap for the most devices it may have answers with the
// one that the first create made.
func TestLargestTapAnswersARepeatedCreate(t *testing.T) {
	t.Parallel()
	harness := startTapSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ownerID, sessionID := seedTapOwner(ctx, t, harness)
	macs := seedTapFleet(ctx, t, harness, ownerID)
	recorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	service := NewStore(harness.ApplicationPool(), recorder, protocol.OperationCommandOperationTargets)
	input := CreateInput{OwnerUserID: ownerID, SessionID: sessionID, IdempotencyDigest: testDigest("largest-tap"), RequestFingerprint: testDigest("largest-tap-request"),
		TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: macs}
	created, err := service.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	again, err := service.Create(ctx, input)
	if err != nil {
		t.Fatalf("repeated create of a tap for %d devices: %v", len(macs), err)
	}
	if again.ID != created.ID || len(again.Targets) != len(macs) {
		t.Fatalf("repeated create = %s with %d devices, want %s with %d", again.ID, len(again.Targets), created.ID, len(macs))
	}
}
