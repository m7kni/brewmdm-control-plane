package httpapi

import (
	"context"
	"crypto/sha256"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type remediationStatements struct{ count atomic.Int64 }

func (statements *remediationStatements) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	statements.count.Add(1)
	return ctx
}

func (*remediationStatements) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Removing a forbidden package takes the same number of statements for one Mac
// as for the most an operation may have.
func TestRemediationStatementsDoNotGrowWithDevices(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	admin := harness.MigrationPool()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, statement, args...); err != nil {
			t.Fatalf("seed remediation fixture: %v", err)
		}
	}
	owner, sessionID := uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,'general',sha256($3),sha256($4),now(),now()+interval '1 hour',now()+interval '2 hours')`,
		sessionID, owner, []byte(sessionID.String()), []byte(owner.String()))
	testdb.SignIn(ctx, t, admin, sessionID)
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	forbidden := []protocol.EffectivePolicyBundleV2PackageReference{{Kind: "formula", Identity: "homebrew/core/forbidden"}}
	policy, err := protocol.CanonicalizeEffectivePolicyPayloadV2(protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2", Formulae: open, Casks: open, ForbiddenPackages: &forbidden,
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(policy)
	exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',now() FROM brewmdm_instance_identity WHERE singleton`,
		make([]byte, 65), make([]byte, 32), make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,1,$2,now(),1,$3,$4)`, uuid.New(), owner, policy, digest[:])
	exec(`UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)

	var macs []string
	if err := admin.QueryRow(ctx, `SELECT array_agg(gen_random_uuid()::text) FROM generate_series(1,$1::integer)`, int64(protocol.OperationCommandOperationTargets)).Scan(&macs); err != nil { // #nosec G115 -- a small protocol limit.
		t.Fatal(err)
	}
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		SELECT id,'Fleet Mac '||id,'test','active',$2,now(),'macos','/opt/homebrew' FROM unnest($1::uuid[]) AS mac(id)`, macs, owner)
	exec(`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
		SELECT gen_random_uuid(),id,1,convert_to(id::text,'UTF8'),'active',now() FROM unnest($1::uuid[]) AS mac(id)`, macs)
	exec(`INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		SELECT id,1,1,1,now(),sha256(convert_to('effective'||id,'UTF8')),sha256(convert_to('envelope'||id,'UTF8')),'transport',sha256(convert_to('transport'||id,'UTF8')) FROM unnest($1::uuid[]) AS mac(id)`, macs)
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
		SELECT id,sha256(convert_to(id::text,'UTF8')),'gzip',1,now() FROM unnest($1::uuid[]) AS mac(id)`, macs)
	exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		SELECT id,id,now(),now(),now(),now(),'test','test','fixture',sha256(convert_to(id::text,'UTF8')),true,'baseline' FROM unnest($1::uuid[]) AS mac(id)`, macs)
	exec(`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
		SELECT id,id,id,now(),'fixture','[]'::jsonb,now() FROM unnest($1::uuid[]) AS mac(id)`, macs)
	exec(`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		SELECT id,'formula','homebrew/core','forbidden',id,now(),'{}'::jsonb FROM unnest($1::uuid[]) AS mac(id)`, macs)

	config := harness.ApplicationPool().Config()
	statements := &remediationStatements{}
	config.ConnConfig.Tracer = statements
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := NewOwnerOperationService(command.NewStore(pool), 50)
	session := auth.Session{ID: sessionID.String(), UserID: owner.String(), Scope: auth.GeneralSession}
	remediate := func(key string, targets []string) int64 {
		t.Helper()
		before := statements.count.Load()
		idempotency, fingerprint := sha256.Sum256([]byte(key)), sha256.Sum256([]byte("request-"+key))
		if _, err := service.RemediateForbidden(ctx, session, OwnerOperationCreate{Command: "homebrew-uninstall",
			Target:            OwnerOperationPackage{Kind: "formula", Identity: "homebrew/core/forbidden"},
			TargetEndpointIDs: targets, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]}); err != nil {
			t.Fatalf("remediate %s: %v", key, err)
		}
		count := statements.count.Load() - before
		t.Logf("%d devices, %d statements", len(targets), count)
		return count
	}
	remediate("warm-up", macs[:1])
	if one, all := remediate("one", macs[:1]), remediate("all", macs); one != all {
		t.Errorf("remediation took %d statements for %d devices, %d for one", all, len(macs), one)
	}
}
