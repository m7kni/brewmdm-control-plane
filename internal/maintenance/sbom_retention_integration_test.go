package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom"
)

func TestFleetRetentionWithSBOMExports(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedRetentionPolicyOwner(ctx, t, h)
	device := uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed retention data: %v", err)
		}
	}
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,'sample','test','active',$2,now(),'macos','/opt/homebrew')`, device, owner.UserID)
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 VALUES($1,sha256('sample'),'gzip',1,now())`, device)
	observation := func(ageHours int, outcome string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`WITH observed AS (
 INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT $1,$2,stamp,stamp,stamp,stamp,'test','test','sample',sha256('sample'),true,$4
 FROM (SELECT now()-$3::int*interval '1 hour' AS stamp) AS report
 RETURNING device_id,observation_id,projection_outcome
 )
 INSERT INTO device_homebrew_inventory_package_changes(device_id,after_observation_id,kind,tap_key,token,change_kind,after_facts)
 SELECT device_id,observation_id,'formula','','sample-'||$3::int,'added','{"currentVersion":"1"}'
 FROM observed WHERE projection_outcome='advanced-changed'`, device, id, ageHours, outcome)
		return id
	}
	setHead := func(head, content uuid.UUID) {
		t.Helper()
		exec(`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
 SELECT device_id,observation_id,$3,collected_at,content_hash,'[]',accepted_at
 FROM homebrew_inventory_observations WHERE (device_id,observation_id)=($1,$2)
 ON CONFLICT (device_id) DO UPDATE SET observation_id=EXCLUDED.observation_id,history_observation_id=EXCLUDED.history_observation_id,
 collected_at=EXCLUDED.collected_at,accepted_at=EXCLUDED.accepted_at`, device, head, content)
	}
	fixtureMaterial := sha256.Sum256([]byte("synthetic SBOM retention fixture"))
	ref := sbom.AttestationWrappingKeyNamespace + "retention-fixture"
	provider, err := sbom.NewStaticAttestationWrappingKeyProvider(uuid.NewString(), ref, map[string][]byte{ref: fixtureMaterial[:]})
	if err != nil {
		t.Fatal(err)
	}
	exports, err := sbom.NewService(pool, provider, sbom.StandardValidator{})
	if err != nil {
		t.Fatal(err)
	}
	if err := exports.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	createExport := func() sbom.Artifact {
		t.Helper()
		artifact, err := exports.Create(ctx, owner.UserID, sbom.FleetScope(), sbom.CycloneDX17JSON)
		if err != nil {
			t.Fatalf("create SBOM export: %v", err)
		}
		return artifact
	}
	expired := observation(96, "baseline")
	setHead(expired, expired)
	expiredArtifact := createExport()
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE sbom_attestation_artifacts SET created_at=now()-interval '2 hours',expires_at=now()-interval '1 hour' WHERE id=$1`, expiredArtifact.ID); err != nil {
		t.Fatal(err)
	}
	content, head := observation(72, "advanced-changed"), observation(71, "advanced-unchanged")
	setHead(head, content)
	liveArtifact := createExport()
	loose, fresh := observation(48, "advanced-changed"), observation(0, "advanced-changed")
	setHead(fresh, fresh)

	invocation, attempt := uuid.New(), uuid.New()
	exec(`INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json)
 VALUES($1,$2,'list','{}',sha256('sample'),'{}')`, invocation, owner.UserID)
	exec(`INSERT INTO command_targets(invocation_id,endpoint_id,state,current_delivery_attempt_id) VALUES($1,$2,'succeeded',$3)`, invocation, device, attempt)
	exec(`INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,lease_expires_at,offered_at)
 VALUES($1,$2,$3,sha256('sample'),'{}','completed',now()-interval '2 days',now()-interval '3 days')`, attempt, invocation, device)
	exec(`INSERT INTO command_output_chunks(invocation_id,endpoint_id,delivery_attempt_id,offer_digest,ordinal,payload_digest,payload,chunk_json,receipt_json,accepted_at)
 VALUES($1,$2,$3,sha256('sample'),0,sha256('sample'),'sample','{}','{}',now()-interval '3 days')`, invocation, device, attempt)
	logBatch := uuid.New()
	exec(`INSERT INTO endpoint_log_stream_batches(id,instance_id,device_id,batch_id,first_sequence,last_sequence,record_count,payload,batch_sha256,payload_sha256,loss_ledger_sha256,signature,retention_class,received_at,receipt_id)
 SELECT $1,instance_id,$2,gen_random_uuid(),1,1,1,'sample',sha256('sample'),sha256('sample'),sha256('sample'),sha512('sample'),'diagnostic',now()-interval '3 days',gen_random_uuid()
 FROM brewmdm_instance_identity WHERE singleton`, logBatch, device)

	configured := retentionpolicy.NewService(pool)
	policy, err := configured.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	day := uint64(1)
	change, err := retentionpolicy.NewUpdateRequest(owner.UserID, owner.ID, policy.Revision, "sbom-retention-fixture", "Set fixture retention windows", true, map[retentionpolicy.Class]*uint64{
		retentionpolicy.NormalizedInventoryHistory: &day,
		retentionpolicy.CommandOutput:              &day,
		retentionpolicy.EndpointLogDiagnostic:      &day,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configured.Update(ctx, change); err != nil {
		t.Fatal(err)
	}
	runtimePolicy := retention.NewRuntimePolicyService(pool, nil)
	if err := runtimePolicy.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	states := make(retentionSQLState, 1)
	cfg := pool.Config()
	cfg.ConnConfig.Tracer = states
	traced, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer traced.Close()
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: retention.NewService(traced, audit.NewRetentionMaintenanceAppender()), PolicySource: runtimePolicy, ConfiguredPolicy: configured}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 10}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
		select {
		case state := <-states:
			t.Fatalf("retention RunOnce: ran=%t, err=%v (SQLSTATE %s)", ran, err, state)
		default:
			t.Fatalf("retention RunOnce: ran=%t, err=%v", ran, err)
		}
	}

	wantExists := func(label string, want bool, sql string, args ...any) {
		t.Helper()
		var exists bool
		if err := pool.QueryRow(ctx, sql, args...).Scan(&exists); err != nil || exists != want {
			t.Errorf("%s exists=%t, want %t: %v", label, exists, want, err)
		}
	}
	for _, row := range []struct {
		label string
		id    uuid.UUID
		kept  bool
	}{
		{"current observation", fresh, true},
		{"exported content observation", content, true},
		{"exported head observation", head, true},
		{"unreferenced observation", loose, false},
		{"expired export observation", expired, false},
	} {
		wantExists(row.label, row.kept, `SELECT EXISTS(SELECT FROM homebrew_inventory_observations WHERE device_id=$1 AND observation_id=$2)`, device, row.id)
	}
	wantExists("expired export", false, `SELECT EXISTS(SELECT FROM sbom_attestation_artifacts WHERE id=$1)`, expiredArtifact.ID)
	wantExists("expired export selection", false, `SELECT EXISTS(SELECT FROM sbom_attestation_artifact_inventory_selections WHERE artifact_id=$1)`, expiredArtifact.ID)
	wantExists("expired export receipt", true, `SELECT EXISTS(SELECT FROM sbom_attestation_export_bulk_reads WHERE artifact_id=$1)`, expiredArtifact.ID)
	wantExists("current export selection", true, `SELECT EXISTS(SELECT FROM sbom_attestation_artifact_inventory_selections WHERE artifact_id=$1 AND device_id=$2 AND inventory_head_observation_id=$3 AND inventory_content_observation_id=$4)`, liveArtifact.ID, device, head, content)
	wantExists("expired command output", false, `SELECT EXISTS(SELECT FROM command_output_chunks WHERE delivery_attempt_id=$1)`, attempt)
	wantExists("expired endpoint log batch", false, `SELECT EXISTS(SELECT FROM endpoint_log_stream_batches WHERE id=$1)`, logBatch)
	opened, err := exports.Open(ctx, owner.UserID, liveArtifact.ID)
	if err != nil || !bytes.Equal(opened.Content, liveArtifact.Content) {
		t.Fatalf("download retained SBOM export: %v", err)
	}
}

// The scheduler reports a closed failure; collect only the database error code.
type retentionSQLState chan string

func (retentionSQLState) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (states retentionSQLState) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) {
		select {
		case states <- pgErr.Code:
		default:
		}
	}
}
