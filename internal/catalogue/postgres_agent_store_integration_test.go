package catalogue

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestSelfInstallReplaysItsReceiptWhileTheDeviceIsAtQuota(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startCatalogueSchema(t)
	token, deviceID := seedAgentCatalogueProjection(ctx, t, h)
	creator, err := NewCommandDeviceSelfInstallCreator(command.NewStore(h.ApplicationPool()))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewPostgresAgentService(h.ApplicationPool(), agentCatalogueAdmissionStub{}, creator)
	if err != nil {
		t.Fatal(err)
	}
	input := validAgentSelfInstallInput()
	input.Package.Identity = "homebrew/core/hello"
	first, err := service.SelfInstall(ctx, token, input)
	if err != nil || first.OperationID == "" {
		t.Fatalf("first install: %v", err)
	}
	// The reply was lost while the command was still queued.
	replay, err := service.SelfInstall(ctx, token, input)
	if err != nil || replay.OperationID != first.OperationID {
		t.Fatalf("expected the queued operation on replay, got %v", err)
	}
	input.IdempotencyDigest = sha256Bytes("another-install")
	if _, err := service.SelfInstall(ctx, token, input); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("new install while at quota: %v", err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM operations WHERE creator_device_id=$1`, deviceID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("operations = %d, err = %v", count, err)
	}
}

func TestPostgresAgentStoreCatalogueReadsImmutableActivePolicyAsApplicationRole(t *testing.T) {
	t.Parallel()
	harness := startCatalogueSchema(t)
	ctx := context.Background()
	token, deviceID := seedAgentCatalogueProjection(ctx, t, harness)
	store, err := NewPostgresAgentStore(harness.ApplicationPool(), agentCatalogueAdmissionStub{})
	if err != nil {
		t.Fatal(err)
	}

	result, err := store.Catalogue(ctx, token, AgentLocalUser{UID: 501, AuditSessionID: 7})
	if err != nil {
		t.Fatalf("Catalogue(%s) error = %v", deviceID, err)
	}
	if len(result.Entries) != 1 || result.Entries[0].Identity != "homebrew/core/hello" || len(result.Requests) != 0 {
		t.Fatalf("Catalogue(%s) = %#v, want one uninstalled permitted formula", deviceID, result)
	}
	// This schema stops before a key could be on its way out.
	if _, err := harness.AdminPool().Exec(ctx, `ALTER TABLE policy_signing_roots DROP CONSTRAINT policy_signing_roots_state_check`); err != nil {
		t.Fatal(err)
	}
	policykeytest.Replace(ctx, t, harness.ApplicationPool())
	if result, err = store.Catalogue(ctx, token, AgentLocalUser{UID: 501, AuditSessionID: 7}); err != nil || len(result.Entries) != 1 {
		t.Fatalf("Catalogue(%s) after a change of policy key = %#v, %v, want the same formula", deviceID, result, err)
	}
	scopedPolicy := protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae: protocol.EffectivePolicySectionV2{
			Admission: protocol.EffectivePolicyAdmissionV2Allowlist,
			Allowed:   []string{"homebrew/core/tree"},
		},
		Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	}
	scopedCanonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(scopedPolicy)
	if err != nil {
		t.Fatal(err)
	}
	scopedDigest := sha256.Sum256(scopedCanonical)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		SELECT $1,2,activated_by_owner_user_id,clock_timestamp(),1,$2,$3 FROM policy_baselines WHERE revision=1;
		INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,endpoint_id,activated_at) VALUES(2,'device',$4,clock_timestamp());
		INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
		VALUES($4,2,2,1,clock_timestamp(),$3,$5,'scoped-transport',$6)`, pgx.QueryExecModeSimpleProtocol, uuid.New(), scopedCanonical, scopedDigest[:], deviceID, sha256Bytes("scoped-envelope"), sha256Bytes("scoped-transport")); err != nil {
		t.Fatal(err)
	}
	result, err = store.Catalogue(ctx, token, AgentLocalUser{UID: 501, AuditSessionID: 7})
	if err != nil {
		t.Fatalf("Catalogue(%s) scoped policy error = %v", deviceID, err)
	}
	if len(result.Entries) != 0 {
		t.Fatalf("Catalogue(%s) scoped entries = %#v, want no uninstalled permitted formula", deviceID, result.Entries)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE SELECT ON device_homebrew_inventory_heads FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	_, err = store.Catalogue(ctx, token, AgentLocalUser{UID: 501, AuditSessionID: 7})
	if reason, ok := AgentFailureReasonOf(err); !ok || reason != AgentFailureInventoryLoad {
		t.Fatalf("Catalogue() failure reason = %q, %t from %v; want %q", reason, ok, err, AgentFailureInventoryLoad)
	}
}

func sha256Bytes(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

type agentCatalogueAdmissionStub struct{}

func (agentCatalogueAdmissionStub) AdmitCatalogueRequest(context.Context, pgx.Tx, string, uint64) error {
	return nil
}

func seedAgentCatalogueProjection(ctx context.Context, t *testing.T, harness *testdb.Harness) (endpoint.SessionTokenDigest, string) {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	ownerID, observationID := uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("agent-catalogue-session"))
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	rootDigest := sha256.Sum256(publicKey)
	policy := protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae: protocol.EffectivePolicySectionV2{
			Admission: protocol.EffectivePolicyAdmissionV2Allowlist,
			Allowed:   []string{"homebrew/core/hello", "homebrew/core/tree"},
			Required:  []string{"homebrew/core/tree"},
		},
		Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(policy)
	if err != nil {
		t.Fatal(err)
	}
	policyDigest := sha256.Sum256(canonical)
	evidenceDigest := sha256.Sum256([]byte("agent-catalogue-evidence"))
	envelopeDigest := sha256.Sum256([]byte("agent-catalogue-envelope"))
	transportDigest := sha256.Sum256([]byte("agent-catalogue-transport"))
	metadata := `[{"kind":"formula","identity":"homebrew/core/hello","displayName":"hello","description":"GNU hello","homepage":"https://example.test/hello","availableVersion":"2.12.3"},{"kind":"formula","identity":"homebrew/core/tree","displayName":"tree","description":"tree","homepage":"https://example.test/tree","availableVersion":"2.3.2"}]`

	if _, err := harness.MigrationPool().Exec(ctx, `
INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'catalogue endpoint','test','active',clock_timestamp(),$2,'macos','/opt/homebrew');
INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($3,$1,1,'key','active',clock_timestamp());
INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
VALUES($4,$1,$3,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp());
INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES($5,$1,$3,$4,$6,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours');
INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
SELECT 1,instance_id,$7,$8,1,$9,$10,$11,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton;
INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
VALUES($12,1,$2,clock_timestamp(),1,$13,$14);
UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton;
INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest)
VALUES($1,1,1,1,clock_timestamp(),$14,$15,'transport',$16);
INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
VALUES($1,$17,'gzip',1,clock_timestamp());
INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
VALUES($1,$18,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test','hash',$17,true,'baseline');
INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
VALUES($1,$18,$18,clock_timestamp(),'hash',$19::jsonb,clock_timestamp());
INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
VALUES($1,'formula','homebrew/core','tree',$18,clock_timestamp(),'{}'::jsonb)`,
		pgx.QueryExecModeSimpleProtocol, deviceID, ownerID, keyID, challengeID, sessionID, token[:], publicKey, rootDigest[:], make([]byte, 12), make([]byte, 32), make([]byte, 16), uuid.NewString(), canonical, policyDigest[:], envelopeDigest[:], transportDigest[:], evidenceDigest[:], observationID, metadata); err != nil {
		t.Fatalf("seed agent catalogue: %v", err)
	}
	return endpoint.SessionTokenDigest(token[:]), deviceID
}
