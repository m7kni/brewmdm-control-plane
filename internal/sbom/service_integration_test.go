package sbom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom/validation"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type structuralValidator struct{ err error }

func (validator structuralValidator) Validate(_ context.Context, format Format, document []byte) error {
	if validator.err != nil {
		return validator.err
	}
	if format == CycloneDX17JSON {
		return validation.ValidateCycloneDX(document)
	}
	return validation.ValidateSPDXStructure(document)
}

type concurrentEndpointValidator struct {
	started chan<- struct{}
	updates *atomic.Int32
}

func (validator concurrentEndpointValidator) Validate(ctx context.Context, format Format, document []byte) error {
	if err := (structuralValidator{}).Validate(ctx, format, document); err != nil {
		return err
	}
	validator.started <- struct{}{}
	deadline := time.After(5 * time.Second)
	for validator.updates.Load() < 3 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return errors.New("managed_endpoints writer did not update throughout validation")
		case <-time.After(10 * time.Millisecond):
		}
	}
	return nil
}

func TestServiceExportSucceedsWhileManagedEndpointsAreRewritten(t *testing.T) {
	ctx := context.Background()
	harness := testdb.Start(t)
	applySBOMTestSchema(ctx, t, harness)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	actor, device, contentObservation, headObservation := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO users(id,role,state,created_at) VALUES ($1,'owner','active',$2)`, []any{actor, now}},
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id) VALUES($1,'Mac','test','active',$2,$3)`, []any{device, now, actor}},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	evidence := sha256.Sum256([]byte("concurrent inventory payload"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($1,$2,'gzip',1,$3)`, device, evidence[:], now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,$4,$4,$4,$4,'agent','brew','content-hash',$5,true,'baseline'),($1,$3,$6,$6,$6,$6,'agent','brew','content-hash',$5,true,'advanced-unchanged')`, device, contentObservation, headObservation, now.Add(-time.Hour), evidence[:], now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES($1,$2,$3,$4,'content-hash','[]',$4)`, device, headObservation, contentObservation, now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts,license) VALUES($1,'formula','homebrew/core','hello',$2,$3,'{"installed":[{"version":"1.2.3"}]}','MIT')`, device, contentObservation, now); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("concurrent SBOM wrapping key fixture"))
	started := make(chan struct{}, 1)
	var updates atomic.Int32
	service, err := NewService(harness.ApplicationPool(), testProvider{source: uuid.NewString(), ref: AttestationWrappingKeyNamespace + "concurrent", key: key[:]}, concurrentEndpointValidator{started: started, updates: &updates})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	stopWriter := make(chan struct{})
	writerDone := make(chan error, 1)
	go func() {
		select {
		case <-started:
		case <-stopWriter:
			writerDone <- nil
			return
		}
		for {
			select {
			case <-stopWriter:
				writerDone <- nil
				return
			default:
			}
			if _, err := harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET name=name WHERE id=$1`, device); err != nil {
				writerDone <- err
				return
			}
			updates.Add(1)
			time.Sleep(10 * time.Millisecond)
		}
	}()
	artifact, err := service.Create(ctx, actor.String(), FleetScope(), CycloneDX17JSON)
	close(stopWriter)
	if writerErr := <-writerDone; writerErr != nil {
		t.Fatalf("concurrent writer: %v (export: %v)", writerErr, err)
	}
	if err != nil {
		t.Fatalf("export under active endpoint rewrites: %v", err)
	}
	if updates.Load() < 3 || artifact.ID == "" {
		t.Fatalf("quiescent false pass: updates=%d artifact=%#v", updates.Load(), artifact)
	}
}

func TestServiceExportsAdvancedUnchangedProjectionAtomically(t *testing.T) {
	ctx := context.Background()
	harness := testdb.Start(t)
	applySBOMTestSchema(ctx, t, harness)
	now := time.Date(2026, 8, 12, 22, 0, 0, 0, time.UTC)
	actor, device, contentObservation, headObservation := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state,created_at) VALUES ($1,'owner','active',$2)`, actor, now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id) VALUES($1,'Mac','test','active',$2,$3)`, device, now, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,revoked_at,enrollment_approving_owner_user_id) VALUES($1,'Revoked Mac','test','revoked',$2,$2,$3)`, uuid.New(), now, actor); err != nil {
		t.Fatal(err)
	}
	evidence := sha256.Sum256([]byte("accepted inventory payload"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($1,$2,'gzip',1,$3)`, device, evidence[:], now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		VALUES ($1,$2,$4,$6,$4,$6,'agent','brew','content-hash',$5,true,'baseline'),
		       ($1,$3,$6,$6,$6,$6,'agent','brew','content-hash',$5,true,'advanced-unchanged')`, device, contentObservation, headObservation, now.Add(-time.Hour), evidence[:], now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES($1,$2,$3,$4,'content-hash','[]',$4)`, device, headObservation, contentObservation, now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts,license) VALUES($1,'formula','homebrew/core','hello',$2,$3,'{"installed":[{"version":"1.2.3"}]}','MIT')`, device, contentObservation, now); err != nil {
		t.Fatal(err)
	}
	// Even a corrupt legacy row cannot turn formula-only licence storage into
	// cask licence evidence.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts,license) VALUES($1,'cask','homebrew/cask','example',$2,$3,'{"installedVersion":"4"}','Apache-2.0')`, device, contentObservation, now); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("SBOM wrapping key fixture"))
	sourceID, firstReference := uuid.NewString(), AttestationWrappingKeyNamespace+"integration"
	provider := testProvider{source: sourceID, ref: firstReference, key: key[:]}
	service, err := NewService(harness.ApplicationPool(), provider, structuralValidator{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	artifact, err := service.Create(ctx, actor.String(), FleetScope(), CycloneDX17JSON)
	if err != nil {
		t.Fatal(err)
	}
	attestation, document, metadata, err := ParseBundle(artifact.Content)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBundle(artifact.Content, metadata); err != nil {
		t.Fatal(err)
	}
	if len(attestation.InventorySelections) != 1 || attestation.InventorySelections[0].InventoryHeadObservationID != headObservation.String() || attestation.InventorySelections[0].InventoryContentObservationID != contentObservation.String() {
		t.Fatalf("advanced-unchanged provenance = %#v", attestation.InventorySelections)
	}
	if attestation.ProvenanceSummary.LicencesNoAssertion != 1 || strings.Contains(string(document), "Apache-2.0") {
		t.Fatalf("cask licence was fabricated: summary=%#v document=%s", attestation.ProvenanceSummary, document)
	}
	if attestation.ProvenanceSummary.DevicesInScope != 1 {
		t.Fatalf("revoked endpoint entered scope: %#v", attestation.ProvenanceSummary)
	}
	var artifacts, receipts, selections int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM sbom_attestation_artifacts WHERE id=$1),(SELECT count(*) FROM sbom_attestation_export_bulk_reads WHERE artifact_id=$1),(SELECT count(*) FROM sbom_attestation_artifact_inventory_selections WHERE artifact_id=$1)`, artifact.ID).Scan(&artifacts, &receipts, &selections); err != nil {
		t.Fatal(err)
	}
	if artifacts != 1 || receipts != 1 || selections != 1 {
		t.Fatalf("artifact=%d receipt=%d selections=%d", artifacts, receipts, selections)
	}
	opened, err := service.Open(ctx, actor.String(), artifact.ID)
	if err != nil || string(opened.Content) != string(artifact.Content) {
		t.Fatalf("open err=%v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE sbom_attestation_artifacts SET bundle='corrupt'::bytea WHERE id=$1`, artifact.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Open(ctx, actor.String(), artifact.ID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corrupt retained bundle open error = %v", err)
	}
	var instanceID, authorityID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT identity.instance_id, authority.authority_id FROM brewmdm_instance_identity AS identity CROSS JOIN sbom_attestation_authorities AS authority WHERE identity.singleton AND authority.singleton`).Scan(&instanceID, &authorityID); err != nil {
		t.Fatal(err)
	}
	secondEpoch, err := GenerateSealedSigningKey(ctx, provider, instanceID, authorityID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH rotation AS (SELECT clock_timestamp() AS at), retired AS (
		UPDATE sbom_attestation_epochs SET state='retired', retired_at=rotation.at FROM rotation
		WHERE authority_id=$1 AND epoch=1 AND state='active' RETURNING authority_id
	) INSERT INTO sbom_attestation_epochs(authority_id,epoch,state,activated_at,public_key,key_fingerprint,wrapping_key_reference,nonce,ciphertext,tag)
	SELECT retired.authority_id,2,'active',rotation.at,$2,$3,$4,$5,$6,$7 FROM retired CROSS JOIN rotation`, authorityID, secondEpoch.PublicKey, secondEpoch.KeyFingerprint, secondEpoch.WrappingKeyReference, secondEpoch.Nonce, secondEpoch.Ciphertext, secondEpoch.Tag); err != nil {
		t.Fatal(err)
	}
	secondKey := sha256.Sum256([]byte("rotated SBOM wrapping key fixture"))
	secondReference := AttestationWrappingKeyNamespace + "integration-2"
	rotatedProvider, err := NewStaticAttestationWrappingKeyProvider(sourceID, secondReference, map[string][]byte{firstReference: key[:], secondReference: secondKey[:]})
	if err != nil {
		t.Fatal(err)
	}
	service.keys = rotatedProvider
	if err := service.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	newOnlyProvider, err := NewStaticAttestationWrappingKeyProvider(sourceID, secondReference, map[string][]byte{secondReference: secondKey[:]})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT epoch,public_key,key_fingerprint,wrapping_key_reference,nonce,ciphertext,tag FROM sbom_attestation_epochs WHERE authority_id=$1 ORDER BY epoch`, authorityID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var sealed SealedSigningKey
		sealed.SourceID = sourceID
		if err := rows.Scan(&sealed.Epoch, &sealed.PublicKey, &sealed.KeyFingerprint, &sealed.WrappingKeyReference, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		openedKey, err := OpenSealedSigningKey(ctx, newOnlyProvider, instanceID, authorityID, sealed)
		if err != nil {
			rows.Close()
			t.Fatalf("epoch %d did not survive historical rewrap: %v", sealed.Epoch, err)
		}
		openedScalar, err := openedKey.Bytes()
		if err != nil {
			rows.Close()
			t.Fatal(err)
		}
		wipe(openedScalar)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	service.keys = newOnlyProvider
	metadataContent, err := service.ExportVerifierMetadata(ctx, actor.String())
	if err != nil {
		t.Fatal(err)
	}
	var rotatedMetadata VerifierMetadata
	if err := strictCanonicalJSON(metadataContent, &rotatedMetadata); err != nil {
		t.Fatal(err)
	}
	if err := VerifyBundle(artifact.Content, rotatedMetadata); err != nil {
		t.Fatalf("pre-rewrap artifact with new metadata: %v", err)
	}
	var artifactDownloads, metadataExports int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM sbom_attestation_access_bulk_reads WHERE operation='artifact.download' AND actor_user_id=$1 AND artifact_id=$2 AND capability='sbom.export'),
		(SELECT count(*) FROM sbom_attestation_access_bulk_reads WHERE operation='verifier-metadata.export' AND actor_user_id=$1 AND artifact_id IS NULL AND capability='sbom.verifier-metadata.export')`, actor, artifact.ID).Scan(&artifactDownloads, &metadataExports); err != nil || artifactDownloads != 1 || metadataExports != 1 {
		t.Fatalf("access bulk reads downloads=%d metadata=%d err=%v", artifactDownloads, metadataExports, err)
	}
	postRewrap, err := service.Create(ctx, actor.String(), FleetScope(), CycloneDX17JSON)
	if err != nil || postRewrap.SigningEpoch != 2 || postRewrap.KeyFingerprint != hex.EncodeToString(secondEpoch.KeyFingerprint) {
		t.Fatalf("wrapping rotation changed signing authority: artifact=%#v err=%v", postRewrap, err)
	}
	service.maximum = 1
	bounded, err := service.Create(ctx, actor.String(), FleetScope(), CycloneDX17JSON)
	if err != nil {
		t.Fatal(err)
	}
	if !bounded.Truncated || bounded.ComponentCount != 1 || bounded.MaximumComponents != 1 {
		t.Fatalf("bounded artifact = %#v", bounded)
	}
	service.maximum = MaximumComponents
	service.validator = structuralValidator{err: ErrUnsupportedEvidence}
	if _, err := service.Create(ctx, actor.String(), FleetScope(), CycloneDX17JSON); !errors.Is(err, ErrUnsupportedEvidence) {
		t.Fatalf("unsupported export error = %v", err)
	}
	var unsupported, artifactCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM sbom_unsupported_evidence_audits WHERE requester_user_id=$1),(SELECT count(*) FROM sbom_attestation_artifacts)`, actor).Scan(&unsupported, &artifactCount); err != nil {
		t.Fatal(err)
	}
	if unsupported != 1 || artifactCount != 3 {
		t.Fatalf("unsupported audits=%d artifacts=%d", unsupported, artifactCount)
	}
	service.validator = structuralValidator{}
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE INSERT ON sbom_attestation_export_bulk_reads FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, actor.String(), FleetScope(), CycloneDX17JSON); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("receipt failure error = %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sbom_attestation_artifacts`).Scan(&artifactCount); err != nil {
		t.Fatal(err)
	}
	if artifactCount != 3 {
		t.Fatalf("receipt failure left %d artifacts", artifactCount)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM sbom_attestation_artifacts WHERE id=$1`, artifact.ID); err != nil {
		t.Fatalf("delete expired artifact payload independently of durable receipt: %v", err)
	}
	var retainedReceipt int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM sbom_attestation_export_bulk_reads WHERE artifact_id=$1`, artifact.ID).Scan(&retainedReceipt); err != nil || retainedReceipt != 1 {
		t.Fatalf("durable bulk-read receipt after artifact deletion = %d, err=%v", retainedReceipt, err)
	}
}

// The SBOM storage fixture uses the early fragments, where the Owner role
// lives on users. The service tests exercise export storage, not route admission.
func applySBOMTestSchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	fragments := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		number, parseErr := strconv.Atoi(strings.SplitN(entry.Name(), "_", 2)[0])
		if parseErr != nil || number > 127 {
			continue
		}
		data, readErr := os.ReadFile("../../db/schema/" + entry.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		fragments[entry.Name()] = &fstest.MapFile{Data: data}
	}
	built, err := appschema.BuildSQLOnly(fragments)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, string(built.SQL)); err != nil {
		t.Fatal(err)
	}
}
