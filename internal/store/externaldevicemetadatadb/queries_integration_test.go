package externaldevicemetadatadb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type outageAfterFirstInventoryProvider struct {
	record externaldevicemetadata.ExternalDeviceRecord
	err    error
	calls  int
}

func TestListProviderSummariesOmitsCustodyCoordinates(t *testing.T) {
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("schema.Source() error = %v", err)
	}
	harness := testdb.StartWithSchema(t, source)
	store := New(harness.ApplicationPool())
	providerID := uuid.New()
	if err := store.EnsureProviderConfiguration(ctx, externaldevicemetadata.ProviderConfiguration{
		ID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
		TenantID: uuid.New(), ClientID: uuid.New(), SecretReference: "secret://external-device-metadata/" + providerID.String(),
		SecretVersion: 7, Enabled: true, Revision: 1,
	}); err != nil {
		t.Fatal(err)
	}
	providers, err := store.ListProviderSummaries(ctx)
	if err != nil || len(providers) != 1 || providers[0].ID != providerID || providers[0].ProviderKind != externaldevicemetadata.ProviderKindMicrosoftIntuneGraph || !providers[0].Enabled || !providers[0].SecretReferenceConfigured {
		t.Fatalf("provider summaries = %#v, %v", providers, err)
	}
	body, err := json.Marshal(providers[0])
	if err != nil || bytes.Contains(body, []byte("secret://")) || bytes.Contains(body, []byte("tenant")) || bytes.Contains(body, []byte("client")) || bytes.Contains(body, []byte("version")) {
		t.Fatalf("provider summary body = %q, %v", body, err)
	}
}

func (provider *outageAfterFirstInventoryProvider) Kind() string {
	return externaldevicemetadata.ProviderKindMicrosoftIntuneGraph
}

func (provider *outageAfterFirstInventoryProvider) Inventory(context.Context, uuid.UUID, uuid.UUID, time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error) {
	provider.calls++
	if provider.calls > 1 {
		return nil, provider.err
	}
	return []externaldevicemetadata.ExternalDeviceRecord{provider.record}, nil
}

func TestPublishSnapshotCommitsSuccessfulRunAndCurrentPointerAtomically(t *testing.T) {
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("schema.Source() error = %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	store := New(harness.ApplicationPool())
	providerID, snapshotID, syncRunID, recordID, correlationID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if err := store.EnsureProviderConfiguration(ctx, externaldevicemetadata.ProviderConfiguration{
		ID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
		TenantID: uuid.New(), ClientID: uuid.New(), SecretReference: "secret://external-device-metadata/" + providerID.String(),
		SecretVersion: 1, Enabled: true, Revision: 1,
	}); err != nil {
		t.Fatalf("EnsureProviderConfiguration() error = %v", err)
	}
	retrievedAt := time.Now().UTC()
	record := externaldevicemetadata.ExternalDeviceRecord{
		ID: recordID, ProviderConfigurationID: providerID,
		ProviderKind:     externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
		ExternalDeviceID: "managed-without-groups", SnapshotID: snapshotID,
		SyncRunID: syncRunID, RetrievedAt: retrievedAt,
		GroupMembershipState: externaldevicemetadata.GroupMembershipNotCollected,
	}
	correlation := externaldevicemetadata.CorrelationResult{
		ID: correlationID, ProviderConfigurationID: providerID, SnapshotID: snapshotID,
		ExternalRecordID: recordID, ExternalDeviceID: record.ExternalDeviceID,
		Status:     externaldevicemetadata.CorrelationUncorrelated,
		Confidence: externaldevicemetadata.ConfidenceNone, EvaluatedAt: retrievedAt,
	}
	if err := store.PublishSnapshot(ctx, externaldevicemetadata.Snapshot{
		ProviderConfigurationID: providerID,
		ProviderKind:            externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
		ID:                      snapshotID,
		SyncRunID:               syncRunID,
		RetrievedAt:             retrievedAt,
		SourceDigest:            bytes.Repeat([]byte{0x42}, 32),
		Records:                 []externaldevicemetadata.ExternalDeviceRecord{record},
		Correlations:            []externaldevicemetadata.CorrelationResult{correlation},
	}); err != nil {
		t.Fatalf("PublishSnapshot() error = %v", err)
	}

	var currentSnapshotID, runSnapshotID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT current_snapshot_id FROM external_device_metadata_provider_configurations WHERE id = $1`, providerID).Scan(&currentSnapshotID); err != nil {
		t.Fatalf("read current snapshot: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT snapshot_id FROM external_device_metadata_sync_runs WHERE id = $1 AND outcome = 'succeeded'`, syncRunID).Scan(&runSnapshotID); err != nil {
		t.Fatalf("read successful run: %v", err)
	}
	if currentSnapshotID != snapshotID || runSnapshotID != snapshotID {
		t.Fatalf("snapshot pointers = current %s, run %s; want %s", currentSnapshotID, runSnapshotID, snapshotID)
	}

	userID, sessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	tokenDigest := sha256.Sum256([]byte(sessionID.String()))
	csrfDigest := sha256.Sum256([]byte("csrf:" + sessionID.String()))
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`,
		sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed owner session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	session := auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
	page, err := NewReadService(harness.ApplicationPool()).ListExternalDevices(ctx, session, providerID, "")
	if err != nil {
		t.Fatalf("ListExternalDevices() authorized error = %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].Record.ID != recordID || page.Items[0].Correlation.ID != correlationID {
		t.Fatalf("ListExternalDevices() page = %#v", page)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("revoke owner session: %v", err)
	}
	if _, err := NewReadService(harness.ApplicationPool()).ListExternalDevices(ctx, session, providerID, ""); !errors.Is(err, externaldevicemetadata.ErrUnauthorized) {
		t.Fatalf("ListExternalDevices() revoked error = %v, want unauthorized", err)
	}
}

func TestListExternalDevicesSynthesizesStableUncorrelatedResultWhenCorrelationIsAbsent(t *testing.T) {
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("schema.Source() error = %v", err)
	}
	harness := testdb.StartWithSchema(t, source)
	store := New(harness.ApplicationPool())
	providerID, snapshotID, syncRunID, recordID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if err := store.EnsureProviderConfiguration(ctx, externaldevicemetadata.ProviderConfiguration{
		ID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
		TenantID: uuid.New(), ClientID: uuid.New(), SecretReference: "secret://external-device-metadata/" + providerID.String(),
		SecretVersion: 1, Enabled: true, Revision: 1,
	}); err != nil {
		t.Fatal(err)
	}
	retrievedAt := time.Now().UTC()
	if err := store.PublishSnapshot(ctx, externaldevicemetadata.Snapshot{
		ProviderConfigurationID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
		ID: snapshotID, SyncRunID: syncRunID, RetrievedAt: retrievedAt,
		SourceDigest: bytes.Repeat([]byte{0x24}, 32),
		Records: []externaldevicemetadata.ExternalDeviceRecord{{
			ID: recordID, ProviderConfigurationID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
			ExternalDeviceID: "managed-without-correlation", SnapshotID: snapshotID, SyncRunID: syncRunID,
			RetrievedAt: retrievedAt, GroupMembershipState: externaldevicemetadata.GroupMembershipNotCollected,
		}},
		Correlations: []externaldevicemetadata.CorrelationResult{},
	}); err != nil {
		t.Fatal(err)
	}
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatal(err)
	}
	tokenDigest := sha256.Sum256([]byte(sessionID.String()))
	csrfDigest := sha256.Sum256([]byte("csrf:" + sessionID.String()))
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	session := auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
	first, err := NewReadService(harness.ApplicationPool()).ListExternalDevices(ctx, session, providerID, "uncorrelated")
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewReadService(harness.ApplicationPool()).ListExternalDevices(ctx, session, providerID, "uncorrelated")
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 1 || len(second.Items) != 1 {
		t.Fatalf("pages = %#v / %#v", first, second)
	}
	result := first.Items[0].Correlation
	if result.Status != externaldevicemetadata.CorrelationUncorrelated || result.ExternalRecordID != recordID || result.EndpointID != uuid.Nil || result.ID == uuid.Nil || second.Items[0].Correlation.ID != result.ID {
		t.Fatalf("correlation = %#v, second = %#v", result, second.Items[0].Correlation)
	}
}

func TestProviderOutagePreservesLastSuccessfulSnapshotAndTimestamp(t *testing.T) {
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("schema.Source() error = %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	store := New(harness.ApplicationPool())
	providerID, snapshotID, syncRunID, recordID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if err := store.EnsureProviderConfiguration(ctx, externaldevicemetadata.ProviderConfiguration{
		ID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
		TenantID: uuid.New(), ClientID: uuid.New(), SecretReference: "secret://external-device-metadata/" + providerID.String(),
		SecretVersion: 1, Enabled: true, Revision: 1,
	}); err != nil {
		t.Fatalf("EnsureProviderConfiguration() error = %v", err)
	}
	retrievedAt := time.Now().UTC().Truncate(time.Microsecond)
	providerOutage := errors.New("provider outage")
	provider := &outageAfterFirstInventoryProvider{
		record: externaldevicemetadata.ExternalDeviceRecord{
			ID: recordID, ProviderConfigurationID: providerID,
			ProviderKind:     externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
			ExternalDeviceID: "managed-retained-after-outage", SnapshotID: snapshotID,
			SyncRunID: syncRunID, RetrievedAt: retrievedAt,
			GroupMembershipState: externaldevicemetadata.GroupMembershipNotCollected,
		},
		err: providerOutage,
	}
	if err := store.Sync(ctx, provider, providerID, snapshotID, syncRunID, retrievedAt); err != nil {
		t.Fatalf("successful Sync() error = %v", err)
	}
	if err := store.Sync(ctx, provider, providerID, uuid.New(), uuid.New(), time.Now().UTC().Truncate(time.Microsecond)); !errors.Is(err, providerOutage) {
		t.Fatalf("outage Sync() error = %v, want provider outage", err)
	}

	page, err := store.ListExternalDevices(ctx, providerID, "")
	if err != nil {
		t.Fatalf("ListExternalDevices() error = %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].Record.ID != recordID || !page.Items[0].Record.RetrievedAt.Equal(retrievedAt) {
		t.Fatalf("retained page = %#v, want the last successful record", page)
	}
	if page.Provider.State != externaldevicemetadata.ProviderFailed {
		t.Fatalf("provider state = %q, want failed with retained stale data", page.Provider.State)
	}
	if page.Provider.LastSuccessfulAt == nil || !page.Provider.LastSuccessfulAt.Equal(retrievedAt) {
		t.Fatalf("last successful timestamp = %v, want %v", page.Provider.LastSuccessfulAt, retrievedAt)
	}
	if page.Provider.FailureClass == nil || *page.Provider.FailureClass != "external-device-metadata-sync-failed" {
		t.Fatalf("failure class = %v, want fixed sync failure class", page.Provider.FailureClass)
	}
}

func TestIntunePublicationRollbackCanRetrySameSchedulerRun(t *testing.T) {
	pool, store, providerID, connectionID := connectedMetadataStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	previousAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	previousRecordID, previousRunID := uuid.New(), uuid.New()
	if err := store.SyncConnection(ctx, metadataInventory(providerID, previousRecordID, "previous-device"), providerID, connectionID, uuid.New(), previousRunID, previousAt); err != nil {
		t.Fatalf("publish previous snapshot: %v", err)
	}

	var firstRunID, rolledBackSnapshotID uuid.UUID
	var retryAt time.Time
	provider := metadataInventoryFunc(func(ctx context.Context, snapshotID, runID uuid.UUID, retrievedAt time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error) {
		if firstRunID == uuid.Nil {
			firstRunID, rolledBackSnapshotID = runID, snapshotID
			// Reuse the existing record's primary key to fail the record insert,
			// after the transaction has written its success receipt and current pointer.
			return metadataInventory(providerID, previousRecordID, "rolled-back-device").Inventory(ctx, snapshotID, runID, retrievedAt)
		}
		retryAt = retrievedAt.Truncate(time.Microsecond)
		return metadataInventory(providerID, uuid.New(), "retried-device").Inventory(ctx, snapshotID, runID, retrievedAt)
	})
	task := maintenance.ExternalDeviceMetadataTask{
		Store: connectedMetadataSyncer{store: store, connectionID: connectionID}, Provider: provider, ProviderConfigurationID: providerID,
	}
	scheduler, err := maintenance.NewScheduler(pool, time.Minute,
		[]maintenance.Schedule{{Domain: task.Domain(), Cadence: time.Hour, BatchSize: 1}}, []maintenance.Task{task})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || err == nil || firstRunID == uuid.Nil {
		t.Fatalf("first scheduler run = (%t, %v), want publication failure", ran, err)
	}
	var failedReceiptID uuid.UUID
	var snapshotExists bool
	if err := pool.QueryRow(ctx, `SELECT id, EXISTS (SELECT 1 FROM external_device_metadata_snapshots WHERE id = $3)
FROM external_device_metadata_sync_runs
WHERE provider_configuration_id = $1 AND connection_id = $2 AND outcome = 'failed' AND snapshot_id IS NULL`,
		providerID, connectionID, rolledBackSnapshotID).Scan(&failedReceiptID, &snapshotExists); err != nil || snapshotExists {
		t.Fatalf("read failed attempt: rolled-back snapshot exists = %t, err = %v", snapshotExists, err)
	}
	failed := requireCurrentMetadata(ctx, t, store, providerID, previousRunID, "previous-device", previousAt, externaldevicemetadata.ProviderFailed)
	if failed.FailureClass == nil || *failed.FailureClass != "external-device-metadata-sync-failed" {
		t.Fatalf("failed attempt status = %+v, want a bounded failure class", failed)
	}

	if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
		t.Fatalf("retry scheduler run = (%t, %v); failed receipt took scheduler run ID: %t", ran, err, failedReceiptID == firstRunID)
	}
	current := requireCurrentMetadata(ctx, t, store, providerID, firstRunID, "retried-device", retryAt, externaldevicemetadata.ProviderCurrent)
	if current.FailureClass != nil {
		t.Fatalf("current status still shows failure: %+v", current)
	}
	var retainedClass string
	if err := pool.QueryRow(ctx, `SELECT failure_class FROM external_device_metadata_sync_runs
WHERE id = $1 AND connection_id = $2 AND outcome = 'failed'`, failedReceiptID, connectionID).Scan(&retainedClass); err != nil || retainedClass != *failed.FailureClass {
		t.Fatalf("retained failure class = %q, err = %v", retainedClass, err)
	}
}

func TestIntuneSupersededConnectionCannotChangeCurrentMetadata(t *testing.T) {
	for _, name := range []string{"late-publication", "late-failure"} {
		t.Run(name, func(t *testing.T) {
			pool, store, providerID, oldConnectionID := connectedMetadataStore(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			newConnectionID, newRunID, oldSnapshotID := uuid.New(), uuid.New(), uuid.New()
			newAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
			var wantErr error
			if name == "late-failure" {
				wantErr = externaldevicemetadata.ErrConnectionMaterialUnavailable
			}
			inFlight := metadataInventoryFunc(func(ctx context.Context, snapshotID, runID uuid.UUID, retrievedAt time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error) {
				if _, err := pool.Exec(ctx, `UPDATE external_device_metadata_provider_configurations
SET connection_id = $2, current_snapshot_id = NULL WHERE id = $1`, providerID, newConnectionID); err != nil {
					t.Fatalf("replace connection during inventory: %v", err)
				}
				if err := store.SyncConnection(ctx, metadataInventory(providerID, uuid.New(), "replacement-device"), providerID, newConnectionID, uuid.New(), newRunID, newAt); err != nil {
					t.Fatalf("publish from replacement connection: %v", err)
				}
				if wantErr != nil {
					return nil, wantErr
				}
				return metadataInventory(providerID, uuid.New(), "superseded-device").Inventory(ctx, snapshotID, runID, retrievedAt)
			})
			if err := store.SyncConnection(ctx, inFlight, providerID, oldConnectionID, oldSnapshotID, uuid.New(), time.Now().UTC()); !errors.Is(err, wantErr) {
				t.Fatalf("in-flight sync for replaced connection = %v, want %v", err, wantErr)
			}
			var snapshotExists bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM external_device_metadata_snapshots WHERE id = $1)`, oldSnapshotID).Scan(&snapshotExists); err != nil || snapshotExists {
				t.Fatalf("read superseded snapshot: exists = %t, err = %v", snapshotExists, err)
			}
			current := requireCurrentMetadata(ctx, t, store, providerID, newRunID, "replacement-device", newAt, externaldevicemetadata.ProviderCurrent)
			if current.FailureClass != nil {
				t.Fatalf("replacement connection shows a failure from its predecessor: %+v", current)
			}
		})
	}
}

func connectedMetadataStore(t *testing.T) (*pgxpool.Pool, *Store, uuid.UUID, uuid.UUID) {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	store := New(pool)
	providerID, connectionID := uuid.New(), uuid.New()
	if _, err := pool.Exec(t.Context(), `INSERT INTO external_device_metadata_provider_configurations
(id, provider_kind, tenant_id, client_id, secret_reference, secret_version, enabled, revision, created_at, updated_at,
 connection_id, cadence_seconds, sealed_credential)
VALUES ($1, 'microsoft_intune_graph', $2, $3, 'settings:intune', 1, true, 1, clock_timestamp(), clock_timestamp(), $4, 3600, $5)`,
		providerID, uuid.New(), uuid.New(), connectionID, []byte{1}); err != nil {
		t.Fatalf("seed connected provider: %v", err)
	}
	return pool, store, providerID, connectionID
}

func requireCurrentMetadata(ctx context.Context, t *testing.T, store *Store, providerID, runID uuid.UUID, externalID string, retrievedAt time.Time, state externaldevicemetadata.ProviderState) externaldevicemetadata.ProviderStatus {
	t.Helper()
	page, err := store.ListExternalDevices(ctx, providerID, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].Record.ExternalDeviceID != externalID || page.Items[0].Record.SyncRunID != runID || !page.Items[0].Record.RetrievedAt.Equal(retrievedAt) {
		t.Fatalf("current inventory = %+v, want device %s from run %s at %v", page.Items, externalID, runID, retrievedAt)
	}
	if page.Provider.State != state || page.Provider.LastSuccessfulAt == nil || !page.Provider.LastSuccessfulAt.Equal(retrievedAt) {
		t.Fatalf("provider status = %+v, want %s with last success at %v", page.Provider, state, retrievedAt)
	}
	return page.Provider
}

type connectedMetadataSyncer struct {
	store        *Store
	connectionID uuid.UUID
}

func (s connectedMetadataSyncer) Sync(ctx context.Context, provider externaldevicemetadata.Provider, providerID, snapshotID, runID uuid.UUID, retrievedAt time.Time) error {
	return s.store.SyncConnection(ctx, provider, providerID, s.connectionID, snapshotID, runID, retrievedAt)
}

type metadataInventoryFunc func(context.Context, uuid.UUID, uuid.UUID, time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error)

func (metadataInventoryFunc) Kind() string {
	return externaldevicemetadata.ProviderKindMicrosoftIntuneGraph
}

func (inventory metadataInventoryFunc) Inventory(ctx context.Context, snapshotID, runID uuid.UUID, retrievedAt time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error) {
	return inventory(ctx, snapshotID, runID, retrievedAt)
}

func metadataInventory(providerID, recordID uuid.UUID, externalID string) metadataInventoryFunc {
	return func(_ context.Context, snapshotID, runID uuid.UUID, retrievedAt time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error) {
		return []externaldevicemetadata.ExternalDeviceRecord{{
			ID: recordID, ProviderConfigurationID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
			ExternalDeviceID: externalID, SnapshotID: snapshotID, SyncRunID: runID,
			RetrievedAt: retrievedAt, GroupMembershipState: externaldevicemetadata.GroupMembershipNotCollected,
		}}, nil
	}
}
