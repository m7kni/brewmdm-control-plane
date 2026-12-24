package externaldevicemetadatadb

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefactsrecord"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
)

const staleAfter = 72 * time.Hour

// Sync retrieves one complete provider inventory, evaluates it against the
// current agent facts and immutable Owner bindings, then publishes the
// resulting snapshot atomically.  It does not schedule itself: the
// caller decides when to run it.
func (store *Store) Sync(ctx context.Context, provider externaldevicemetadata.Provider, providerConfigurationID, snapshotID, syncRunID uuid.UUID, retrievedAt time.Time) error {
	return store.sync(ctx, provider, providerConfigurationID, nil, snapshotID, syncRunID, retrievedAt)
}

// SyncConnection runs only while this startup composition still matches the
// saved connection. An in-flight inventory cannot publish a superseded result.
func (store *Store) SyncConnection(ctx context.Context, provider externaldevicemetadata.Provider, providerConfigurationID, connectionID, snapshotID, syncRunID uuid.UUID, retrievedAt time.Time) error {
	if connectionID == uuid.Nil {
		return externaldevicemetadata.ErrInvalidInput
	}
	return store.sync(ctx, provider, providerConfigurationID, &connectionID, snapshotID, syncRunID, retrievedAt)
}

func (store *Store) sync(ctx context.Context, provider externaldevicemetadata.Provider, providerConfigurationID uuid.UUID, connectionID *uuid.UUID, snapshotID, syncRunID uuid.UUID, retrievedAt time.Time) error {
	if store == nil || store.db == nil || ctx == nil || provider == nil || providerConfigurationID == uuid.Nil || snapshotID == uuid.Nil || syncRunID == uuid.Nil || retrievedAt.IsZero() || provider.Kind() != externaldevicemetadata.ProviderKindMicrosoftIntuneGraph {
		return externaldevicemetadata.ErrInvalidInput
	}
	if connectionID != nil {
		var active bool
		if err := store.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM external_device_metadata_provider_configurations
WHERE id = $1 AND enabled AND connection_id = $2)`, providerConfigurationID, connectionID).Scan(&active); err != nil || !active {
			return err
		}
	}
	startedAt := time.Now().UTC()
	records, err := provider.Inventory(ctx, snapshotID, syncRunID, retrievedAt)
	if err != nil {
		return store.recordSyncFailureAfterError(ctx, providerConfigurationID, connectionID, startedAt, err)
	}
	endpoints, err := store.ListCurrentAgentEndpointFacts(ctx)
	if err != nil {
		return store.recordSyncFailureAfterError(ctx, providerConfigurationID, connectionID, startedAt, err)
	}
	bindings, err := store.ListActiveOwnerBindings(ctx, providerConfigurationID)
	if err != nil {
		return store.recordSyncFailureAfterError(ctx, providerConfigurationID, connectionID, startedAt, err)
	}
	correlations, err := externaldevicemetadata.CorrelateWithContext(records, endpoints, externaldevicemetadata.CorrelationContext{ProviderConfigurationID: providerConfigurationID, SnapshotID: snapshotID, EvaluatedAt: retrievedAt, Bindings: bindings})
	if err != nil {
		return store.recordSyncFailureAfterError(ctx, providerConfigurationID, connectionID, startedAt, err)
	}
	sourceDigest, err := normalizedRecordsDigest(records)
	if err != nil {
		return store.recordSyncFailureAfterError(ctx, providerConfigurationID, connectionID, startedAt, err)
	}
	err = store.publish(ctx, connectionID, externaldevicemetadata.Snapshot{ProviderConfigurationID: providerConfigurationID, ProviderKind: provider.Kind(), ID: snapshotID, SyncRunID: syncRunID, RetrievedAt: retrievedAt.UTC(), SourceDigest: sourceDigest, Records: records, Correlations: correlations})
	if err != nil && !errors.Is(err, errConnectionChanged) {
		return store.recordSyncFailureAfterError(ctx, providerConfigurationID, connectionID, startedAt, err)
	}
	return nil
}

var errConnectionChanged = errors.New("external metadata connection changed before publication")

func (store *Store) recordSyncFailureAfterError(ctx context.Context, providerConfigurationID uuid.UUID, connectionID *uuid.UUID, startedAt time.Time, cause error) error {
	finishedAt := time.Now().UTC()
	if finishedAt.Before(startedAt) {
		finishedAt = startedAt
	}
	receiptContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	// The scheduler can retry with the same run ID. Reserve it for successful
	// publication and give each failed attempt its own receipt ID.
	if err := store.recordSyncFailure(receiptContext, providerConfigurationID, connectionID, uuid.New(), startedAt, finishedAt, externaldevicemetadata.SyncFailureClass(cause)); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func normalizedRecordsDigest(records []externaldevicemetadata.ExternalDeviceRecord) ([]byte, error) {
	values := make([]externaldevicemetadata.ExternalDeviceRecord, len(records))
	copy(values, records)
	for index := range values {
		values[index].ID = uuid.Nil
		values[index].SnapshotID = uuid.Nil
		values[index].SyncRunID = uuid.Nil
	}
	body, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	return digest[:], nil
}

func (store *Store) EnsureProviderConfiguration(ctx context.Context, configuration externaldevicemetadata.ProviderConfiguration) error {
	if store == nil || store.db == nil || ctx == nil || configuration.ID == uuid.Nil || configuration.ProviderKind != externaldevicemetadata.ProviderKindMicrosoftIntuneGraph || configuration.TenantID == uuid.Nil || configuration.ClientID == uuid.Nil || configuration.SecretReference == "" || configuration.SecretVersion <= 0 || configuration.Revision <= 0 {
		return externaldevicemetadata.ErrInvalidInput
	}
	_, err := store.db.Exec(ctx, `
INSERT INTO external_device_metadata_provider_configurations (
    id, provider_kind, tenant_id, client_id, secret_reference, secret_version,
    enabled, revision, created_at, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, clock_timestamp(), clock_timestamp())
ON CONFLICT (provider_kind, tenant_id) DO NOTHING`,
		configuration.ID, configuration.ProviderKind, configuration.TenantID, configuration.ClientID,
		configuration.SecretReference, configuration.SecretVersion, configuration.Enabled, configuration.Revision)
	if err != nil {
		return fmt.Errorf("insert external provider configuration: %w", err)
	}
	return nil
}

func (store *Store) ListProviderSummaries(ctx context.Context) ([]externaldevicemetadata.ProviderSummary, error) {
	if store == nil || store.db == nil || ctx == nil {
		return nil, externaldevicemetadata.ErrInvalidInput
	}
	rows, err := store.db.Query(ctx, `SELECT id, provider_kind, enabled, secret_reference <> '' AND secret_version > 0
FROM external_device_metadata_provider_configurations
WHERE enabled
ORDER BY provider_kind, id`)
	if err != nil {
		return nil, fmt.Errorf("list external metadata providers: %w", err)
	}
	defer rows.Close()
	providers := []externaldevicemetadata.ProviderSummary{}
	for rows.Next() {
		var provider externaldevicemetadata.ProviderSummary
		if err := rows.Scan(&provider.ID, &provider.ProviderKind, &provider.Enabled, &provider.SecretReferenceConfigured); err != nil {
			return nil, err
		}
		providers = append(providers, provider)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return providers, nil
}

// PublishSnapshot stages one complete normalized inventory and all of its
// correlation rows in one transaction.  The provider's current pointer moves
// only after every row is present; a failed run therefore leaves the previous
// successful snapshot queryable.
func (store *Store) PublishSnapshot(ctx context.Context, snapshot externaldevicemetadata.Snapshot) error {
	return store.publish(ctx, nil, snapshot)
}

func (store *Store) publish(ctx context.Context, connectionID *uuid.UUID, snapshot externaldevicemetadata.Snapshot) error {
	if err := snapshot.Validate(); err != nil {
		return err
	}
	return store.transaction(ctx, func(transaction *Store) error {
		return transaction.publishSnapshot(ctx, connectionID, snapshot)
	})
}

func (store *Store) publishSnapshot(ctx context.Context, connectionID *uuid.UUID, snapshot externaldevicemetadata.Snapshot) error {
	startedAt := snapshot.RetrievedAt.UTC()
	if _, err := store.db.Exec(ctx, `
INSERT INTO external_device_metadata_sync_runs (
    id, provider_configuration_id, started_at, finished_at, outcome, snapshot_id, source_digest, connection_id
) VALUES ($1, $2, $3, $3, 'succeeded', $4, $5, $6)`,
		snapshot.SyncRunID, snapshot.ProviderConfigurationID, startedAt, snapshot.ID, snapshot.SourceDigest, connectionID); err != nil {
		return fmt.Errorf("insert external metadata sync run: %w", err)
	}
	if _, err := store.db.Exec(ctx, `
INSERT INTO external_device_metadata_snapshots (
    id, provider_configuration_id, sync_run_id, retrieved_at, published_at, source_digest, record_count
) VALUES ($1, $2, $3, $4, clock_timestamp(), $5, $6)`,
		snapshot.ID, snapshot.ProviderConfigurationID, snapshot.SyncRunID, snapshot.RetrievedAt.UTC(), snapshot.SourceDigest, len(snapshot.Records)); err != nil {
		return fmt.Errorf("insert external metadata snapshot: %w", err)
	}
	updated, err := store.db.Exec(ctx, `
UPDATE external_device_metadata_provider_configurations
SET current_snapshot_id = $2, updated_at = clock_timestamp()
WHERE id = $1 AND enabled AND connection_id IS NOT DISTINCT FROM $3::uuid`, snapshot.ProviderConfigurationID, snapshot.ID, connectionID)
	if err != nil {
		return fmt.Errorf("advance external metadata current snapshot: %w", err)
	}
	if updated.RowsAffected() == 0 {
		return errConnectionChanged
	}
	recordIDs := make(map[string]uuid.UUID, len(snapshot.Records))
	for _, record := range snapshot.Records {
		groupIDs := record.TransitiveGroupIDs
		if groupIDs == nil {
			groupIDs = []string{}
		}
		groups, err := json.Marshal(groupIDs)
		if err != nil {
			return fmt.Errorf("encode external metadata group ids: %w", err)
		}
		if _, err := store.db.Exec(ctx, `
INSERT INTO external_device_metadata_records (
    id, provider_configuration_id, provider_kind, external_device_id, snapshot_id, sync_run_id,
    retrieved_at, display_name, serial_number, model, operating_system, os_version,
    owner_type, compliance_state, enrolled_at, last_check_in_at, enrollment_type,
    entra_device_id, registration_state, group_membership_state, transitive_group_ids
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21::jsonb)`,
			record.ID, record.ProviderConfigurationID, record.ProviderKind, record.ExternalDeviceID, record.SnapshotID, record.SyncRunID,
			record.RetrievedAt.UTC(), record.DisplayName, record.SerialNumber, record.Model, record.OperatingSystem, record.OSVersion,
			record.OwnerType, record.ComplianceState, record.EnrolledAt, record.LastCheckInAt, record.EnrollmentType,
			record.EntraDeviceID, record.RegistrationState, record.GroupMembershipState, groups); err != nil {
			return fmt.Errorf("insert external metadata record: %w", err)
		}
		recordIDs[record.ExternalDeviceID] = record.ID
	}
	// Materialise the fallback at publication only. A later missing link can
	// mean erasure and must not resurrect the old observation as uncorrelated.
	linked := make(map[string]bool, len(snapshot.Correlations))
	for _, correlation := range snapshot.Correlations {
		linked[correlation.ExternalDeviceID] = true
	}
	correlations := slices.Clip(snapshot.Correlations)
	for _, record := range snapshot.Records {
		if !linked[record.ExternalDeviceID] {
			correlations = append(correlations, *synthesizedUncorrelatedExternal(record))
		}
	}
	for _, correlation := range correlations {
		externalRecordID := any(nil)
		if correlation.ExternalDeviceID != "" {
			recordID, ok := recordIDs[correlation.ExternalDeviceID]
			if !ok {
				return externaldevicemetadata.ErrInvalidInput
			}
			externalRecordID = recordID
		}
		evidence, err := json.Marshal(correlation.Evidence)
		if err != nil {
			return fmt.Errorf("encode external metadata correlation evidence: %w", err)
		}
		digest := correlation.Evidence.Digest
		if len(digest) != sha256.Size {
			digestValue := sha256.Sum256(evidence)
			digest = digestValue[:]
		}
		var endpointID any
		if correlation.EndpointID != uuid.Nil {
			endpointID = correlation.EndpointID
		}
		if _, err := store.db.Exec(ctx, `
INSERT INTO external_device_metadata_correlations (
    id, provider_configuration_id, snapshot_id, external_record_id, endpoint_id,
    status, confidence, evidence, evidence_digest, evaluated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10)`,
			correlation.ID, correlation.ProviderConfigurationID, correlation.SnapshotID, externalRecordID, endpointID,
			correlation.Status, correlation.Confidence, evidence, digest, correlation.EvaluatedAt.UTC()); err != nil {
			return fmt.Errorf("insert external metadata correlation: %w", err)
		}
	}
	return nil
}

func (store *Store) RecordSyncFailure(ctx context.Context, providerConfigurationID, syncRunID uuid.UUID, startedAt, finishedAt time.Time, failureClass string) error {
	return store.recordSyncFailure(ctx, providerConfigurationID, nil, syncRunID, startedAt, finishedAt, failureClass)
}

func (store *Store) recordSyncFailure(ctx context.Context, providerConfigurationID uuid.UUID, connectionID *uuid.UUID, syncRunID uuid.UUID, startedAt, finishedAt time.Time, failureClass string) error {
	if store == nil || store.db == nil || ctx == nil || providerConfigurationID == uuid.Nil || syncRunID == uuid.Nil || startedAt.IsZero() || finishedAt.Before(startedAt) || failureClass == "" || len(failureClass) > 64 {
		return externaldevicemetadata.ErrInvalidInput
	}
	_, err := store.db.Exec(ctx, `
INSERT INTO external_device_metadata_sync_runs (
    id, provider_configuration_id, started_at, finished_at, outcome, failure_class, connection_id
) VALUES ($1, $2, $3, $4, 'failed', $5, $6)`, syncRunID, providerConfigurationID, startedAt.UTC(), finishedAt.UTC(), failureClass, connectionID)
	if err != nil {
		return fmt.Errorf("insert external metadata failed sync run: %w", err)
	}
	return nil
}

func (store *Store) ListActiveOwnerBindings(ctx context.Context, providerConfigurationID uuid.UUID) ([]externaldevicemetadata.OwnerBinding, error) {
	if store == nil || store.db == nil || ctx == nil || providerConfigurationID == uuid.Nil {
		return nil, externaldevicemetadata.ErrInvalidInput
	}
	rows, err := store.db.Query(ctx, `
SELECT id, provider_configuration_id, external_device_id, endpoint_id, revision
FROM external_device_metadata_owner_bindings
WHERE provider_configuration_id = $1 AND state = 'active'
ORDER BY external_device_id, revision DESC`, providerConfigurationID)
	if err != nil {
		return nil, fmt.Errorf("query active external metadata bindings: %w", err)
	}
	defer rows.Close()
	bindings := make([]externaldevicemetadata.OwnerBinding, 0)
	for rows.Next() {
		var binding externaldevicemetadata.OwnerBinding
		if err := rows.Scan(&binding.ID, &binding.ProviderConfigurationID, &binding.ExternalDeviceID, &binding.EndpointID, &binding.Revision); err != nil {
			return nil, err
		}
		binding.Active = true
		bindings = append(bindings, binding)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return bindings, nil
}

func (store *Store) ListCurrentAgentEndpointFacts(ctx context.Context) ([]externaldevicemetadata.AgentEndpointFacts, error) {
	if store == nil || store.db == nil || ctx == nil {
		return nil, externaldevicemetadata.ErrInvalidInput
	}
	rows, err := store.db.Query(ctx, `
SELECT endpoint.id, observation.facts, endpoint.platform
FROM managed_endpoints AS endpoint
JOIN device_fact_heads AS head ON head.device_id = endpoint.id
JOIN device_fact_observations AS observation ON observation.id = head.observation_id
WHERE endpoint.status = 'active' AND endpoint.platform IS DISTINCT FROM 'linux'
ORDER BY endpoint.id`)
	if err != nil {
		return nil, fmt.Errorf("query current agent device facts: %w", err)
	}
	defer rows.Close()
	endpoints := make([]externaldevicemetadata.AgentEndpointFacts, 0)
	for rows.Next() {
		var endpointID uuid.UUID
		var raw []byte
		var platform *string
		if err := rows.Scan(&endpointID, &raw, &platform); err != nil {
			return nil, err
		}
		record, err := devicefactsrecord.Decode(raw)
		if err != nil {
			return nil, externaldevicemetadata.ErrUnavailable
		}
		facts, ok := record.Common()
		if !ok || !record.AllowsEndpointPlatform(platform) {
			continue
		}
		endpoint, err := externaldevicemetadata.NormalizeAgentEndpointFacts(endpointID, facts.Hardware.SerialNumber, facts.Hardware.ModelIdentifier, &facts.OperatingSystem.Name, &facts.OperatingSystem.Version)
		if err != nil {
			return nil, err
		}
		endpoints = append(endpoints, endpoint)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return endpoints, nil
}

func (store *Store) ListExternalDevices(ctx context.Context, providerConfigurationID uuid.UUID, status string) (externaldevicemetadata.ExternalDevicePage, error) {
	if store == nil || store.db == nil || ctx == nil || providerConfigurationID == uuid.Nil || (status != "" && status != string(externaldevicemetadata.CorrelationVerified) && status != string(externaldevicemetadata.CorrelationHigh) && status != string(externaldevicemetadata.CorrelationUncorrelated) && status != string(externaldevicemetadata.CorrelationConflict)) {
		return externaldevicemetadata.ExternalDevicePage{}, externaldevicemetadata.ErrInvalidInput
	}
	provider, err := store.providerStatus(ctx, providerConfigurationID)
	if err != nil {
		return externaldevicemetadata.ExternalDevicePage{}, err
	}
	rows, err := store.db.Query(ctx, `
SELECT record.id, record.provider_configuration_id, record.provider_kind, record.external_device_id,
       record.snapshot_id, record.sync_run_id, record.retrieved_at, record.display_name,
       record.serial_number, record.model, record.operating_system, record.os_version,
       record.owner_type, record.compliance_state, record.enrolled_at, record.last_check_in_at,
       record.enrollment_type, record.entra_device_id, record.registration_state,
       record.group_membership_state, record.transitive_group_ids,
       correlation.id, correlation.endpoint_id, correlation.status, correlation.confidence,
       correlation.evidence, correlation.evaluated_at
FROM external_device_metadata_provider_configurations AS configuration
JOIN external_device_metadata_snapshots AS snapshot
  ON snapshot.id = configuration.current_snapshot_id AND snapshot.provider_configuration_id = configuration.id
JOIN external_device_metadata_sync_runs AS receipt
  ON receipt.id = snapshot.sync_run_id AND receipt.provider_configuration_id = configuration.id
  AND receipt.connection_id IS NOT DISTINCT FROM configuration.connection_id
JOIN external_device_metadata_records AS record
  ON record.snapshot_id = snapshot.id
JOIN external_device_metadata_correlations AS correlation
  ON correlation.snapshot_id = snapshot.id AND correlation.external_record_id = record.id
WHERE configuration.id = $1 AND configuration.enabled
  AND ($2::text = '' OR correlation.status = $2::text)
ORDER BY record.external_device_id`, providerConfigurationID, status)
	if err != nil {
		return externaldevicemetadata.ExternalDevicePage{}, fmt.Errorf("query external metadata records: %w", err)
	}
	defer rows.Close()
	page := externaldevicemetadata.ExternalDevicePage{Provider: provider, Items: []externaldevicemetadata.ExternalDeviceView{}}
	for rows.Next() {
		record, correlation, err := scanExternalDevice(rows)
		if err != nil {
			return externaldevicemetadata.ExternalDevicePage{}, err
		}
		if correlation == nil {
			return externaldevicemetadata.ExternalDevicePage{}, externaldevicemetadata.ErrUnavailable
		}
		page.Items = append(page.Items, externaldevicemetadata.ExternalDeviceView{Record: record, Correlation: *correlation, Provider: provider})
	}
	if err := rows.Err(); err != nil {
		return externaldevicemetadata.ExternalDevicePage{}, fmt.Errorf("iterate external metadata records: %w", err)
	}
	return page, nil
}

func (store *Store) ListUncorrelatedEndpoints(ctx context.Context, providerConfigurationID uuid.UUID) (externaldevicemetadata.UncorrelatedEndpointPage, error) {
	if store == nil || store.db == nil || ctx == nil || providerConfigurationID == uuid.Nil {
		return externaldevicemetadata.UncorrelatedEndpointPage{}, externaldevicemetadata.ErrInvalidInput
	}
	provider, err := store.providerStatus(ctx, providerConfigurationID)
	if err != nil {
		return externaldevicemetadata.UncorrelatedEndpointPage{}, err
	}
	rows, err := store.db.Query(ctx, `
SELECT endpoint.id
FROM external_device_metadata_provider_configurations AS configuration
JOIN managed_endpoints AS endpoint ON endpoint.status = 'active'
WHERE configuration.id = $1 AND configuration.enabled
  AND NOT EXISTS (
      SELECT 1
      FROM external_device_metadata_correlations AS correlation
      JOIN external_device_metadata_snapshots AS snapshot ON snapshot.id = correlation.snapshot_id
      JOIN external_device_metadata_sync_runs AS receipt ON receipt.id = snapshot.sync_run_id
        AND receipt.provider_configuration_id = configuration.id
        AND receipt.connection_id IS NOT DISTINCT FROM configuration.connection_id
      WHERE correlation.provider_configuration_id = configuration.id
        AND correlation.snapshot_id = configuration.current_snapshot_id
        AND correlation.endpoint_id = endpoint.id
        AND correlation.status IN ('high', 'verified')
  )
ORDER BY endpoint.id`, providerConfigurationID)
	if err != nil {
		return externaldevicemetadata.UncorrelatedEndpointPage{}, fmt.Errorf("query uncorrelated endpoints: %w", err)
	}
	defer rows.Close()
	page := externaldevicemetadata.UncorrelatedEndpointPage{Provider: provider, Items: []externaldevicemetadata.UncorrelatedEndpoint{}}
	for rows.Next() {
		var endpointID uuid.UUID
		if err := rows.Scan(&endpointID); err != nil {
			return externaldevicemetadata.UncorrelatedEndpointPage{}, err
		}
		page.Items = append(page.Items, externaldevicemetadata.UncorrelatedEndpoint{EndpointID: endpointID, Status: externaldevicemetadata.CorrelationUncorrelated, Confidence: externaldevicemetadata.ConfidenceNone, Provider: provider})
	}
	if err := rows.Err(); err != nil {
		return externaldevicemetadata.UncorrelatedEndpointPage{}, err
	}
	return page, nil
}

func (store *Store) DeviceMetadata(ctx context.Context, endpointID, providerConfigurationID uuid.UUID) (externaldevicemetadata.DeviceMetadataView, error) {
	if store == nil || store.db == nil || ctx == nil || endpointID == uuid.Nil || providerConfigurationID == uuid.Nil {
		return externaldevicemetadata.DeviceMetadataView{}, externaldevicemetadata.ErrInvalidInput
	}
	var view externaldevicemetadata.DeviceMetadataView
	view.EndpointID = endpointID
	provider, err := store.providerStatus(ctx, providerConfigurationID)
	if err != nil {
		return externaldevicemetadata.DeviceMetadataView{}, err
	}
	view.Provider = provider
	var observationID *uuid.UUID
	var collectedAt, acceptedAt *time.Time
	var facts []byte
	err = store.db.QueryRow(ctx, `
SELECT endpoint.id, observation.id, observation.collected_at, observation.accepted_at, observation.facts
FROM managed_endpoints AS endpoint
LEFT JOIN device_fact_heads AS head ON head.device_id = endpoint.id
LEFT JOIN device_fact_observations AS observation ON observation.id = head.observation_id
WHERE endpoint.id = $1`, endpointID).Scan(&view.EndpointID, &observationID, &collectedAt, &acceptedAt, &facts)
	if errors.Is(err, pgx.ErrNoRows) {
		return externaldevicemetadata.DeviceMetadataView{}, externaldevicemetadata.ErrNotFound
	}
	if err != nil {
		return externaldevicemetadata.DeviceMetadataView{}, fmt.Errorf("read agent-observed device facts: %w", err)
	}
	if observationID != nil {
		if collectedAt == nil || acceptedAt == nil || len(facts) == 0 {
			return externaldevicemetadata.DeviceMetadataView{}, externaldevicemetadata.ErrUnavailable
		}
		view.Agent = &externaldevicemetadata.AgentObservedFacts{Source: externaldevicemetadata.SourceAgentObserved, ObservationID: *observationID, CollectedAt: collectedAt.UTC(), AcceptedAt: acceptedAt.UTC(), Facts: append(json.RawMessage(nil), facts...)}
	}
	var record externaldevicemetadata.ExternalDeviceRecord
	var correlation externaldevicemetadata.CorrelationResult
	var evidence []byte
	var publishedAt time.Time
	err = store.db.QueryRow(ctx, `
SELECT record.id, record.provider_configuration_id, record.provider_kind, record.external_device_id,
       record.snapshot_id, record.sync_run_id, record.retrieved_at, record.display_name,
       record.serial_number, record.model, record.operating_system, record.os_version,
       record.owner_type, record.compliance_state, record.enrolled_at, record.last_check_in_at,
       record.enrollment_type, record.entra_device_id, record.registration_state,
       record.group_membership_state, record.transitive_group_ids,
       correlation.id, correlation.status, correlation.confidence, correlation.evaluated_at,
       correlation.evidence, snapshot.published_at
FROM external_device_metadata_provider_configurations AS configuration
JOIN external_device_metadata_snapshots AS snapshot
  ON snapshot.id = configuration.current_snapshot_id AND snapshot.provider_configuration_id = configuration.id
JOIN external_device_metadata_sync_runs AS receipt
  ON receipt.id = snapshot.sync_run_id AND receipt.provider_configuration_id = configuration.id
  AND receipt.connection_id IS NOT DISTINCT FROM configuration.connection_id
JOIN external_device_metadata_correlations AS correlation
  ON correlation.snapshot_id = snapshot.id AND correlation.endpoint_id = $2
  AND correlation.status IN ('high', 'verified')
JOIN external_device_metadata_records AS record
  ON record.id = correlation.external_record_id AND record.snapshot_id = snapshot.id
  AND record.provider_configuration_id = configuration.id AND record.sync_run_id = snapshot.sync_run_id
WHERE configuration.id = $1 AND configuration.enabled
ORDER BY correlation.evaluated_at DESC, correlation.id DESC
LIMIT 1`, providerConfigurationID, endpointID).Scan(
		&record.ID, &record.ProviderConfigurationID, &record.ProviderKind, &record.ExternalDeviceID,
		&record.SnapshotID, &record.SyncRunID, &record.RetrievedAt, &record.DisplayName,
		&record.SerialNumber, &record.Model, &record.OperatingSystem, &record.OSVersion,
		&record.OwnerType, &record.ComplianceState, &record.EnrolledAt, &record.LastCheckInAt,
		&record.EnrollmentType, &record.EntraDeviceID, &record.RegistrationState,
		&record.GroupMembershipState, &record.TransitiveGroupIDs,
		&correlation.ID, &correlation.Status, &correlation.Confidence, &correlation.EvaluatedAt,
		&evidence, &publishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return view, nil
	}
	if err != nil {
		return externaldevicemetadata.DeviceMetadataView{}, fmt.Errorf("read external device facts: %w", err)
	}
	if err := json.Unmarshal(evidence, &correlation.Evidence); err != nil {
		return externaldevicemetadata.DeviceMetadataView{}, externaldevicemetadata.ErrUnavailable
	}
	correlation.ProviderConfigurationID = providerConfigurationID
	correlation.SnapshotID = record.SnapshotID
	correlation.ExternalRecordID = record.ID
	correlation.ExternalDeviceID = record.ExternalDeviceID
	correlation.EndpointID = endpointID
	importedAt := publishedAt.UTC()
	view.External = &externaldevicemetadata.ExternalFacts{
		Source:      externaldevicemetadata.SourceMicrosoftIntuneGraph,
		ObservedAt:  record.RetrievedAt,
		PublishedAt: &importedAt,
		Record:      record,
	}
	view.Correlation = &correlation
	return view, nil
}

type rowScanner interface{ Scan(...any) error }

func scanExternalDevice(row rowScanner) (externaldevicemetadata.ExternalDeviceRecord, *externaldevicemetadata.CorrelationResult, error) {
	var record externaldevicemetadata.ExternalDeviceRecord
	var correlationID *uuid.UUID
	var endpointID *uuid.UUID
	var status, confidence *string
	var evidence []byte
	var evaluatedAt *time.Time
	if err := row.Scan(
		&record.ID, &record.ProviderConfigurationID, &record.ProviderKind, &record.ExternalDeviceID,
		&record.SnapshotID, &record.SyncRunID, &record.RetrievedAt, &record.DisplayName,
		&record.SerialNumber, &record.Model, &record.OperatingSystem, &record.OSVersion,
		&record.OwnerType, &record.ComplianceState, &record.EnrolledAt, &record.LastCheckInAt,
		&record.EnrollmentType, &record.EntraDeviceID, &record.RegistrationState,
		&record.GroupMembershipState, &record.TransitiveGroupIDs,
		&correlationID, &endpointID, &status, &confidence, &evidence, &evaluatedAt); err != nil {
		return externaldevicemetadata.ExternalDeviceRecord{}, nil, err
	}
	if correlationID == nil || status == nil || confidence == nil || evaluatedAt == nil {
		return record, nil, nil
	}
	correlation := &externaldevicemetadata.CorrelationResult{ID: *correlationID, ProviderConfigurationID: record.ProviderConfigurationID, SnapshotID: record.SnapshotID, ExternalRecordID: record.ID, ExternalDeviceID: record.ExternalDeviceID, Status: externaldevicemetadata.CorrelationStatus(*status), Confidence: externaldevicemetadata.CorrelationConfidence(*confidence), EvaluatedAt: evaluatedAt.UTC()}
	if endpointID != nil {
		correlation.EndpointID = *endpointID
	}
	if err := json.Unmarshal(evidence, &correlation.Evidence); err != nil {
		return externaldevicemetadata.ExternalDeviceRecord{}, nil, externaldevicemetadata.ErrUnavailable
	}
	return record, correlation, nil
}

func synthesizedUncorrelatedExternal(record externaldevicemetadata.ExternalDeviceRecord) *externaldevicemetadata.CorrelationResult {
	evidence := externaldevicemetadata.CorrelationEvidence{Reason: "insufficient-evidence"}
	body, _ := json.Marshal(evidence)
	digest := sha256.Sum256(body)
	evidence.Digest = digest[:]
	return &externaldevicemetadata.CorrelationResult{
		ID:                      uuid.NewSHA1(record.ID, []byte("external-device-metadata-uncorrelated")),
		ProviderConfigurationID: record.ProviderConfigurationID,
		SnapshotID:              record.SnapshotID,
		ExternalRecordID:        record.ID,
		ExternalDeviceID:        record.ExternalDeviceID,
		Status:                  externaldevicemetadata.CorrelationUncorrelated,
		Confidence:              externaldevicemetadata.ConfidenceNone,
		Evidence:                evidence,
		EvaluatedAt:             record.RetrievedAt,
	}
}

func (store *Store) providerStatus(ctx context.Context, providerConfigurationID uuid.UUID) (externaldevicemetadata.ProviderStatus, error) {
	var providerKind string
	var latestOutcome *string
	var latestAttempt, lastSuccessful *time.Time
	var failureClass *string
	var databaseNow time.Time
	err := store.db.QueryRow(ctx, `
SELECT configuration.provider_kind,
       latest.outcome, latest.finished_at, latest.failure_class,
       successful.finished_at, clock_timestamp()
FROM external_device_metadata_provider_configurations AS configuration
LEFT JOIN LATERAL (
    SELECT run.outcome, run.finished_at, run.failure_class
    FROM external_device_metadata_sync_runs AS run
    WHERE run.provider_configuration_id = configuration.id
      AND run.connection_id IS NOT DISTINCT FROM configuration.connection_id
    ORDER BY run.finished_at DESC, run.id DESC
    LIMIT 1
) AS latest ON true
LEFT JOIN LATERAL (
    SELECT run.finished_at
    FROM external_device_metadata_sync_runs AS run
    WHERE run.provider_configuration_id = configuration.id AND run.outcome = 'succeeded'
      AND run.connection_id IS NOT DISTINCT FROM configuration.connection_id
    ORDER BY run.finished_at DESC, run.id DESC
    LIMIT 1
) AS successful ON true
WHERE configuration.id = $1 AND configuration.enabled`, providerConfigurationID).Scan(&providerKind, &latestOutcome, &latestAttempt, &failureClass, &lastSuccessful, &databaseNow)
	if errors.Is(err, pgx.ErrNoRows) {
		return externaldevicemetadata.ProviderStatus{}, externaldevicemetadata.ErrNotFound
	}
	if err != nil {
		return externaldevicemetadata.ProviderStatus{}, fmt.Errorf("read external metadata provider state: %w", err)
	}
	status := externaldevicemetadata.ProviderStatus{ProviderConfigurationID: providerConfigurationID, ProviderKind: providerKind}
	if latestOutcome == nil {
		status.State = externaldevicemetadata.ProviderNeverConfigured
	} else if *latestOutcome == "failed" && (lastSuccessful == nil || latestAttempt == nil || latestAttempt.After(*lastSuccessful)) {
		status.State = externaldevicemetadata.ProviderFailed
	} else if lastSuccessful == nil {
		status.State = externaldevicemetadata.ProviderNeverConfigured
	} else if databaseNow.UTC().Sub(lastSuccessful.UTC()) > staleAfter {
		status.State = externaldevicemetadata.ProviderStale
	} else {
		status.State = externaldevicemetadata.ProviderCurrent
	}
	if latestAttempt != nil {
		value := latestAttempt.UTC()
		status.LastAttemptAt = &value
	}
	if lastSuccessful != nil {
		value := lastSuccessful.UTC()
		status.LastSuccessfulAt = &value
	}
	status.FailureClass = failureClass
	return status, nil
}

var _ ReadStore = (*Store)(nil)
