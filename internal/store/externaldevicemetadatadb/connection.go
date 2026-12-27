package externaldevicemetadatadb

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	controlstore "github.com/m7kni/brewmdm-control-plane/internal/store"
)

const (
	// DefaultCadenceSeconds is the initial Settings value, one hour.
	DefaultCadenceSeconds int64 = 3600
	// Cadences must fit the scheduler's duration and must not hammer Graph.
	minimumCadenceSeconds = 60
	maximumCadenceSeconds = int64((1<<63 - 1) / (2 * time.Second))
	intuneAuditKey        = "connections.intune"
)

// ConnectionView deliberately has no secret, envelope, or custody coordinate.
// The connection ID is the public version used to reject stale edits.
type ConnectionView struct {
	State            string     `json:"state"`
	ProviderID       *uuid.UUID `json:"providerId"`
	ConnectionID     *uuid.UUID `json:"connectionId"`
	TenantID         *uuid.UUID `json:"tenantId"`
	ClientID         *uuid.UUID `json:"clientId"`
	CadenceSeconds   int64      `json:"cadenceSeconds"`
	LastSuccessfulAt *time.Time `json:"lastSuccessfulAt"`
	FailureClass     *string    `json:"failureClass"`
}

// ConnectionMutation replaces the saved credentials or disconnects the exact
// version that was read. A different tenant gets its own provider identity.
type ConnectionMutation struct {
	ExpectedConnectionID *uuid.UUID `json:"expectedConnectionId"`
	TenantID             uuid.UUID  `json:"tenantId"`
	ClientID             uuid.UUID  `json:"clientId"`
	ClientSecret         string     `json:"clientSecret"`
	CadenceSeconds       int64      `json:"cadenceSeconds"`
	Disconnect           bool       `json:"disconnect"`
}

// SavedConnection is the startup configuration for the read-only Graph job.
type SavedConnection struct {
	ProviderID, ID, TenantID, ClientID uuid.UUID
	Cadence                            time.Duration
}

// LoadConnection reads the saved input to the scheduler. An absent connection
// is different from a failed query.
func (s *Store) LoadConnection(ctx context.Context) (SavedConnection, bool, error) {
	var saved SavedConnection
	var seconds int64
	err := s.db.QueryRow(ctx, `SELECT id, connection_id, tenant_id, client_id, cadence_seconds
FROM external_device_metadata_provider_configurations WHERE connection_id IS NOT NULL`).Scan(&saved.ProviderID, &saved.ID, &saved.TenantID, &saved.ClientID, &seconds)
	if errors.Is(err, pgx.ErrNoRows) {
		return saved, false, nil
	}
	if err != nil || seconds < minimumCadenceSeconds || seconds > maximumCadenceSeconds {
		return SavedConnection{}, false, externaldevicemetadata.ErrUnavailable
	}
	saved.Cadence = time.Duration(seconds) * time.Second
	return saved, true, nil
}

// ConnectionService owns the authorised Settings projection and the writes
// which switch the saved connection without reusing any of its receipts.
type ConnectionService struct {
	pool   *pgxpool.Pool
	cipher endpointsecret.Cipher
	audit  audit.Appender
	loaded uuid.UUID
}

func NewConnectionService(pool *pgxpool.Pool, cipher endpointsecret.Cipher, appender audit.Appender, loaded uuid.UUID) *ConnectionService {
	return &ConnectionService{pool: pool, cipher: cipher, audit: appender, loaded: loaded}
}

// Settings uses the instance secret envelope. A namespaced record identity
// prevents another consumer's ciphertext for the public ID being accepted.
func intuneCredentialRecord(connection uuid.UUID) string {
	return uuid.NewSHA1(connection, []byte("brewmdm/settings/intune")).String()
}

// View verifies the governance grant before returning non-secret state.
func (s *ConnectionService) View(ctx context.Context, session auth.Session) (ConnectionView, error) {
	var view ConnectionView
	err := controlstore.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := controlstore.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.GovernanceRead); err != nil {
			return runtimesettings.ErrForbidden
		}
		view, err = s.view(ctx, tx)
		return err
	})
	return view, err
}

func (s *ConnectionService) view(ctx context.Context, tx pgx.Tx) (ConnectionView, error) {
	store := New(tx)
	saved, exists, err := store.LoadConnection(ctx)
	view := ConnectionView{State: "disconnected", CadenceSeconds: DefaultCadenceSeconds}
	if err != nil || !exists {
		return view, err
	}
	view.ProviderID, view.ConnectionID, view.TenantID, view.ClientID = &saved.ProviderID, &saved.ID, &saved.TenantID, &saved.ClientID
	view.CadenceSeconds = int64(saved.Cadence / time.Second)
	if saved.ID != s.loaded {
		view.State = "restart-required"
		return view, nil
	}
	status, err := store.providerStatus(ctx, saved.ProviderID)
	if err != nil {
		return ConnectionView{}, err
	}
	view.State = string(status.State)
	if status.State == externaldevicemetadata.ProviderNeverConfigured {
		view.State = "awaiting-sync"
	}
	view.LastSuccessfulAt, view.FailureClass = status.LastSuccessfulAt, status.FailureClass
	return view, nil
}

// Update requires administrative authority and fresh browser proof. It audits the
// resulting action in the same transaction. Secret material is never audited.
func (s *ConnectionService) Update(ctx context.Context, session auth.Session, change ConnectionMutation) (ConnectionView, error) {
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return ConnectionView{}, runtimesettings.ErrForbidden
	}
	var nextID uuid.UUID
	var sealed []byte
	if change.Disconnect {
		if change.ExpectedConnectionID == nil || change.TenantID != uuid.Nil || change.ClientID != uuid.Nil || change.ClientSecret != "" || change.CadenceSeconds != 0 {
			return ConnectionView{}, runtimesettings.ErrInvalidValue
		}
	} else {
		if change.TenantID == uuid.Nil || change.ClientID == uuid.Nil || strings.TrimSpace(change.ClientSecret) == "" || change.CadenceSeconds < minimumCadenceSeconds || change.CadenceSeconds > maximumCadenceSeconds {
			return ConnectionView{}, runtimesettings.ErrInvalidValue
		}
		nextID = uuid.New()
		plain := []byte(change.ClientSecret)
		ciphertext, err := s.cipher.Seal(ctx, intuneCredentialRecord(nextID), plain)
		clear(plain)
		if err != nil {
			return ConnectionView{}, externaldevicemetadata.ErrUnavailable
		}
		sealed, err = json.Marshal(ciphertext)
		if err != nil {
			return ConnectionView{}, externaldevicemetadata.ErrUnavailable
		}
	}
	var view ConnectionView
	err = controlstore.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := controlstore.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorAdministrative(ctx, tx, session, now, auth.StepUp); err != nil {
			return runtimesettings.ErrForbidden
		}
		// The active slot is shared by Owners and Admins, including when it is empty.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.intune.settings', 0))`); err != nil {
			return err
		}
		saved, exists, err := New(tx).LoadConnection(ctx)
		if err != nil {
			return err
		}
		if (change.ExpectedConnectionID != nil) != exists || (exists && *change.ExpectedConnectionID != saved.ID) {
			return runtimesettings.ErrConflict
		}
		before, after := `"disconnected"`, `"connected"`
		var revision int64
		if exists {
			before = `"connected"`
		}
		if exists && (change.Disconnect || saved.TenantID != change.TenantID) {
			if err := tx.QueryRow(ctx, `UPDATE external_device_metadata_provider_configurations
SET enabled = false, current_snapshot_id = NULL, connection_id = NULL, cadence_seconds = NULL,
    sealed_credential = NULL, revision = revision + 1, updated_at = $2
WHERE id = $1 RETURNING revision`, saved.ProviderID, now).Scan(&revision); err != nil {
				return err
			}
		}
		switch {
		case change.Disconnect:
			after = `"disconnected"`
		case exists && saved.TenantID == change.TenantID:
			after = `"credentials-rotated"`
		case exists:
			after = `"tenant-replaced"`
		}
		if !change.Disconnect {
			// By tenant, not by the previous active row. Existing bindings survive
			// a reconnect to this same tenant and cannot cross tenant boundaries.
			if err := tx.QueryRow(ctx, `INSERT INTO external_device_metadata_provider_configurations
    (id, provider_kind, tenant_id, client_id, secret_reference, secret_version, enabled, revision,
     created_at, updated_at, connection_id, cadence_seconds, sealed_credential)
VALUES ($1, 'microsoft_intune_graph', $2, $3, 'settings:intune', 1, true, 1, $4, $4, $5, $6, $7)
ON CONFLICT (provider_kind, tenant_id) DO UPDATE SET client_id = EXCLUDED.client_id, enabled = true,
    revision = external_device_metadata_provider_configurations.revision + 1,
    current_snapshot_id = NULL, updated_at = EXCLUDED.updated_at, connection_id = EXCLUDED.connection_id,
    cadence_seconds = EXCLUDED.cadence_seconds, sealed_credential = EXCLUDED.sealed_credential
RETURNING revision`, uuid.New(), change.TenantID, change.ClientID, now, nextID, change.CadenceSeconds, sealed).Scan(&revision); err != nil {
				return err
			}
		}
		fact := audit.RuntimeSettingChangeFact{
			Actor: actor, Session: sessionID, Key: intuneAuditKey, Before: json.RawMessage(before), After: json.RawMessage(after), Revision: revision, At: now,
		}
		record := audit.NewRuntimeSettingChanged
		if session.AgentGrant != nil {
			// An agent's settings change is recorded without its values.
			fact.Before, fact.After, record = nil, nil, audit.NewAgentRuntimeSettingChanged
		}
		entry, err := record(fact)
		if err != nil {
			return err
		}
		if err := s.audit.Append(ctx, tx, entry); err != nil {
			return err
		}
		view, err = s.view(ctx, tx)
		return err
	})
	return view, err
}

// Resolve opens the exact credential saved for this worker. It cannot hand
// credentials to a worker whose connection has since been replaced.
func (s *ConnectionService) Resolve(ctx context.Context, reference string, version int64) (string, error) {
	if s.loaded == uuid.Nil || reference != s.loaded.String() || version != 1 {
		return "", externaldevicemetadata.ErrConnectionMaterialUnavailable
	}
	var ciphertext []byte
	if err := s.pool.QueryRow(ctx, `SELECT sealed_credential FROM external_device_metadata_provider_configurations
WHERE connection_id = $1`, s.loaded).Scan(&ciphertext); err != nil {
		return "", externaldevicemetadata.ErrConnectionMaterialUnavailable
	}
	var envelope endpointsecret.SealedValue
	if err := json.Unmarshal(ciphertext, &envelope); err != nil {
		return "", externaldevicemetadata.ErrConnectionMaterialUnavailable
	}
	plain, err := s.cipher.Open(ctx, intuneCredentialRecord(s.loaded), envelope)
	if err != nil {
		return "", externaldevicemetadata.ErrConnectionMaterialUnavailable
	}
	defer clear(plain)
	return string(plain), nil
}
