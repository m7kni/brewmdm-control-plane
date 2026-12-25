package catalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cataloguedb"
)

var (
	ErrDeviceUnauthorized = errors.New("catalogue device authority is unavailable")
	ErrDeviceRetriable    = errors.New("catalogue device authority operation must retry")
	ErrPolicyDenied       = errors.New("catalogue package is not permitted by active policy")
	ErrQuotaExceeded      = errors.New("catalogue quota is exhausted")
)

// AgentFailureReason is a closed diagnostic stage. It is safe to record in
// request logs because it contains neither database errors nor catalogue data.
type AgentFailureReason string

const (
	AgentFailurePolicyLoad    AgentFailureReason = "catalogue-policy-load-unavailable"
	AgentFailureInventoryLoad AgentFailureReason = "catalogue-inventory-load-unavailable"
	AgentFailureProjection    AgentFailureReason = "catalogue-projection-unavailable"
	AgentFailureRequestsLoad  AgentFailureReason = "catalogue-requests-load-unavailable"
	AgentFailureTransaction   AgentFailureReason = "catalogue-transaction-unavailable"
)

type agentUnavailableError struct{ reason AgentFailureReason }

func (value agentUnavailableError) Error() string { return ErrUnavailable.Error() }
func (value agentUnavailableError) Unwrap() error { return ErrUnavailable }

// AgentFailureReasonOf returns only the closed diagnostic stage and never the
// underlying database, projection, inventory, or request error.
func AgentFailureReasonOf(err error) (AgentFailureReason, bool) {
	var value agentUnavailableError
	if !errors.As(err, &value) || !validAgentFailureReason(value.reason) {
		return "", false
	}
	return value.reason, true
}

// AgentUnavailable constructs a closed failure for adapters and tests without
// accepting or retaining an underlying error string.
func AgentUnavailable(reason AgentFailureReason) error {
	if !validAgentFailureReason(reason) {
		return ErrUnavailable
	}
	return agentUnavailableError{reason: reason}
}

func validAgentFailureReason(reason AgentFailureReason) bool {
	switch reason {
	case AgentFailurePolicyLoad, AgentFailureInventoryLoad, AgentFailureProjection, AgentFailureRequestsLoad, AgentFailureTransaction:
		return true
	default:
		return false
	}
}

func agentStageFailure(err error, reason AgentFailureReason) error {
	if err == nil || !errors.Is(err, ErrUnavailable) || !validAgentFailureReason(reason) {
		return err
	}
	return agentUnavailableError{reason: reason}
}

// AgentLocalUser is asserted by the daemon from the XPC caller's audit token.
// It is not platform-user authority and never carries a caller-selected device.
type AgentLocalUser struct {
	UID            uint64
	AuditSessionID int64
}

type AgentPackage struct {
	Kind     string
	Identity string
}

type AgentCatalogue struct {
	Entries  []Entry
	Requests []Request
}

type AgentSelfInstallInput struct {
	Package            AgentPackage
	LocalUser          AgentLocalUser
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}

// DeviceSelfInstallCreateInput is deliberately incapable of carrying device,
// user, role, or platform authority. The command adapter must resolve and
// revalidate the device from SessionTokenDigest in its own transaction.
type DeviceSelfInstallCreateInput struct {
	SessionTokenDigest endpoint.SessionTokenDigest
	Package            AgentPackage
	LocalUser          AgentLocalUser
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}

type DeviceSelfInstallCreateResult struct {
	OperationID string
}

// DeviceSelfInstallCreator is the one execution-producing seam. Its adapter
// must atomically revalidate device-session authority, active policy and both
// operation quotas before inserting a normal command-pipeline operation.
type DeviceSelfInstallCreator interface {
	CreateDeviceSelfInstall(context.Context, DeviceSelfInstallCreateInput) (DeviceSelfInstallCreateResult, error)
}

type AgentCatalogueStore interface {
	Catalogue(context.Context, endpoint.SessionTokenDigest, AgentLocalUser) (AgentCatalogue, error)
	PreflightSelfInstall(context.Context, endpoint.SessionTokenDigest, AgentPackage) error
	CreateRequest(context.Context, endpoint.SessionTokenDigest, AgentRequestInput) (Request, error)
}

type CatalogueRequestAdmission interface {
	AdmitCatalogueRequest(context.Context, pgx.Tx, string, uint64) error
}

// PostgresAgentStore owns the read/request side of the device catalogue. It
// cannot create an operation; only DeviceSelfInstallCreator has that ability.
type PostgresAgentStore struct {
	pool      *pgxpool.Pool
	admission CatalogueRequestAdmission
}

func NewPostgresAgentStore(pool *pgxpool.Pool, admission CatalogueRequestAdmission) (*PostgresAgentStore, error) {
	if pool == nil || admission == nil {
		return nil, ErrUnavailable
	}
	return &PostgresAgentStore{pool: pool, admission: admission}, nil
}

func NewPostgresAgentService(pool *pgxpool.Pool, admission CatalogueRequestAdmission, creator DeviceSelfInstallCreator) (*AgentService, error) {
	postgres, err := NewPostgresAgentStore(pool, admission)
	if err != nil {
		return nil, err
	}
	return NewAgentService(postgres, creator)
}

type AgentRequestInput struct {
	Package            AgentPackage
	LocalUser          AgentLocalUser
	Justification      string
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}

type AgentService struct {
	store   AgentCatalogueStore
	creator DeviceSelfInstallCreator
}

func NewAgentService(store AgentCatalogueStore, creator DeviceSelfInstallCreator) (*AgentService, error) {
	if store == nil || creator == nil {
		return nil, ErrUnavailable
	}
	return &AgentService{store: store, creator: creator}, nil
}

func (service *AgentService) Catalogue(ctx context.Context, token endpoint.SessionTokenDigest, localUser AgentLocalUser) (AgentCatalogue, error) {
	if service == nil || service.store == nil || ctx == nil || len(token) == 0 || !validAgentLocalUser(localUser) {
		return AgentCatalogue{}, ErrInvalidRequest
	}
	return service.store.Catalogue(ctx, token, localUser)
}

func (service *AgentService) SelfInstall(ctx context.Context, token endpoint.SessionTokenDigest, input AgentSelfInstallInput) (DeviceSelfInstallCreateResult, error) {
	if service == nil || service.store == nil || service.creator == nil || ctx == nil || len(token) == 0 || !validAgentLocalUser(input.LocalUser) || len(input.IdempotencyDigest) != 32 || len(input.RequestFingerprint) != 32 || !validAgentPackage(input.Package) {
		return DeviceSelfInstallCreateResult{}, ErrInvalidRequest
	}
	if input.Package.Kind != string(catalogueprotocol.CataloguePackageKindV1Formula) {
		return DeviceSelfInstallCreateResult{}, ErrPolicyDenied
	}
	if err := service.store.PreflightSelfInstall(ctx, token, input.Package); err != nil {
		return DeviceSelfInstallCreateResult{}, err
	}
	return service.creator.CreateDeviceSelfInstall(ctx, DeviceSelfInstallCreateInput{
		SessionTokenDigest: token,
		Package:            input.Package,
		LocalUser:          input.LocalUser,
		IdempotencyDigest:  input.IdempotencyDigest,
		RequestFingerprint: input.RequestFingerprint,
	})
}

func validAgentLocalUser(value AgentLocalUser) bool {
	return value.UID >= catalogueprotocol.CatalogueV1LocalUserUIDMinimum && value.UID <= catalogueprotocol.CatalogueV1LocalUserUIDMaximum &&
		value.AuditSessionID >= int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMinimum) && value.AuditSessionID <= int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMaximum)
}

func validAgentPackage(value AgentPackage) bool {
	reason := CaskSelfInstallUnavailableReason
	entry := catalogueprotocol.CatalogueEntryV1{
		SchemaID: catalogueprotocol.CatalogueEntryV1SchemaID, ProtocolVersion: uint8(catalogueprotocol.CatalogueV1FormatVersion),
		Kind: catalogueprotocol.CataloguePackageKindV1(value.Kind), Identity: value.Identity, DisplayName: "package",
		SelfInstallable: value.Kind == string(catalogueprotocol.CataloguePackageKindV1Formula),
	}
	if !entry.SelfInstallable {
		entry.SelfInstallUnavailableReason = &reason
	}
	return catalogueprotocol.ValidCatalogueEntryV1(entry)
}

func (service *AgentService) CreateRequest(ctx context.Context, token endpoint.SessionTokenDigest, input AgentRequestInput) (Request, error) {
	if service == nil || service.store == nil || ctx == nil || len(token) == 0 || !validAgentLocalUser(input.LocalUser) || !validAgentPackage(input.Package) ||
		!utf8.ValidString(input.Justification) || input.Justification == "" || uint64(len(input.Justification)) > catalogueprotocol.CatalogueV1JustificationUTF8BytesMaximum ||
		len(input.IdempotencyDigest) != sha256.Size || len(input.RequestFingerprint) != sha256.Size {
		return Request{}, ErrInvalidRequest
	}
	return service.store.CreateRequest(ctx, token, input)
}

func (service *PostgresAgentStore) Catalogue(ctx context.Context, token endpoint.SessionTokenDigest, localUser AgentLocalUser) (AgentCatalogue, error) {
	if service == nil || service.pool == nil || ctx == nil || len(token) == 0 || !validAgentLocalUser(localUser) {
		return AgentCatalogue{}, ErrInvalidRequest
	}
	result := AgentCatalogue{Entries: []Entry{}, Requests: []Request{}}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		session, err := resolveAgentSession(ctx, tx, token)
		if err != nil {
			return err
		}
		policy, err := loadActiveCataloguePolicy(ctx, tx, session.DeviceID)
		if err != nil {
			return agentStageFailure(err, AgentFailurePolicyLoad)
		}
		metadata, installed, err := loadCurrentCatalogueInventory(ctx, tx, session.DeviceID)
		if err != nil {
			return agentStageFailure(err, AgentFailureInventoryLoad)
		}
		result.Entries, err = (ProjectionService{}).Project(policy, metadata, installed)
		if err != nil {
			return agentUnavailableError{reason: AgentFailureProjection}
		}
		if uint64(len(result.Entries)) > catalogueprotocol.CatalogueV1PageSizeMaximum {
			result.Entries = result.Entries[:catalogueprotocol.CatalogueV1PageSizeMaximum]
		}
		if err := loadPresentations(ctx, tx, result.Entries); err != nil {
			return agentStageFailure(err, AgentFailureInventoryLoad)
		}
		result.Requests, err = loadScopedCatalogueRequests(ctx, tx, session.DeviceID, localUser)
		if err != nil {
			return agentStageFailure(err, AgentFailureRequestsLoad)
		}
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, session.DeviceID); err != nil {
			return agentUnavailableError{reason: AgentFailureTransaction}
		}
		return nil
	})
	if err != nil {
		classified := classifyAgentStoreError(err)
		if _, ok := AgentFailureReasonOf(classified); !ok && errors.Is(classified, ErrUnavailable) {
			classified = agentUnavailableError{reason: AgentFailureTransaction}
		}
		return AgentCatalogue{}, classified
	}
	return result, nil
}

func (service *PostgresAgentStore) PreflightSelfInstall(ctx context.Context, token endpoint.SessionTokenDigest, target AgentPackage) error {
	if service == nil || service.pool == nil || ctx == nil || len(token) == 0 || target.Kind != string(catalogueprotocol.CataloguePackageKindV1Formula) || !validAgentPackage(target) {
		return ErrInvalidRequest
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		session, err := resolveAgentSession(ctx, tx, token)
		if err != nil {
			return err
		}
		policy, err := loadActiveCataloguePolicy(ctx, tx, session.DeviceID)
		if err != nil {
			return err
		}
		if !permitted(policy, target.Kind, policyname.Package(target.Identity)) {
			return ErrPolicyDenied
		}
		// The command store checks the device quota under lock after
		// looking up the receipt. A replay needs no additional slot.
		return nil
	})
	return classifyAgentStoreError(err)
}

func (service *PostgresAgentStore) CreateRequest(ctx context.Context, token endpoint.SessionTokenDigest, input AgentRequestInput) (Request, error) {
	if service == nil || service.pool == nil || service.admission == nil || ctx == nil || len(token) == 0 || !validAgentLocalUser(input.LocalUser) ||
		!validAgentPackage(input.Package) || !utf8.ValidString(input.Justification) || input.Justification == "" || uint64(len(input.Justification)) > catalogueprotocol.CatalogueV1JustificationUTF8BytesMaximum ||
		len(input.IdempotencyDigest) != sha256.Size || len(input.RequestFingerprint) != sha256.Size {
		return Request{}, ErrInvalidRequest
	}
	var result Request
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		session, err := resolveAgentSession(ctx, tx, token)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
			return ErrUnavailable
		}
		queries := cataloguedb.New(tx)
		receipt, err := queries.GetCatalogueRequestMutationReceipt(ctx, input.IdempotencyDigest)
		if err == nil {
			if !bytes.Equal(receipt.RequestFingerprint, input.RequestFingerprint) || receipt.Action != "create" || receipt.ActorUserID.Valid {
				return ErrConflict
			}
			stored, err := queries.LockCatalogueRequest(ctx, receipt.RequestID)
			if err != nil {
				return ErrUnavailable
			}
			result, err = requestFromRow(stored)
			if err != nil || !agentRequestCreatorMatches(result.Creator, session.DeviceID, input.LocalUser) {
				return ErrConflict
			}
			if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, session.DeviceID); err != nil {
				return ErrUnavailable
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		policy, err := loadActiveCataloguePolicy(ctx, tx, session.DeviceID)
		if err != nil {
			return err
		}
		if permitted(policy, input.Package.Kind, input.Package.Identity) {
			return ErrConflict
		}
		if err := service.admission.AdmitCatalogueRequest(ctx, tx, session.DeviceID, input.LocalUser.UID); err != nil {
			if errors.Is(err, quota.ErrExhausted) {
				return ErrQuotaExceeded
			}
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		deviceID := session.DeviceID
		uid, auditSessionID := input.LocalUser.UID, input.LocalUser.AuditSessionID
		result, err = (RequestService{}).NewPending(uuid.NewString(), input.Package.Kind, input.Package.Identity, Creator{
			Kind: "device-self-service", DeviceID: &deviceID, LocalUID: &uid, AuditSessionID: &auditSessionID,
		}, input.Justification, now)
		if err != nil {
			return err
		}
		if err := queries.InsertCatalogueRequest(ctx, insertRequestParams(result)); err != nil {
			return ErrUnavailable
		}
		if err := queries.InsertCatalogueRequestMutationReceipt(ctx, cataloguedb.InsertCatalogueRequestMutationReceiptParams{
			IdempotencyDigest: input.IdempotencyDigest, RequestFingerprint: input.RequestFingerprint,
			RequestID: pgUUIDText(result.ID), Action: "create", RecordedAt: pgTimestamp(now),
		}); err != nil {
			return ErrUnavailable
		}
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, session.DeviceID); err != nil {
			return ErrUnavailable
		}
		if err := notification.RecordSubjectInTx(ctx, tx, notification.CatalogueRequestAwaitingApproval, result.ID, &notification.Ref{Kind: notification.SubjectDevice, ID: deviceID}, nil); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Request{}, classifyAgentStoreError(err)
	}
	return result, nil
}

// resolveAgentSession takes policy_state before it locks the endpoint, device
// key and session, as the policy fetch and device self-service do. Locking the
// device rows first and policy_state later (in loadActiveCataloguePolicy)
// deadlocks with a fetch for the same device (#1417).
func resolveAgentSession(ctx context.Context, tx pgx.Tx, token endpoint.SessionTokenDigest) (device.Session, error) {
	if err := policyservice.EnterPolicyStateWrite(ctx, tx); err != nil {
		return device.Session{}, err
	}
	var policySingleton bool
	if err := tx.QueryRow(ctx, `SELECT singleton FROM policy_state WHERE singleton FOR UPDATE`).Scan(&policySingleton); err != nil {
		return device.Session{}, err
	}
	if !policySingleton {
		return device.Session{}, ErrUnavailable
	}
	session, err := device.ResolveActiveSession(ctx, tx, token)
	if errors.Is(err, device.ErrSessionRetriable) {
		return device.Session{}, ErrDeviceRetriable
	}
	if err != nil || !canonicalID(session.DeviceID) {
		return device.Session{}, ErrDeviceUnauthorized
	}
	return session, nil
}

func loadActiveCataloguePolicy(ctx context.Context, tx pgx.Tx, deviceID string) (protocol.EffectivePolicyPayloadV2, error) {
	parsedDeviceID, err := canonicalid.Read(deviceID)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	selected, err := policyservice.LockSelectedCoordinates(ctx, tx, parsedDeviceID)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, ErrPolicyDenied
	}
	var canonical, expectedDigest []byte
	err = tx.QueryRow(ctx, `SELECT baseline.canonical_payload, baseline.canonical_payload_digest
		FROM policy_baselines AS baseline
		WHERE baseline.revision = $2
		  AND EXISTS (
		      SELECT 1 FROM policy_effective_bundles AS effective
		      WHERE effective.device_id = $1
		        AND effective.baseline_revision = $2
		        AND effective.signing_epoch = $3
		  )`, deviceID, selected.BaselineRevision, selected.SigningEpoch).Scan(&canonical, &expectedDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return protocol.EffectivePolicyPayloadV2{}, ErrPolicyDenied
	}
	if err != nil || len(canonical) == 0 || len(expectedDigest) != sha256.Size {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	var policy protocol.EffectivePolicyPayloadV2
	if json.Unmarshal(canonical, &policy) != nil {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	rebuilt, err := protocol.CanonicalizeEffectivePolicyPayloadV2(policy)
	digest := sha256.Sum256(rebuilt)
	if err != nil || !bytes.Equal(canonical, rebuilt) || !bytes.Equal(expectedDigest, digest[:]) {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	policy, _ = policyname.Stored(policy)
	return policy, nil
}

func loadCurrentCatalogueInventory(ctx context.Context, tx pgx.Tx, deviceID string) ([]Metadata, map[string]bool, error) {
	var rawMetadata []byte
	err := tx.QueryRow(ctx, `SELECT catalogue_metadata
		FROM device_homebrew_inventory_heads
		WHERE device_id = $1`, deviceID).Scan(&rawMetadata)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrUnavailable
	}
	if err != nil || len(rawMetadata) == 0 || uint64(len(rawMetadata)) > protocol.HomebrewInventorySnapshotV2IngressBytes {
		return nil, nil, ErrUnavailable
	}
	var accepted []protocol.HomebrewInventoryCatalogueMetadataEntryV2
	if json.Unmarshal(rawMetadata, &accepted) != nil {
		return nil, nil, ErrUnavailable
	}
	metadata := make([]Metadata, 0, len(accepted))
	for _, entry := range accepted {
		if !validAcceptedCatalogueMetadata(entry) {
			return nil, nil, ErrUnavailable
		}
		metadata = append(metadata, Metadata{
			Kind: string(entry.Kind), Identity: entry.Identity, DisplayName: entry.DisplayName,
			Description: entry.Description, Homepage: entry.Homepage, AvailableVersion: entry.AvailableVersion,
		})
	}
	rows, err := tx.Query(ctx, `SELECT kind, tap_key, token
		FROM device_homebrew_inventory_current_packages
		WHERE device_id = $1
		ORDER BY kind, tap_key, token`, deviceID)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	defer rows.Close()
	installed := make(map[string]bool)
	for rows.Next() {
		var kind, tap, token string
		if rows.Scan(&kind, &tap, &token) != nil || (kind != "formula" && kind != "cask") || token == "" {
			return nil, nil, ErrUnavailable
		}
		identity := tap + "/" + token
		if tap == "" {
			if kind == "cask" {
				identity = "homebrew/cask/" + token
			} else {
				identity = "homebrew/core/" + token
			}
		}
		installed[kind+"\x00"+identity] = true
	}
	if rows.Err() != nil {
		return nil, nil, ErrUnavailable
	}
	return metadata, installed, nil
}

func validAcceptedCatalogueMetadata(value protocol.HomebrewInventoryCatalogueMetadataEntryV2) bool {
	reason := CaskSelfInstallUnavailableReason
	entry := catalogueprotocol.CatalogueEntryV1{
		SchemaID: catalogueprotocol.CatalogueEntryV1SchemaID, ProtocolVersion: uint8(catalogueprotocol.CatalogueV1FormatVersion),
		Kind: catalogueprotocol.CataloguePackageKindV1(value.Kind), Identity: value.Identity, DisplayName: value.DisplayName,
		Description: value.Description, Homepage: value.Homepage, AvailableVersion: value.AvailableVersion,
		SelfInstallable: value.Kind == protocol.HomebrewInventoryPackageKindV1Formula,
	}
	if !entry.SelfInstallable {
		entry.SelfInstallUnavailableReason = &reason
	}
	return catalogueprotocol.ValidCatalogueEntryV1(entry)
}

func loadScopedCatalogueRequests(ctx context.Context, tx pgx.Tx, deviceID string, localUser AgentLocalUser) ([]Request, error) {
	if !validAgentLocalUser(localUser) || catalogueprotocol.CatalogueV1LocalUserUIDMaximum > math.MaxInt64 || catalogueprotocol.CatalogueV1PageSizeMaximum == 0 || catalogueprotocol.CatalogueV1PageSizeMaximum > math.MaxInt32 {
		return nil, ErrUnavailable
	}
	localUID := int64(localUser.UID) // #nosec G115 -- the generated maximum is checked against MaxInt64 above.
	rows, err := tx.Query(ctx, `SELECT id, package_kind, package_identity, creator_kind, creator_user_id,
		creator_device_id, requester_local_uid, requester_audit_session_id,
		justification, state, created_at, state_changed_at, state_changed_by_user_id,
		rejection_reason, proposed_policy_revision_id
		FROM catalogue_requests
		WHERE creator_kind = 'device-self-service'
		  AND creator_device_id = $1
		  AND requester_local_uid = $2
		  AND requester_audit_session_id = $3
		ORDER BY created_at DESC, id DESC
		LIMIT $4`, deviceID, localUID, localUser.AuditSessionID, int32(catalogueprotocol.CatalogueV1PageSizeMaximum))
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	requests := []Request{}
	for rows.Next() {
		var row cataloguedb.CatalogueRequest
		if err := rows.Scan(&row.ID, &row.PackageKind, &row.PackageIdentity, &row.CreatorKind, &row.CreatorUserID,
			&row.CreatorDeviceID, &row.RequesterLocalUid, &row.RequesterAuditSessionID, &row.Justification, &row.State,
			&row.CreatedAt, &row.StateChangedAt, &row.StateChangedByUserID, &row.RejectionReason, &row.ProposedPolicyRevisionID); err != nil {
			return nil, ErrUnavailable
		}
		request, err := requestFromRow(row)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return requests, nil
}

func agentRequestCreatorMatches(creator Creator, deviceID string, localUser AgentLocalUser) bool {
	return creator.Kind == "device-self-service" && creator.DeviceID != nil && *creator.DeviceID == deviceID &&
		creator.LocalUID != nil && *creator.LocalUID == localUser.UID && creator.AuditSessionID != nil && *creator.AuditSessionID == localUser.AuditSessionID
}

func classifyAgentStoreError(err error) error {
	if err == nil || errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrDeviceUnauthorized) || errors.Is(err, ErrDeviceRetriable) || errors.Is(err, ErrPolicyDenied) ||
		errors.Is(err, ErrQuotaExceeded) || errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) {
		return err
	}
	if errors.Is(err, device.ErrSessionRetriable) {
		return ErrDeviceRetriable
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && (postgresError.Code == "40001" || postgresError.Code == "40P01") {
		return ErrDeviceRetriable
	}
	return ErrUnavailable
}
