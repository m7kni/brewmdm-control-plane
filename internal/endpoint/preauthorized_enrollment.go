package endpoint

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
)

const (
	PreauthorizedEnrollmentPlatform                       = "macos"
	PreauthorizedEnrollmentDeviceCustody                  = "system-keychain-root-helper/v1"
	preauthorizedEnrollmentLookupDomain                   = "brewmdm.pre-authorisation.lookup.v1"
	PreauthorizedEnrollmentMaximumCount                   = 500
	PreauthorizedEnrollmentDefaultLimit                   = 100
	PreauthorizedEnrollmentMaximumLifetime                = 24 * time.Hour
	preauthorizedEnrollmentMaximumLookupKeyVersion uint16 = 1<<15 - 1
	// A reusable enrolment token admits up to this many device keys. Both
	// reusable bounds come from the pinned device-authentication limits.
	PreauthorizedEnrollmentMaximumReusableUses     = int(deviceauthv2.DeviceAuthenticationV2MaximumReusableEnrollmentTokenUses)
	PreauthorizedEnrollmentMaximumReusableLifetime = time.Duration(deviceauthv2.DeviceAuthenticationV2ReusableEnrollmentTokenLifetimeSeconds) * time.Second
)

// PreauthorizedEnrollmentLifetimeLimit is the longest lifetime an
// authorisation with this many uses may have: one day for a one-use
// authorisation, the reusable limit otherwise.
func PreauthorizedEnrollmentLifetimeLimit(maximumUses int) time.Duration {
	if maximumUses > 1 {
		return PreauthorizedEnrollmentMaximumReusableLifetime
	}
	return PreauthorizedEnrollmentMaximumLifetime
}

var (
	ErrPreauthorizedEnrollmentInvalid     = errors.New("preauthorized enrollment request is invalid")
	ErrPreauthorizedEnrollmentForbidden   = errors.New("preauthorized enrollment authority is forbidden")
	ErrPreauthorizedEnrollmentNotFound    = errors.New("preauthorized enrollment authorization is not found")
	ErrPreauthorizedEnrollmentConflict    = errors.New("preauthorized enrollment authorization is in a terminal state")
	ErrPreauthorizedEnrollmentUnavailable = errors.New("preauthorized enrollment service is unavailable")
)

type PreauthorizedEnrollmentMintRequest struct {
	Count                 int
	EndpointUpdateVariant string
	Placement             *string
	TargetGroupID         string
	ExpiresAt             time.Time
	// MaximumUses is how many devices each authorisation may enrol. Zero
	// means one: the original one-use authorisation.
	MaximumUses int
	// Platform is the one platform whose devices may use the authorisations.
	// Empty means macOS.
	Platform string
}

func (request PreauthorizedEnrollmentMintRequest) platform() string {
	if request.Platform == "" {
		return PreauthorizedEnrollmentPlatform
	}
	return request.Platform
}

func (request PreauthorizedEnrollmentMintRequest) maximumUses() int {
	if request.MaximumUses == 0 {
		return 1
	}
	return request.MaximumUses
}

type PreauthorizedEnrollmentListRequest struct {
	Limit                int
	AfterAuthorizationID string
	State                string
	TargetGroupID        string
}

type PreauthorizedEnrollmentAuthorization struct {
	ID                        string
	InstanceID                string // Populated only for the Owner mint result.
	MintBatchID               string
	Platform                  string
	DeviceIdentityCustody     string
	EndpointUpdateVariant     string
	Placement                 *string
	TargetGroupID             string
	TargetGroupName           string
	BatchSize                 int64
	ExpiresAt                 time.Time
	Generation                int64
	MaximumUses               int16
	UseCount                  int16
	State                     string
	BoundDeviceKeyFingerprint []byte
	BoundAt                   *time.Time
	ReservedAt                *time.Time
	ConsumedAt                *time.Time
	RevokedAt                 *time.Time
	ExpiredAt                 *time.Time
	CreatedAt                 time.Time
	Capability                string
}

type PreauthorizedEnrollmentMintResult struct {
	Authorizations []PreauthorizedEnrollmentAuthorization
}

type PreauthorizedEnrollmentListResult struct {
	Items               []PreauthorizedEnrollmentAuthorization
	NextAuthorizationID string
	Total               int64
}

type PreauthorizedEnrollmentRevokeResult struct {
	ID             string
	State          string
	Generation     int64
	RevokedAt      time.Time
	UseCount       int16
	AlreadyRevoked bool
}

// PreauthorizedEnrollmentService owns the Owner mint/list/revoke aggregate.
// The raw capability exists only in the local mint result and is never passed
// to SQL or audit persistence.
type PreauthorizedEnrollmentService struct {
	pool          *pgxpool.Pool
	appender      audit.Appender
	lookupVersion uint16
	lookupKey     []byte
	random        io.Reader
}

func NewPreauthorizedEnrollmentService(pool *pgxpool.Pool, appender audit.Appender, lookupVersion uint16, lookupKey []byte) (*PreauthorizedEnrollmentService, error) {
	if pool == nil || appender == nil || lookupVersion == 0 || lookupVersion > preauthorizedEnrollmentMaximumLookupKeyVersion || len(lookupKey) != sha256.Size {
		return nil, ErrPreauthorizedEnrollmentUnavailable
	}
	return &PreauthorizedEnrollmentService{
		pool: pool, appender: appender, lookupVersion: lookupVersion,
		lookupKey: append([]byte(nil), lookupKey...), random: rand.Reader,
	}, nil
}

// NewPreauthorizedEnrollmentServiceWithRandom is used by focused tests to
// exercise the atomic failure path with a bounded deterministic reader.
func NewPreauthorizedEnrollmentServiceWithRandom(pool *pgxpool.Pool, appender audit.Appender, lookupVersion uint16, lookupKey []byte, random io.Reader) (*PreauthorizedEnrollmentService, error) {
	service, err := NewPreauthorizedEnrollmentService(pool, appender, lookupVersion, lookupKey)
	if err != nil || random == nil {
		if err != nil {
			return nil, err
		}
		return nil, ErrPreauthorizedEnrollmentUnavailable
	}
	service.random = random
	return service, nil
}

// PreauthorizedEnrollmentLookupMAC returns the versioned, domain-separated
// HMAC stored for one raw 32-byte capability. The result is always 32 bytes.
func PreauthorizedEnrollmentLookupMAC(key []byte, version uint16, capability []byte) []byte {
	if len(key) == 0 || version == 0 || len(capability) != sha256.Size {
		return nil
	}
	hasher := hmac.New(sha256.New, key)
	_, _ = hasher.Write([]byte(preauthorizedEnrollmentLookupDomain))
	_, _ = hasher.Write([]byte{0})
	var versionBytes [2]byte
	binary.BigEndian.PutUint16(versionBytes[:], version)
	_, _ = hasher.Write(versionBytes[:])
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(capability)
	return hasher.Sum(nil)
}

func (service *PreauthorizedEnrollmentService) Mint(ctx context.Context, session auth.Session, request PreauthorizedEnrollmentMintRequest) (PreauthorizedEnrollmentMintResult, error) {
	if service == nil || service.pool == nil || service.appender == nil || service.random == nil || !validPreauthorizedEnrollmentMintRequest(request) {
		return PreauthorizedEnrollmentMintResult{}, ErrPreauthorizedEnrollmentInvalid
	}
	if session.AgentGrant != nil {
		return service.mintAsAgent(ctx, session, request)
	}
	var result PreauthorizedEnrollmentMintResult
	var refusal audit.Entry
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentPreauthorizationMint)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		userID, sessionID, now, err := service.requireOwner(ctx, tx, session)
		if err != nil {
			if errors.Is(err, ErrPreauthorizedEnrollmentForbidden) {
				refusal = preauthorizedMintAuthorityRefusal(session, now)
			}
			return err
		}
		lifetimeLimit := PreauthorizedEnrollmentLifetimeLimit(request.maximumUses())
		if !request.ExpiresAt.After(now) || request.ExpiresAt.Sub(now) > lifetimeLimit {
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalExpiryRefused, now)
			return ErrPreauthorizedEnrollmentInvalid
		}
		groupID, err := parsePreauthorizedUUID(request.TargetGroupID)
		if err != nil {
			return ErrPreauthorizedEnrollmentInvalid
		}
		var lockedGroup pgtype.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE id = $1 FOR UPDATE`, pgUUID(groupID)).Scan(&lockedGroup); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalTargetGroupNotFound, now)
				return ErrPreauthorizedEnrollmentNotFound
			}
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalTargetGroupUnavailable, now)
			return fmt.Errorf("%w: lock target group: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		var instanceID pgtype.UUID
		if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil || !instanceID.Valid {
			return fmt.Errorf("%w: read instance identity: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		now, err = auth.RequireRoutineEnrollmentSessionCapability(ctx, tx, userID, sessionID, authz.ApproveDeviceEnrollment)
		if err != nil {
			return ErrPreauthorizedEnrollmentForbidden
		}
		if !request.ExpiresAt.After(now) || request.ExpiresAt.Sub(now) > lifetimeLimit {
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalExpiryRefused, now)
			return ErrPreauthorizedEnrollmentInvalid
		}
		batchID, err := uuid.NewRandom()
		if err != nil {
			return ErrPreauthorizedEnrollmentUnavailable
		}
		result.Authorizations = make([]PreauthorizedEnrollmentAuthorization, 0, request.Count)
		for index := 0; index < request.Count; index++ {
			rawCapability := make([]byte, sha256.Size)
			if _, err := io.ReadFull(service.random, rawCapability); err != nil {
				clear(rawCapability)
				return fmt.Errorf("%w: generate capability: %w", ErrPreauthorizedEnrollmentUnavailable, err)
			}
			lookupMAC := PreauthorizedEnrollmentLookupMAC(service.lookupKey, service.lookupVersion, rawCapability)
			capability := base64.RawURLEncoding.EncodeToString(rawCapability)
			if len(capability) != 43 {
				clear(rawCapability)
				clear(lookupMAC)
				return fmt.Errorf("%w: capability encoding length", ErrPreauthorizedEnrollmentUnavailable)
			}
			id, err := uuid.NewRandom()
			if err != nil {
				return fmt.Errorf("%w: generate authorization id: %w", ErrPreauthorizedEnrollmentUnavailable, err)
			}
			row, err := endpointdb.New(tx).InsertPreauthorizedEnrollmentAuthorization(ctx, endpointdb.InsertPreauthorizedEnrollmentAuthorizationParams{
				ID: pgUUID(id), MintBatchID: pgUUID(batchID), InstanceID: instanceID,
				LookupKeyVersion: int16(service.lookupVersion), LookupMac: lookupMAC, //nolint:gosec // constructor bounds the version to PostgreSQL smallint.
				MintedByUserID: pgUUID(userID), MintedBySessionID: pgUUID(sessionID),
				Platform: request.platform(), DeviceIdentityCustody: EnrollmentCustodyFor(request.platform()),
				EndpointUpdateVariant: request.EndpointUpdateVariant, Placement: pgNullableText(request.Placement),
				TargetGroupID: pgUUID(groupID), ExpiresAt: pgTime(request.ExpiresAt),
				MaximumUses: int16(request.maximumUses()), CreatedAt: pgTime(now), //nolint:gosec // validation bounds uses to the protocol limit, below MaxInt16.
			})
			clear(rawCapability)
			clear(lookupMAC)
			if err != nil {
				return fmt.Errorf("%w: insert minted authorization: %w", ErrPreauthorizedEnrollmentUnavailable, err)
			}
			projected := preauthorizedEnrollmentProjection(row)
			projected.Capability = capability
			result.Authorizations = append(result.Authorizations, projected)
			entry, err := audit.NewPreauthorizedEnrollmentMinted(userID.String(), id.String(), batchID.String(), now)
			if err != nil {
				return fmt.Errorf("%w: build mint audit: %w", ErrPreauthorizedEnrollmentUnavailable, err)
			}
			if err := service.appender.Append(ctx, tx, entry); err != nil {
				return fmt.Errorf("%w: append mint audit: %w", ErrPreauthorizedEnrollmentUnavailable, err)
			}
		}
		return nil
	})
	if err == nil {
		return result, nil
	}
	if refusal != nil {
		if refusalErr := service.appendRefusal(ctx, refusal); refusalErr != nil {
			return PreauthorizedEnrollmentMintResult{}, ErrPreauthorizedEnrollmentUnavailable
		}
	}
	return PreauthorizedEnrollmentMintResult{}, classifyPreauthorizedEnrollmentError(err)
}

func (service *PreauthorizedEnrollmentService) List(ctx context.Context, session auth.Session, request PreauthorizedEnrollmentListRequest) (PreauthorizedEnrollmentListResult, error) {
	if service == nil || service.pool == nil || service.appender == nil || !validPreauthorizedEnrollmentListRequest(request) {
		return PreauthorizedEnrollmentListResult{}, ErrPreauthorizedEnrollmentInvalid
	}
	var result PreauthorizedEnrollmentListResult
	var refusal audit.Entry
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentPreauthorizationList)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		userID, now, err := service.requireListActor(ctx, tx, session)
		if err != nil {
			if session.AgentGrant == nil && errors.Is(err, ErrPreauthorizedEnrollmentForbidden) {
				refusal = preauthorizedListAuthorityRefusal(session, now)
			}
			return err
		}
		cursorTime := pgtype.Timestamptz{}
		cursorID := pgtype.UUID{}
		if request.AfterAuthorizationID != "" {
			cursorUUID, err := parsePreauthorizedUUID(request.AfterAuthorizationID)
			if err != nil {
				return ErrPreauthorizedEnrollmentInvalid
			}
			if err := tx.QueryRow(ctx, `SELECT created_at FROM preauthorized_enrollment_authorizations WHERE id = $1 AND target_group_id IS NOT NULL`, cursorUUID).Scan(&cursorTime); err != nil {
				return ErrPreauthorizedEnrollmentInvalid
			}
			cursorID = pgUUID(cursorUUID)
		}
		state := pgtype.Text{}
		if request.State != "" {
			state = pgtype.Text{String: request.State, Valid: true}
		}
		targetGroupID := pgtype.UUID{}
		if request.TargetGroupID != "" {
			parsedTargetGroupID, err := parsePreauthorizedUUID(request.TargetGroupID)
			if err != nil {
				return ErrPreauthorizedEnrollmentInvalid
			}
			targetGroupID = pgUUID(parsedTargetGroupID)
		}
		queries := endpointdb.New(tx)
		total, err := queries.CountPreauthorizedEnrollmentAuthorizations(ctx, endpointdb.CountPreauthorizedEnrollmentAuthorizationsParams{
			State: state, TargetGroupID: targetGroupID,
		})
		if err != nil {
			return ErrPreauthorizedEnrollmentUnavailable
		}
		rows, err := queries.ListPreauthorizedEnrollmentAuthorizations(ctx, endpointdb.ListPreauthorizedEnrollmentAuthorizationsParams{
			State: state, TargetGroupID: targetGroupID, AfterCreatedAt: cursorTime, AfterID: cursorID, PageLimit: int32(request.Limit + 1), //nolint:gosec // request bounds are 1..500.
		})
		if err != nil {
			return ErrPreauthorizedEnrollmentUnavailable
		}
		hasNext := len(rows) > request.Limit
		if hasNext {
			rows = rows[:request.Limit]
		}
		result.Total = total
		result.Items = make([]PreauthorizedEnrollmentAuthorization, 0, len(rows))
		for _, row := range rows {
			result.Items = append(result.Items, preauthorizedEnrollmentListProjection(row))
		}
		if hasNext {
			result.NextAuthorizationID = result.Items[len(result.Items)-1].ID
		}
		_, now, err = service.requireListActor(ctx, tx, session)
		if err != nil {
			return ErrPreauthorizedEnrollmentForbidden
		}
		entry, err := audit.NewPreauthorizedEnrollmentListed(userID.String(), uint64(len(result.Items)), now)
		if err != nil {
			return ErrPreauthorizedEnrollmentUnavailable
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return ErrPreauthorizedEnrollmentUnavailable
		}
		return nil
	})
	if err == nil {
		return result, nil
	}
	if refusal != nil {
		if refusalErr := service.appendRefusal(ctx, refusal); refusalErr != nil {
			return PreauthorizedEnrollmentListResult{}, ErrPreauthorizedEnrollmentUnavailable
		}
	}
	return PreauthorizedEnrollmentListResult{}, classifyPreauthorizedEnrollmentError(err)
}

func (service *PreauthorizedEnrollmentService) Revoke(ctx context.Context, session auth.Session, authorizationID string) (PreauthorizedEnrollmentRevokeResult, error) {
	if service == nil || service.pool == nil || service.appender == nil {
		return PreauthorizedEnrollmentRevokeResult{}, ErrPreauthorizedEnrollmentInvalid
	}
	id, err := parsePreauthorizedUUID(authorizationID)
	if err != nil {
		return PreauthorizedEnrollmentRevokeResult{}, ErrPreauthorizedEnrollmentInvalid
	}
	var result PreauthorizedEnrollmentRevokeResult
	var refusal audit.Entry
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentPreauthorizationRevoke)
	err = store.WithTx(txCtx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		userID, sessionID, now, err := service.requireOwnerOrAgent(ctx, tx, session)
		if err != nil {
			if errors.Is(err, ErrPreauthorizedEnrollmentForbidden) {
				refusal = preauthorizedRevokeAuthorityRefusal(session, authorizationID, now)
			}
			return err
		}
		row, err := endpointdb.New(tx).LockGroupedPreauthorizedEnrollmentAuthorization(ctx, pgUUID(id))
		if errors.Is(err, pgx.ErrNoRows) {
			refusal, _ = audit.NewPreauthorizedEnrollmentRevokeRefused(session.UserID, authorizationID, audit.PreauthorizedEnrollmentRevokeRefusalAuthorizationNotFound, now)
			return ErrPreauthorizedEnrollmentNotFound
		}
		if err != nil {
			return ErrPreauthorizedEnrollmentUnavailable
		}
		now, err = service.recheckOwnerOrAgent(ctx, tx, session, userID, sessionID)
		if err != nil {
			return ErrPreauthorizedEnrollmentForbidden
		}
		switch row.State {
		case "revoked":
			result = preauthorizedEnrollmentRevokeProjection(row)
			return nil
		case "active", "reserved":
			priorState := audit.PreauthorizedEnrollmentPriorState(row.State)
			updated, err := endpointdb.New(tx).RevokePreauthorizedEnrollmentAuthorization(ctx, endpointdb.RevokePreauthorizedEnrollmentAuthorizationParams{
				RevokedAt: pgTime(now), RevokedByUserID: pgUUID(userID), ID: pgUUID(id),
			})
			if err != nil {
				return ErrPreauthorizedEnrollmentUnavailable
			}
			result = preauthorizedEnrollmentRevokeResult(updated)
			entry, err := audit.NewPreauthorizedEnrollmentRevoked(userID.String(), authorizationID, priorState, now)
			if err != nil {
				return ErrPreauthorizedEnrollmentUnavailable
			}
			if err := service.appender.Append(ctx, tx, entry); err != nil {
				return ErrPreauthorizedEnrollmentUnavailable
			}
			if err := auth.RecordAgentResource(ctx, tx, authorizationID); err != nil {
				return ErrPreauthorizedEnrollmentUnavailable
			}
			return nil
		case "consumed", "expired":
			refusal, _ = audit.NewPreauthorizedEnrollmentRevokeRefused(userID.String(), authorizationID, audit.PreauthorizedEnrollmentRevokeRefusalTerminalState, now)
			return ErrPreauthorizedEnrollmentConflict
		default:
			return ErrPreauthorizedEnrollmentUnavailable
		}
	})
	if err == nil {
		return result, nil
	}
	if refusal != nil {
		if refusalErr := service.appendRefusal(ctx, refusal); refusalErr != nil {
			return PreauthorizedEnrollmentRevokeResult{}, ErrPreauthorizedEnrollmentUnavailable
		}
	}
	return PreauthorizedEnrollmentRevokeResult{}, classifyPreauthorizedEnrollmentError(err)
}

func (service *PreauthorizedEnrollmentService) requireOwner(ctx context.Context, tx pgx.Tx, session auth.Session) (uuid.UUID, uuid.UUID, time.Time, error) {
	userID, err := parsePreauthorizedUUID(session.UserID)
	if err != nil || session.Scope != authz.GeneralSession {
		return uuid.Nil, uuid.Nil, time.Time{}, ErrPreauthorizedEnrollmentForbidden
	}
	sessionID, err := parsePreauthorizedUUID(session.ID)
	if err != nil {
		return uuid.Nil, uuid.Nil, time.Time{}, ErrPreauthorizedEnrollmentForbidden
	}
	now, err := auth.RequireRoutineEnrollmentSessionCapability(ctx, tx, userID, sessionID, authz.ApproveDeviceEnrollment)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return uuid.Nil, uuid.Nil, now, ErrPreauthorizedEnrollmentForbidden
		}
		return uuid.Nil, uuid.Nil, now, fmt.Errorf("%w: resolve owner authority: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	return userID, sessionID, now, nil
}

// requireOwnerOrAgent is requireOwner for an operation an admitted agent
// grant may also perform. The grant has no browser session, so its session ID
// is uuid.Nil; recheckOwnerOrAgent repeats the matching check later in the
// same transaction.
func (service *PreauthorizedEnrollmentService) requireOwnerOrAgent(ctx context.Context, tx pgx.Tx, session auth.Session) (uuid.UUID, uuid.UUID, time.Time, error) {
	if session.AgentGrant == nil {
		return service.requireOwner(ctx, tx, session)
	}
	userID, now, err := service.requireListActor(ctx, tx, session)
	return userID, uuid.Nil, now, err
}

// recheckOwnerOrAgent revalidates the authority requireOwnerOrAgent resolved
// after the caller's row-lock waits, and returns the database time.
func (service *PreauthorizedEnrollmentService) recheckOwnerOrAgent(ctx context.Context, tx pgx.Tx, session auth.Session, userID, sessionID uuid.UUID) (time.Time, error) {
	if session.AgentGrant == nil {
		return auth.RequireRoutineEnrollmentSessionCapability(ctx, tx, userID, sessionID, authz.ApproveDeviceEnrollment)
	}
	if err := auth.RequireAgentGrant(ctx, tx, session, authz.ApproveDeviceEnrollment, true); err != nil {
		return time.Time{}, err
	}
	return store.DatabaseNow(ctx, tx)
}

func (service *PreauthorizedEnrollmentService) appendRefusal(ctx context.Context, entry audit.Entry) error {
	if entry == nil {
		return ErrPreauthorizedEnrollmentUnavailable
	}
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentPreauthorizationRefusal)
	return store.WithTx(txCtx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return service.appender.Append(ctx, tx, entry)
	})
}

func classifyPreauthorizedEnrollmentError(err error) error {
	switch {
	case errors.Is(err, ErrPreauthorizedEnrollmentInvalid):
		return ErrPreauthorizedEnrollmentInvalid
	case errors.Is(err, ErrPreauthorizedEnrollmentForbidden):
		return ErrPreauthorizedEnrollmentForbidden
	case errors.Is(err, ErrPreauthorizedEnrollmentNotFound):
		return ErrPreauthorizedEnrollmentNotFound
	case errors.Is(err, ErrPreauthorizedEnrollmentConflict):
		return ErrPreauthorizedEnrollmentConflict
	default:
		return fmt.Errorf("%w: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
}

func validPreauthorizedEnrollmentMintRequest(request PreauthorizedEnrollmentMintRequest) bool {
	if EnrollmentCustodyFor(request.platform()) == "" || request.MaximumUses < 0 || request.MaximumUses > PreauthorizedEnrollmentMaximumReusableUses {
		return false
	}
	if request.Count < 1 || request.Count > PreauthorizedEnrollmentMaximumCount || (request.EndpointUpdateVariant != "test" && request.EndpointUpdateVariant != "production") || !validPreauthorizedEnrollmentText(request.Placement) || !canonicalPreauthorizedUUID(request.TargetGroupID) || request.ExpiresAt.Location() != time.UTC {
		return false
	}
	return true
}

func validPreauthorizedEnrollmentListRequest(request PreauthorizedEnrollmentListRequest) bool {
	return request.Limit >= 1 && request.Limit <= PreauthorizedEnrollmentMaximumCount && (request.AfterAuthorizationID == "" || canonicalPreauthorizedUUID(request.AfterAuthorizationID)) && (request.State == "" || validPreauthorizedEnrollmentState(request.State)) && (request.TargetGroupID == "" || canonicalPreauthorizedUUID(request.TargetGroupID))
}

func validPreauthorizedEnrollmentState(value string) bool {
	switch value {
	case "active", "reserved", "consumed", "revoked", "expired":
		return true
	default:
		return false
	}
}

func validPreauthorizedEnrollmentText(value *string) bool {
	if value == nil {
		return true
	}
	if !utf8.ValidString(*value) || len(*value) < 1 || len(*value) > 256 {
		return false
	}
	for _, character := range *value {
		if character <= 0x1f || character >= 0x7f && character <= 0x9f {
			return false
		}
	}
	return true
}

func parsePreauthorizedUUID(value string) (uuid.UUID, error) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, ErrPreauthorizedEnrollmentInvalid
	}
	return parsed, nil
}

func canonicalPreauthorizedUUID(value string) bool {
	_, err := parsePreauthorizedUUID(value)
	return err == nil
}

func pgUUID(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: true}
}

func pgNullableText(value *string) pgtype.Text {
	if value == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *value, Valid: true}
}

func preauthorizedEnrollmentProjection(row endpointdb.PreauthorizedEnrollmentAuthorization) PreauthorizedEnrollmentAuthorization {
	return PreauthorizedEnrollmentAuthorization{
		ID: uuid.UUID(row.ID.Bytes).String(), MintBatchID: uuid.UUID(row.MintBatchID.Bytes).String(),
		InstanceID: uuid.UUID(row.InstanceID.Bytes).String(),
		Platform:   row.Platform, DeviceIdentityCustody: row.DeviceIdentityCustody,
		EndpointUpdateVariant: row.EndpointUpdateVariant, Placement: nullableText(row.Placement),
		TargetGroupID: uuid.UUID(row.TargetGroupID.Bytes).String(), ExpiresAt: row.ExpiresAt.Time.UTC(),
		Generation: row.Generation, MaximumUses: row.MaximumUses, UseCount: row.UseCount,
		State: row.State, BoundDeviceKeyFingerprint: append([]byte(nil), row.BoundDeviceKeyFingerprint...),
		BoundAt: nullableTime(row.BoundAt), ReservedAt: nullableTime(row.ReservedAt),
		ConsumedAt: nullableTime(row.ConsumedAt), RevokedAt: nullableTime(row.RevokedAt),
		ExpiredAt: nullableTime(row.ExpiredAt), CreatedAt: row.CreatedAt.Time.UTC(),
	}
}

func preauthorizedEnrollmentListProjection(row endpointdb.ListPreauthorizedEnrollmentAuthorizationsRow) PreauthorizedEnrollmentAuthorization {
	return PreauthorizedEnrollmentAuthorization{
		ID: uuid.UUID(row.ID.Bytes).String(), MintBatchID: uuid.UUID(row.MintBatchID.Bytes).String(),
		Platform: row.Platform, DeviceIdentityCustody: row.DeviceIdentityCustody,
		EndpointUpdateVariant: row.EndpointUpdateVariant, Placement: nullableText(row.Placement),
		TargetGroupID: uuid.UUID(row.TargetGroupID.Bytes).String(), TargetGroupName: row.TargetGroupName,
		BatchSize: row.BatchSize, ExpiresAt: row.ExpiresAt.Time.UTC(), Generation: row.Generation,
		MaximumUses: row.MaximumUses, UseCount: row.UseCount, State: row.State,
		BoundDeviceKeyFingerprint: append([]byte(nil), row.BoundDeviceKeyFingerprint...),
		BoundAt:                   nullableTime(row.BoundAt), ReservedAt: nullableTime(row.ReservedAt),
		ConsumedAt: nullableTime(row.ConsumedAt), RevokedAt: nullableTime(row.RevokedAt),
		ExpiredAt: nullableTime(row.ExpiredAt), CreatedAt: row.CreatedAt.Time.UTC(),
	}
}

func preauthorizedEnrollmentRevokeProjection(row endpointdb.PreauthorizedEnrollmentAuthorization) PreauthorizedEnrollmentRevokeResult {
	return PreauthorizedEnrollmentRevokeResult{
		ID: uuid.UUID(row.ID.Bytes).String(), State: row.State, Generation: row.Generation,
		RevokedAt: row.RevokedAt.Time.UTC(), UseCount: row.UseCount, AlreadyRevoked: true,
	}
}

func preauthorizedEnrollmentRevokeResult(row endpointdb.RevokePreauthorizedEnrollmentAuthorizationRow) PreauthorizedEnrollmentRevokeResult {
	return PreauthorizedEnrollmentRevokeResult{
		ID: uuid.UUID(row.ID.Bytes).String(), State: row.State, Generation: row.Generation,
		RevokedAt: row.RevokedAt.Time.UTC(), UseCount: row.UseCount, AlreadyRevoked: false,
	}
}

func nullableText(value pgtype.Text) *string {
	if !value.Valid {
		return nil
	}
	result := value.String
	return &result
}

func nullableTime(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time.UTC()
	return &result
}

func preauthorizedMintAuthorityRefusal(session auth.Session, now time.Time) audit.Entry {
	if session.Scope != authz.GeneralSession || !canonicalPreauthorizedUUID(session.UserID) || now.IsZero() {
		return nil
	}
	entry, _ := audit.NewPreauthorizedEnrollmentMintRefused(session.UserID, audit.PreauthorizedEnrollmentMintRefusalAuthorityRefused, now.UTC())
	return entry
}

func preauthorizedListAuthorityRefusal(session auth.Session, now time.Time) audit.Entry {
	if session.Scope != authz.GeneralSession || !canonicalPreauthorizedUUID(session.UserID) || now.IsZero() {
		return nil
	}
	entry, _ := audit.NewPreauthorizedEnrollmentListRefused(session.UserID, audit.PreauthorizedEnrollmentListRefusalAuthorityRefused, now.UTC())
	return entry
}

func preauthorizedRevokeAuthorityRefusal(session auth.Session, authorizationID string, now time.Time) audit.Entry {
	if session.Scope != authz.GeneralSession || !canonicalPreauthorizedUUID(session.UserID) || now.IsZero() || !canonicalPreauthorizedUUID(authorizationID) {
		return nil
	}
	entry, _ := audit.NewPreauthorizedEnrollmentRevokeRefused(session.UserID, authorizationID, audit.PreauthorizedEnrollmentRevokeRefusalAuthorityRefused, now.UTC())
	return entry
}

func (service *PreauthorizedEnrollmentService) requireListActor(ctx context.Context, tx pgx.Tx, session auth.Session) (uuid.UUID, time.Time, error) {
	if session.AgentGrant == nil {
		user, _, now, err := service.requireOwner(ctx, tx, session)
		return user, now, err
	}
	if err := auth.RequireAgentGrant(ctx, tx, session, authz.ApproveDeviceEnrollment, true); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return uuid.Nil, time.Time{}, ErrPreauthorizedEnrollmentForbidden
		}
		return uuid.Nil, time.Time{}, ErrPreauthorizedEnrollmentUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	return uuid.MustParse(session.UserID), now, err
}
