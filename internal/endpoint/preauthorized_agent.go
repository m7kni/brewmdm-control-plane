package endpoint

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
)

type agentPreauthorizedInsertParams struct {
	id                    uuid.UUID
	batchID               uuid.UUID
	instanceID            pgtype.UUID
	lookupKeyVersion      int16
	lookupMAC             []byte
	mintedByUserID        uuid.UUID
	agentUseID            uuid.UUID
	endpointUpdateVariant string
	placement             *string
	targetGroupID         uuid.UUID
	expiresAt             time.Time
	createdAt             time.Time
}

func (service *PreauthorizedEnrollmentService) mintAsAgent(ctx context.Context, session auth.Session, request PreauthorizedEnrollmentMintRequest) (PreauthorizedEnrollmentMintResult, error) {
	var result PreauthorizedEnrollmentMintResult
	var refusal audit.Entry
	refusalCtx := ctx
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentPreauthorizationMint)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		userID, useID, grant, now, err := service.requireAgentMintGrant(ctx, tx, session)
		if err != nil {
			if errors.Is(err, ErrPreauthorizedEnrollmentForbidden) {
				refusal, refusalCtx = agentMintAuthorityRefusal(ctx, tx, session)
			}
			return err
		}
		useCtx := audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), useID)
		// Enforce all fixed grant bounds before locking device_groups so a
		// credential cannot probe other group IDs or widen uses, placement or variant.
		// A grant names no platform, so it covers macOS, as when its Owner gave it.
		if request.Count != 1 || request.maximumUses() != 1 || request.platform() != PreauthorizedEnrollmentPlatform ||
			request.TargetGroupID != grant.TargetGroupID.String() ||
			request.EndpointUpdateVariant != grant.EndpointUpdateVariant ||
			!equalOptionalStrings(request.Placement, grant.Placement) {
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalAuthorityRefused, now)
			refusalCtx = useCtx
			return ErrPreauthorizedEnrollmentForbidden
		}
		if !request.ExpiresAt.After(now) {
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalExpiryRefused, now)
			refusalCtx = useCtx
			return ErrPreauthorizedEnrollmentInvalid
		}
		maxLifetime := time.Duration(grant.MaximumLifetimeSeconds) * time.Second
		if request.ExpiresAt.Sub(now) > maxLifetime || request.ExpiresAt.After(grant.TokenExpiresAt) {
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalExpiryRefused, now)
			refusalCtx = useCtx
			return ErrPreauthorizedEnrollmentForbidden
		}
		var lockedGroup pgtype.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM device_groups WHERE id = $1 FOR UPDATE`, pgconv.UUID(grant.TargetGroupID)).Scan(&lockedGroup); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalTargetGroupNotFound, now)
				refusalCtx = useCtx
				return ErrPreauthorizedEnrollmentNotFound
			}
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalTargetGroupUnavailable, now)
			refusalCtx = useCtx
			return fmt.Errorf("%w: lock target group: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		var instanceID pgtype.UUID
		if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil || !instanceID.Valid {
			return fmt.Errorf("%w: read instance identity: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		_, _, grant, now, err = service.requireAgentMintGrant(ctx, tx, session)
		if err != nil {
			if errors.Is(err, ErrPreauthorizedEnrollmentForbidden) {
				refusal, refusalCtx = agentMintAuthorityRefusal(ctx, tx, session)
			}
			return err
		}
		if !request.ExpiresAt.After(now) {
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalExpiryRefused, now)
			refusalCtx = useCtx
			return ErrPreauthorizedEnrollmentInvalid
		}
		maxLifetime = time.Duration(grant.MaximumLifetimeSeconds) * time.Second
		if request.ExpiresAt.Sub(now) > maxLifetime || request.ExpiresAt.After(grant.TokenExpiresAt) {
			refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalExpiryRefused, now)
			refusalCtx = useCtx
			return ErrPreauthorizedEnrollmentForbidden
		}
		batchID, err := uuid.NewRandom()
		if err != nil {
			return ErrPreauthorizedEnrollmentUnavailable
		}
		rawCapability := make([]byte, sha256.Size)
		if _, err := io.ReadFull(service.random, rawCapability); err != nil {
			clear(rawCapability)
			return fmt.Errorf("%w: generate capability: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		lookupMAC := PreauthorizedEnrollmentLookupMAC(service.lookupKey, service.lookupVersion, rawCapability)
		capability := base64.RawURLEncoding.EncodeToString(rawCapability)
		clear(rawCapability)
		if len(capability) != 43 {
			clear(lookupMAC)
			return fmt.Errorf("%w: capability encoding length", ErrPreauthorizedEnrollmentUnavailable)
		}
		id, err := uuid.NewRandom()
		if err != nil {
			clear(lookupMAC)
			return fmt.Errorf("%w: generate authorization id: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		row, err := insertAgentPreauthorizedEnrollmentAuthorization(ctx, tx, agentPreauthorizedInsertParams{
			id: id, batchID: batchID, instanceID: instanceID,
			lookupKeyVersion: int16(service.lookupVersion), lookupMAC: lookupMAC, //nolint:gosec // constructor bounds the version to PostgreSQL smallint.
			mintedByUserID: userID, agentUseID: useID,
			endpointUpdateVariant: request.EndpointUpdateVariant, placement: request.Placement,
			targetGroupID: grant.TargetGroupID, expiresAt: request.ExpiresAt, createdAt: now,
		})
		clear(lookupMAC)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" && strings.Contains(pgErr.ConstraintName, "agent_use_id") {
				refusal, _ = audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalAuthorityRefused, now)
				refusalCtx = useCtx
				return ErrPreauthorizedEnrollmentForbidden
			}
			return fmt.Errorf("%w: insert agent minted authorization: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		projected := preauthorizedEnrollmentProjection(row)
		projected.Capability = capability
		result.Authorizations = []PreauthorizedEnrollmentAuthorization{projected}
		entry, err := audit.NewPreauthorizedEnrollmentMinted(userID.String(), id.String(), batchID.String(), now)
		if err != nil {
			return fmt.Errorf("%w: build mint audit: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		if err := service.appender.Append(useCtx, tx, entry); err != nil {
			return fmt.Errorf("%w: append mint audit: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		if err := auth.RecordAgentResource(useCtx, tx, id.String()); err != nil {
			return fmt.Errorf("%w: record agent resource: %w", ErrPreauthorizedEnrollmentUnavailable, err)
		}
		return nil
	})
	if err == nil {
		return result, nil
	}
	if refusal != nil {
		if refusalErr := service.appendRefusal(refusalCtx, refusal); refusalErr != nil {
			return PreauthorizedEnrollmentMintResult{}, ErrPreauthorizedEnrollmentUnavailable
		}
	}
	return PreauthorizedEnrollmentMintResult{}, classifyPreauthorizedEnrollmentError(err)
}

func (service *PreauthorizedEnrollmentService) requireAgentMintGrant(ctx context.Context, tx pgx.Tx, session auth.Session) (uuid.UUID, uuid.UUID, auth.AgentPreauthorizationGrant, time.Time, error) {
	grant, err := auth.RequireAgentPreauthorizationGrant(ctx, tx, session)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return uuid.Nil, uuid.Nil, auth.AgentPreauthorizationGrant{}, time.Time{}, ErrPreauthorizedEnrollmentForbidden
		}
		return uuid.Nil, uuid.Nil, auth.AgentPreauthorizationGrant{}, time.Time{}, fmt.Errorf("%w: resolve agent preauthorization grant: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	userID, err := parsePreauthorizedUUID(session.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, auth.AgentPreauthorizationGrant{}, time.Time{}, ErrPreauthorizedEnrollmentForbidden
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, uuid.Nil, auth.AgentPreauthorizationGrant{}, time.Time{}, fmt.Errorf("%w: read database clock: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	return userID, session.AgentGrant.UseID, grant, now, nil
}

func agentMintAuthorityRefusal(ctx context.Context, tx pgx.Tx, session auth.Session) (audit.Entry, context.Context) {
	userID, err := parsePreauthorizedUUID(session.UserID)
	if err != nil {
		return nil, ctx
	}
	var useID uuid.UUID
	if session.AgentGrant != nil {
		useID = session.AgentGrant.UseID
	}
	var now time.Time
	var useExists bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp(), EXISTS(SELECT 1 FROM api_token_audit_events WHERE id=$2 AND actor_user_id=$1 AND operation='use') FROM users WHERE id=$1`, userID, useID).Scan(&now, &useExists); err != nil {
		return nil, ctx
	}
	entry, err := audit.NewPreauthorizedEnrollmentMintRefused(userID.String(), audit.PreauthorizedEnrollmentMintRefusalAuthorityRefused, now.UTC())
	if err != nil {
		return nil, ctx
	}
	if useExists && useID != uuid.Nil {
		return entry, audit.WithAgentUse(ctx, useID)
	}
	return entry, ctx
}

func insertAgentPreauthorizedEnrollmentAuthorization(ctx context.Context, tx pgx.Tx, params agentPreauthorizedInsertParams) (endpointdb.PreauthorizedEnrollmentAuthorization, error) {
	var row endpointdb.PreauthorizedEnrollmentAuthorization
	err := tx.QueryRow(ctx, `INSERT INTO preauthorized_enrollment_authorizations (
	id, mint_batch_id, instance_id, lookup_key_version, lookup_mac,
	minted_by_user_id, agent_use_id, endpoint_update_variant, placement,
	target_group_id, expires_at, maximum_uses, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1, $12)
RETURNING id, mint_batch_id, instance_id, lookup_key_version, lookup_mac,
          minted_by_user_id, minted_by_session_id, platform, device_identity_custody,
          endpoint_update_variant, placement, target_group_id, expires_at, generation,
          maximum_uses, use_count, state, bound_device_key_fingerprint, bound_at,
          reserved_at, consumed_at, revoked_at, revoked_by_user_id, expired_at, created_at, user_sign_in_id, agent_use_id`,
		pgconv.UUID(params.id), pgconv.UUID(params.batchID), params.instanceID, params.lookupKeyVersion, params.lookupMAC,
		pgconv.UUID(params.mintedByUserID), pgconv.UUID(params.agentUseID), params.endpointUpdateVariant, pgconv.OptionalText(params.placement),
		pgconv.UUID(params.targetGroupID), pgconv.Timestamptz(params.expiresAt.UTC()), pgconv.Timestamptz(params.createdAt.UTC()),
	).Scan(
		&row.ID, &row.MintBatchID, &row.InstanceID, &row.LookupKeyVersion, &row.LookupMac,
		&row.MintedByUserID, &row.MintedBySessionID, &row.Platform, &row.DeviceIdentityCustody,
		&row.EndpointUpdateVariant, &row.Placement, &row.TargetGroupID, &row.ExpiresAt, &row.Generation,
		&row.MaximumUses, &row.UseCount, &row.State, &row.BoundDeviceKeyFingerprint, &row.BoundAt,
		&row.ReservedAt, &row.ConsumedAt, &row.RevokedAt, &row.RevokedByUserID, &row.ExpiredAt,
		&row.CreatedAt, &row.UserSignInID, &row.AgentUseID,
	)
	return row, err
}

func equalOptionalStrings(left, right *string) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

type agentIssuerCheck struct {
	agentIssued    bool
	live           bool
	tokenExpiresAt time.Time
}

// checkAgentAuthorizationIssuer verifies whether a pre-authorisation minted by
// an agent credential still has a live issuing credential, scope, bounds row
// and issuing Owner holding approve_device_enrollment. Human- and portal-minted
// authorisations (agent_use_id IS NULL) return agentIssued=false, live=true.
func checkAgentAuthorizationIssuer(ctx context.Context, tx pgx.Tx, authorizationID pgtype.UUID, lock bool) (agentIssuerCheck, error) {
	var userID uuid.UUID
	var useID, tokenID pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT a.minted_by_user_id, a.agent_use_id, u.actor_token_id
FROM preauthorized_enrollment_authorizations a
LEFT JOIN api_token_audit_events u ON u.id = a.agent_use_id
WHERE a.id = $1`, authorizationID).Scan(&userID, &useID, &tokenID)
	if err != nil {
		return agentIssuerCheck{}, err
	}
	if !useID.Valid {
		return agentIssuerCheck{live: true}, nil
	}
	if !tokenID.Valid {
		return agentIssuerCheck{agentIssued: true, live: false}, nil
	}
	grant, err := auth.RequireAgentPreauthorizationIssuer(ctx, tx, userID, uuid.UUID(tokenID.Bytes), uuid.UUID(useID.Bytes), lock)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return agentIssuerCheck{agentIssued: true, live: false}, nil
	}
	if err != nil {
		return agentIssuerCheck{}, err
	}
	return agentIssuerCheck{agentIssued: true, live: true, tokenExpiresAt: grant.TokenExpiresAt}, nil
}
