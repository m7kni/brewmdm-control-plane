package quota

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var errQuotaOwnerForbidden = errors.New("admission quota owner authority is forbidden")

// PostgresOwnerAuthorizer re-establishes GovernanceRead in a short transaction
// after browser-session authentication. The historical name is retained at
// this narrow HTTP composition seam; authority is always the database role.
type PostgresOwnerAuthorizer struct {
	pool *pgxpool.Pool
}

var _ OwnerAuthorizer = (*PostgresOwnerAuthorizer)(nil)

func NewPostgresOwnerAuthorizer(pool *pgxpool.Pool) *PostgresOwnerAuthorizer {
	return &PostgresOwnerAuthorizer{pool: pool}
}

func (authorizer *PostgresOwnerAuthorizer) AuthorizeOwner(ctx context.Context, session auth.Session) (bool, error) {
	if authorizer == nil || authorizer.pool == nil {
		return false, errors.New("admission quota owner authority is unavailable")
	}
	if session.AgentGrant != nil {
		err := store.WithTx(ctx, authorizer.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error { return auth.RequireAgentGrant(ctx, tx, session, authz.GovernanceRead, false) })
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return false, nil
		}
		return err == nil, err
	}
	if session.Scope != authz.GeneralSession {
		return false, nil
	}
	userID, err := quotaAuthUUID(session.UserID)
	if err != nil {
		return false, nil
	}
	sessionID, err := quotaAuthUUID(session.ID)
	if err != nil {
		return false, nil
	}
	err = store.WithTx(ctx, authorizer.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return fmt.Errorf("read governance database time: %w", err)
		}
		if auth.RequireSessionCapability(ctx, tx, userID, sessionID, now, authz.GovernanceRead) != nil {
			return errQuotaOwnerForbidden
		}
		return nil
	})
	if errors.Is(err, errQuotaOwnerForbidden) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func quotaAuthUUID(value string) (uuid.UUID, error) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, errors.New("session identity is invalid")
	}
	return parsed, nil
}

// PostgresAdmissionQuotaStatusReader projects the identity provider start budget
// and aggregate account consumption.
type PostgresAdmissionQuotaStatusReader struct {
	pool          *pgxpool.Pool
	start         BucketPolicy
	accountPolicy AccountPolicy
}

var _ AdmissionQuotaStatusReader = (*PostgresAdmissionQuotaStatusReader)(nil)

func NewPostgresAdmissionQuotaStatusReader(pool *pgxpool.Pool) (*PostgresAdmissionQuotaStatusReader, error) {
	start := OIDCAuthorizationStartPolicy()
	accountPolicy, accountPolicyOK := protocolAccountPolicy()
	if pool == nil || !validBucketPolicy(start) || !accountPolicyOK {
		return nil, errors.New("admission quota status reader requires the generated start policy and database pool")
	}
	return &PostgresAdmissionQuotaStatusReader{pool: pool, start: start, accountPolicy: accountPolicy}, nil
}

func (reader *PostgresAdmissionQuotaStatusReader) AdmissionQuotaStatus(ctx context.Context, session auth.Session) (AdmissionQuotaStatusView, error) {
	if reader == nil || reader.pool == nil || !validBucketPolicy(reader.start) || !validAccountPolicy(reader.accountPolicy) || (session.AgentGrant == nil && !validQuotaGeneralSession(session)) {
		return AdmissionQuotaStatusView{}, ErrUnavailable
	}
	var view AdmissionQuotaStatusView
	err := store.WithTx(ctx, reader.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if session.AgentGrant != nil {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.GovernanceRead, false); err != nil {
				return err
			}
		}
		status, err := reader.authorizationStartStatus(ctx, tx, now)
		if err != nil {
			return err
		}
		usage, err := reader.accountUsage(ctx, tx, now)
		if err != nil {
			return err
		}
		view = AdmissionQuotaStatusView{Items: []AdmissionQuotaStatus{status}, Usage: usage}
		return nil
	})
	if err != nil {
		return AdmissionQuotaStatusView{}, ErrUnavailable
	}
	return view, nil
}

func (reader *PostgresAdmissionQuotaStatusReader) accountUsage(ctx context.Context, tx pgx.Tx, now time.Time) ([]AccountQuotaUsage, error) {
	var startedAt time.Time
	var sentCount int64
	err := tx.QueryRow(ctx, `SELECT window_started_at, sent_count FROM account_email_send_quota_bucket WHERE singleton`).Scan(&startedAt, &sentCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return []AccountQuotaUsage{
			{Scope: AccountQuotaScopeEmailSends, Ceiling: reader.accountPolicy.SendAccountMaximum},
		}, nil
	}
	if err != nil || startedAt.IsZero() || sentCount < 0 {
		return nil, ErrUnavailable
	}
	windowEndsAt := startedAt.Add(reader.accountPolicy.SendAccountWindow).UTC()
	consumption := uint64(sentCount)
	if !now.Before(windowEndsAt) {
		consumption = 0
		windowEndsAt = now.Add(reader.accountPolicy.SendAccountWindow).UTC()
	}
	return []AccountQuotaUsage{
		{Scope: AccountQuotaScopeEmailSends, Consumption: consumption, Ceiling: reader.accountPolicy.SendAccountMaximum, WindowEndsAt: &windowEndsAt},
	}, nil
}

func (reader *PostgresAdmissionQuotaStatusReader) authorizationStartStatus(ctx context.Context, tx pgx.Tx, now time.Time) (AdmissionQuotaStatus, error) {
	const surface = AdmissionQuotaSurfaceOIDCAuthorization
	var state bucketState
	err := tx.QueryRow(ctx, `SELECT available_tokens, refilled_at, cooldown_until
FROM admission_global_quota_buckets
WHERE bucket_name = $1`, string(BucketOIDCAuthorizationStartGlobal)).Scan(&state.available, &state.refilledAt, &state.cooldownUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return AdmissionQuotaStatus{Surface: surface, State: AdmissionQuotaStateAvailable}, nil
	}
	if err != nil || state.refilledAt.IsZero() || state.cooldownUntil.IsZero() {
		return AdmissionQuotaStatus{}, ErrUnavailable
	}
	state = refilled(reader.start, state, now)
	if now.Before(state.cooldownUntil) {
		retryAt := state.cooldownUntil.UTC()
		return AdmissionQuotaStatus{Surface: surface, State: AdmissionQuotaStateCooldown, RetryAt: &retryAt}, nil
	}
	if state.available <= 0 {
		retryAt := state.refilledAt.Add(reader.start.RefillEvery).UTC()
		return AdmissionQuotaStatus{Surface: surface, State: AdmissionQuotaStateLimited, RetryAt: &retryAt}, nil
	}
	return AdmissionQuotaStatus{Surface: surface, State: AdmissionQuotaStateAvailable}, nil
}
