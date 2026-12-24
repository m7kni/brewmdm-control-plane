// Package quota owns PostgreSQL-time semantic admission budgets. It exposes
// only closed, named buckets; callers cannot supply arbitrary bucket names or
// identity keys.
package quota

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/quotadb"
)

var (
	ErrInvalidPolicy    = errors.New("admission quota policy is invalid")
	ErrInvalidAdmission = errors.New("admission quota request is invalid")
	ErrUnavailable      = errors.New("admission quota is unavailable")
	// ErrExhausted is typed so a package this one depends on can recognise the
	// rejection without importing it.
	ErrExhausted error = exhaustedError{}
)

type exhaustedError struct{}

func (exhaustedError) Error() string { return "admission quota is exhausted" }

// AdmissionQuotaExhausted marks the rejection as a refused admission, never a
// storage fault.
func (exhaustedError) AdmissionQuotaExhausted() {}

type BucketName string

const (
	BucketOIDCAuthorizationStartGlobal BucketName = "oidc-authorization-start-global"
	BucketCatalogueRequestLocalUser    BucketName = "catalogue-request-local-user"
)

// The retired local sign-in wrote these buckets. Nothing spends them now; the
// quota status never lists them and pruning deletes the identity rows.
const (
	BucketTenantEmailLoginRequestGlobal BucketName = "tenant-email-login-request-global"
	BucketTenantEmailLoginIdentity      BucketName = "tenant-email-login-identity"
	BucketTenantEmailConfirm            BucketName = "tenant-email-confirm"
	BucketRecoveryRequestAddress        BucketName = "authenticator-loss-recovery-request-address"
)

type IdentityClass string

const (
	IdentityClassAuthenticatedDeviceLocalUser IdentityClass = "authenticated-device-local-user"
)

// The identity classes of the retired buckets.
const (
	IdentityClassActiveEmailIdentity   IdentityClass = "active-email-identity"
	IdentityClassPendingInvitation     IdentityClass = "pending-invitation"
	IdentityClassOpaqueRecoveryAddress IdentityClass = "opaque-recovery-address"
)

type BucketPolicy struct {
	Burst       uint64
	RefillEvery time.Duration
	Cooldown    time.Duration
}

type Decision string

const (
	DecisionAdmitted Decision = "admitted"
	DecisionRetry    Decision = "retry"
)

type Result struct {
	Decision Decision
	RetryAt  time.Time
}

// ResolvedIdentityQuotaKey is the stable lexicographic archive cursor. It
// contains only the closed budget identity, never an email, token or caller
// presentation.
type ResolvedIdentityQuotaKey struct {
	BucketName    BucketName
	IdentityClass IdentityClass
	IdentityID    uuid.UUID
}

type ResolvedIdentityQuotaPage struct {
	Buckets []ResolvedIdentityQuotaKey
	Next    *ResolvedIdentityQuotaKey
	End     bool
}

const resolvedIdentityPruningMaintenanceClass = "resolved-identity-pruning"

// PruningResult is the durable outcome of one scheduler-owned pruning page.
// A repeated run ID returns the original committed receipt rather than moving
// the cursor a second time.
type PruningResult struct {
	RunID         string
	AffectedCount int64
	CompletedAt   time.Time
}

// Controller is the scheduler's pruning pass over resolved-identity buckets.
// It never admits a request.
type Controller struct {
	catalogue BucketPolicy
}

func newController(catalogue BucketPolicy) (*Controller, error) {
	if !validBucketPolicy(catalogue) {
		return nil, ErrInvalidPolicy
	}
	return &Controller{catalogue: catalogue}, nil
}

func (controller *Controller) Ready(context.Context) error {
	if controller == nil || !validBucketPolicy(controller.catalogue) {
		return ErrUnavailable
	}
	return nil
}

func admitGlobalBucket(ctx context.Context, tx pgx.Tx, bucket BucketName, policy BucketPolicy) (Result, error) {
	queries := quotadb.New(tx)
	if err := queries.LockAdmissionQuota(ctx, "brewmdm.admission-quota.v1:"+string(bucket)); err != nil {
		return Result{}, ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	row, err := queries.LockGlobalAdmissionQuota(ctx, string(bucket))
	if errors.Is(err, pgx.ErrNoRows) {
		state := initialState(policy, now)
		if err := queries.CreateGlobalAdmissionQuota(ctx, quotadb.CreateGlobalAdmissionQuotaParams{
			BucketName: string(bucket), AvailableTokens: state.available,
			RefilledAt: pgTime(state.refilledAt), CooldownUntil: pgTime(state.cooldownUntil),
		}); err != nil {
			return Result{}, ErrUnavailable
		}
		return Result{Decision: DecisionAdmitted}, nil
	}
	if err != nil || !row.RefilledAt.Valid || !row.CooldownUntil.Valid {
		return Result{}, ErrUnavailable
	}
	state := bucketState{available: row.AvailableTokens, refilledAt: row.RefilledAt.Time, cooldownUntil: row.CooldownUntil.Time}
	result := consume(policy, state, now)
	if result.Decision == DecisionAdmitted {
		state = appliedState(policy, state, now)
		if err := queries.UpdateGlobalAdmissionQuota(ctx, quotadb.UpdateGlobalAdmissionQuotaParams{
			BucketName: string(bucket), AvailableTokens: state.available,
			RefilledAt: pgTime(state.refilledAt), CooldownUntil: pgTime(state.cooldownUntil),
		}); err != nil {
			return Result{}, ErrUnavailable
		}
	}
	return result, nil
}

// PruneResolvedIdentity deletes a retired bucket, and a live one only when it
// is semantically absent: refilled to full capacity with any cooldown expired.
// It needs no business-row lookup and creates no state.
func (controller *Controller) PruneResolvedIdentity(ctx context.Context, tx pgx.Tx, class IdentityClass, identityID uuid.UUID) (bool, error) {
	bucket, ok := identityBucket(class)
	if controller == nil || tx == nil || identityID == uuid.Nil || !ok {
		return false, ErrInvalidAdmission
	}
	identity := pgUUID(identityID)
	queries := quotadb.New(tx)
	lockName := "brewmdm.admission-quota.v1:" + string(bucket) + ":" + string(class) + ":" + identityID.String()
	if err := queries.LockAdmissionQuota(ctx, lockName); err != nil {
		return false, ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return false, ErrUnavailable
	}
	params := quotadb.LockResolvedIdentityAdmissionQuotaParams{
		BucketName: string(bucket), IdentityClass: string(class), IdentityID: identity,
	}
	row, err := queries.LockResolvedIdentityAdmissionQuota(ctx, params)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || !row.RefilledAt.Valid || !row.CooldownUntil.Valid {
		return false, ErrUnavailable
	}
	if bucket == BucketCatalogueRequestLocalUser {
		state := refilled(controller.catalogue, bucketState{
			available: row.AvailableTokens, refilledAt: row.RefilledAt.Time, cooldownUntil: row.CooldownUntil.Time,
		}, now)
		capacity := int64(controller.catalogue.Burst) // #nosec G115 -- construction rejects bursts above MaxInt64.
		if state.available != capacity || now.Before(state.cooldownUntil) {
			if state.available != row.AvailableTokens || !state.refilledAt.Equal(row.RefilledAt.Time) {
				if err := queries.UpdateResolvedIdentityAdmissionQuota(ctx, quotadb.UpdateResolvedIdentityAdmissionQuotaParams{
					BucketName: string(bucket), IdentityClass: string(class), IdentityID: identity,
					AvailableTokens: state.available, RefilledAt: pgTime(state.refilledAt), CooldownUntil: pgTime(state.cooldownUntil),
				}); err != nil {
					return false, ErrUnavailable
				}
			}
			return false, nil
		}
	}
	tag, err := tx.Exec(ctx, `DELETE FROM admission_resolved_identity_quota_buckets
WHERE bucket_name = $1 AND identity_class = $2 AND identity_id = $3`,
		string(bucket), string(class), identity)
	if err != nil || tag.RowsAffected() != 1 {
		return false, ErrUnavailable
	}
	return true, nil
}

// RunResolvedIdentityPruning performs one bounded, durable cursor page. The
// supplied run ID is allocated by the scheduler, not by a caller; retaining a
// receipt in the same transaction as the cursor means a process crash can only
// repeat the exact page, never skip ahead to a different suffix.
func (controller *Controller) RunResolvedIdentityPruning(ctx context.Context, pool *pgxpool.Pool, runIDValue string, batchSize int) (PruningResult, error) {
	if controller == nil || pool == nil || batchSize <= 0 || batchSize == math.MaxInt {
		return PruningResult{}, ErrInvalidAdmission
	}
	runID, err := canonicalid.Read(runIDValue)
	if err != nil {
		return PruningResult{}, ErrInvalidAdmission
	}

	var result PruningResult
	err = store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := quotadb.New(tx)
		if err := queries.LockAdmissionQuota(ctx, "brewmdm.admission-quota-maintenance.v1:resolved-identity-pruning"); err != nil {
			return ErrUnavailable
		}
		existing, err := queries.GetQuotaMaintenanceReceipt(ctx, pgUUID(runID))
		if err == nil {
			if existing.MaintenanceClass != resolvedIdentityPruningMaintenanceClass || !existing.CompletedAt.Valid {
				return ErrUnavailable
			}
			result = PruningResult{RunID: runID.String(), AffectedCount: existing.AffectedCount, CompletedAt: existing.CompletedAt.Time.UTC()}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}

		cursor, err := quotaMaintenanceCursor(ctx, queries)
		if err != nil {
			return err
		}
		page, err := controller.ListResolvedIdentityQuotaBuckets(ctx, tx, cursor, batchSize)
		if err != nil {
			return err
		}
		var affected int64
		for _, key := range page.Buckets {
			deleted, err := controller.PruneResolvedIdentity(ctx, tx, key.IdentityClass, key.IdentityID)
			if err != nil {
				return err
			}
			if deleted {
				affected++
			}
		}
		if err := setQuotaMaintenanceCursor(ctx, queries, page.Next); err != nil {
			return err
		}
		completedAt, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := queries.InsertQuotaMaintenanceReceipt(ctx, quotadb.InsertQuotaMaintenanceReceiptParams{
			RunID: pgUUID(runID), MaintenanceClass: resolvedIdentityPruningMaintenanceClass,
			AffectedCount: affected, CompletedAt: pgTime(completedAt),
		}); err != nil {
			return ErrUnavailable
		}
		result = PruningResult{RunID: runID.String(), AffectedCount: affected, CompletedAt: completedAt.UTC()}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrInvalidAdmission) {
			return PruningResult{}, err
		}
		return PruningResult{}, ErrUnavailable
	}
	return result, nil
}

func quotaMaintenanceCursor(ctx context.Context, queries *quotadb.Queries) (*ResolvedIdentityQuotaKey, error) {
	row, err := queries.GetQuotaMaintenanceCursor(ctx, resolvedIdentityPruningMaintenanceClass)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if !row.BucketName.Valid && !row.IdentityClass.Valid && !row.IdentityID.Valid {
		return nil, nil
	}
	if !row.BucketName.Valid || !row.IdentityClass.Valid || !row.IdentityID.Valid {
		return nil, ErrUnavailable
	}
	cursor := ResolvedIdentityQuotaKey{
		BucketName: BucketName(row.BucketName.String), IdentityClass: IdentityClass(row.IdentityClass.String),
		IdentityID: uuid.UUID(row.IdentityID.Bytes),
	}
	if !validResolvedIdentityQuotaKey(cursor) {
		return nil, ErrUnavailable
	}
	return &cursor, nil
}

func setQuotaMaintenanceCursor(ctx context.Context, queries *quotadb.Queries, cursor *ResolvedIdentityQuotaKey) error {
	params := quotadb.SetQuotaMaintenanceCursorParams{MaintenanceClass: resolvedIdentityPruningMaintenanceClass}
	if cursor != nil {
		params.BucketName = pgtype.Text{String: string(cursor.BucketName), Valid: true}
		params.IdentityClass = pgtype.Text{String: string(cursor.IdentityClass), Valid: true}
		params.IdentityID = pgUUID(cursor.IdentityID)
	}
	if err := queries.SetQuotaMaintenanceCursor(ctx, params); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ListResolvedIdentityQuotaBuckets scans strictly after the supplied cursor.
// It deliberately takes no row lock: each returned key is independently
// advisory/row-locked and rechecked by PruneResolvedIdentity. End pages return
// a nil Next; starting again with a nil cursor performs the explicit wrap.
func (controller *Controller) ListResolvedIdentityQuotaBuckets(ctx context.Context, tx pgx.Tx, after *ResolvedIdentityQuotaKey, batchSize int) (ResolvedIdentityQuotaPage, error) {
	if controller == nil || tx == nil || batchSize <= 0 || batchSize == math.MaxInt {
		return ResolvedIdentityQuotaPage{}, ErrInvalidAdmission
	}
	if after != nil && !validResolvedIdentityQuotaKey(*after) {
		return ResolvedIdentityQuotaPage{}, ErrInvalidAdmission
	}
	scanSize := batchSize + 1
	var rows pgx.Rows
	var err error
	if after == nil {
		rows, err = tx.Query(ctx, `SELECT bucket_name, identity_class, identity_id
FROM admission_resolved_identity_quota_buckets
ORDER BY bucket_name, identity_class, identity_id
LIMIT $1`, scanSize)
	} else {
		rows, err = tx.Query(ctx, `SELECT bucket_name, identity_class, identity_id
FROM admission_resolved_identity_quota_buckets
WHERE (bucket_name, identity_class, identity_id) > ($1, $2, $3)
ORDER BY bucket_name, identity_class, identity_id
LIMIT $4`, string(after.BucketName), string(after.IdentityClass), after.IdentityID, scanSize)
	}
	if err != nil {
		return ResolvedIdentityQuotaPage{}, ErrUnavailable
	}
	defer rows.Close()
	keys := make([]ResolvedIdentityQuotaKey, 0, scanSize)
	for rows.Next() {
		var bucketName, identityClass string
		var identityID uuid.UUID
		if err := rows.Scan(&bucketName, &identityClass, &identityID); err != nil {
			return ResolvedIdentityQuotaPage{}, ErrUnavailable
		}
		key := ResolvedIdentityQuotaKey{
			BucketName: BucketName(bucketName), IdentityClass: IdentityClass(identityClass), IdentityID: identityID,
		}
		if !validResolvedIdentityQuotaKey(key) {
			return ResolvedIdentityQuotaPage{}, ErrUnavailable
		}
		keys = append(keys, key)
	}
	if rows.Err() != nil {
		return ResolvedIdentityQuotaPage{}, ErrUnavailable
	}
	if len(keys) <= batchSize {
		return ResolvedIdentityQuotaPage{Buckets: keys, End: true}, nil
	}
	page := append([]ResolvedIdentityQuotaKey(nil), keys[:batchSize]...)
	next := page[len(page)-1]
	return ResolvedIdentityQuotaPage{Buckets: page, Next: &next}, nil
}

type bucketState struct {
	available     int64
	refilledAt    time.Time
	cooldownUntil time.Time
}

func initialState(policy BucketPolicy, now time.Time) bucketState {
	return bucketState{available: int64(policy.Burst - 1), refilledAt: now, cooldownUntil: now.Add(policy.Cooldown)} // #nosec G115 -- construction rejects bursts above MaxInt64.
}

func consume(policy BucketPolicy, state bucketState, now time.Time) Result {
	state = refilled(policy, state, now)
	if now.Before(state.cooldownUntil) {
		return Result{Decision: DecisionRetry, RetryAt: state.cooldownUntil.UTC()}
	}
	if state.available <= 0 {
		return Result{Decision: DecisionRetry, RetryAt: state.refilledAt.Add(policy.RefillEvery).UTC()}
	}
	return Result{Decision: DecisionAdmitted}
}

func appliedState(policy BucketPolicy, state bucketState, now time.Time) bucketState {
	state = refilled(policy, state, now)
	state.available--
	state.cooldownUntil = now.Add(policy.Cooldown)
	return state
}

func refilled(policy BucketPolicy, state bucketState, now time.Time) bucketState {
	capacity := int64(policy.Burst) // #nosec G115 -- construction rejects bursts above MaxInt64.
	if state.available < 0 {
		state.available = 0
	} else if state.available > capacity {
		state.available = capacity
	}
	if !now.After(state.refilledAt) {
		return state
	}
	credits := int64(now.Sub(state.refilledAt) / policy.RefillEvery)
	if credits <= 0 {
		return state
	}
	if credits >= capacity-state.available {
		state.available = capacity
		state.refilledAt = now
		return state
	}
	state.available += credits
	state.refilledAt = state.refilledAt.Add(time.Duration(credits) * policy.RefillEvery)
	return state
}

func validBucketPolicy(policy BucketPolicy) bool {
	return policy.Burst > 0 && policy.Burst <= math.MaxInt64 && policy.RefillEvery > 0 && policy.Cooldown >= 0
}

// identityBucket is the only bucket each identity class is stored in.
func identityBucket(class IdentityClass) (BucketName, bool) {
	switch class {
	case IdentityClassAuthenticatedDeviceLocalUser:
		return BucketCatalogueRequestLocalUser, true
	case IdentityClassActiveEmailIdentity, IdentityClassPendingInvitation:
		return BucketTenantEmailLoginIdentity, true
	case IdentityClassOpaqueRecoveryAddress:
		return BucketRecoveryRequestAddress, true
	default:
		return "", false
	}
}

func validResolvedIdentityQuotaKey(key ResolvedIdentityQuotaKey) bool {
	bucket, ok := identityBucket(key.IdentityClass)
	return ok && key.BucketName == bucket && key.IdentityID != uuid.Nil
}

func pgUUID(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: true}
}

func pgTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
