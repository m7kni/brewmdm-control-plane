package quota

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/quotadb"
)

// CatalogueRequestPolicy is injected from the generated catalogue limits by
// composition. This package deliberately has no fallback constructor: copying
// request ceilings here would create a second numeric authority.
type CatalogueRequestPolicy struct {
	LocalUserMaximum uint64
	LocalUserWindow  time.Duration
}

// CatalogueRequestController applies a per authenticated-device/local-user
// request ceiling through the existing opaque resolved-identity bucket.
type CatalogueRequestController struct {
	policy BucketPolicy
}

func NewCatalogueRequestController(policy CatalogueRequestPolicy) (*CatalogueRequestController, error) {
	bucket, err := catalogueRequestBucketPolicy(policy)
	if err != nil {
		return nil, err
	}
	return &CatalogueRequestController{policy: bucket}, nil
}

// NewResolvedIdentityMaintenanceController is the scheduler's bounded prune
// pass, which keeps a live catalogue bucket until it has refilled.
func NewResolvedIdentityMaintenanceController(cataloguePolicy CatalogueRequestPolicy) (*Controller, error) {
	catalogueBucket, err := catalogueRequestBucketPolicy(cataloguePolicy)
	if err != nil {
		return nil, err
	}
	return newController(catalogueBucket)
}

func catalogueRequestBucketPolicy(policy CatalogueRequestPolicy) (BucketPolicy, error) {
	if policy.LocalUserMaximum == 0 || policy.LocalUserMaximum > uint64(math.MaxInt64) || policy.LocalUserWindow <= 0 || uint64(policy.LocalUserWindow) < policy.LocalUserMaximum {
		return BucketPolicy{}, ErrInvalidPolicy
	}
	refillEvery := policy.LocalUserWindow / time.Duration(policy.LocalUserMaximum) // #nosec G115 -- maximum is bounded to MaxInt64 above.
	bucket := BucketPolicy{Burst: policy.LocalUserMaximum, RefillEvery: refillEvery}
	if !validBucketPolicy(bucket) {
		return BucketPolicy{}, ErrInvalidPolicy
	}
	return bucket, nil
}

// AdmitCatalogueRequest requires the daemon-authenticated canonical device ID
// and daemon-derived UID. It does not look up, mint, or retain a platform-user
// record. Instead it derives one opaque UUID bucket identity from those inputs.
func (controller *CatalogueRequestController) AdmitCatalogueRequest(ctx context.Context, tx pgx.Tx, deviceID string, uid uint64) error {
	if controller == nil || tx == nil || !validBucketPolicy(controller.policy) {
		return ErrUnavailable
	}
	device, err := canonicalid.Read(deviceID)
	if err != nil {
		return ErrInvalidAdmission
	}
	identity := catalogueRequestIdentity(device, uid)
	queries := quotadb.New(tx)
	lockName := "brewmdm.admission-quota.v1:" + string(BucketCatalogueRequestLocalUser) + ":" + string(IdentityClassAuthenticatedDeviceLocalUser) + ":" + identity.String()
	if err := queries.LockAdmissionQuota(ctx, lockName); err != nil {
		return ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	params := quotadb.LockResolvedIdentityAdmissionQuotaParams{
		BucketName: string(BucketCatalogueRequestLocalUser), IdentityClass: string(IdentityClassAuthenticatedDeviceLocalUser), IdentityID: pgconv.UUID(identity),
	}
	row, err := queries.LockResolvedIdentityAdmissionQuota(ctx, params)
	if errors.Is(err, pgx.ErrNoRows) {
		state := initialState(controller.policy, now)
		if err := queries.CreateResolvedIdentityAdmissionQuota(ctx, quotadb.CreateResolvedIdentityAdmissionQuotaParams{
			BucketName: string(BucketCatalogueRequestLocalUser), IdentityClass: string(IdentityClassAuthenticatedDeviceLocalUser), IdentityID: pgconv.UUID(identity),
			AvailableTokens: state.available, RefilledAt: pgconv.Timestamptz(state.refilledAt.UTC()), CooldownUntil: pgconv.Timestamptz(state.cooldownUntil.UTC()),
		}); err != nil {
			return ErrUnavailable
		}
		return nil
	}
	if err != nil || !row.RefilledAt.Valid || !row.CooldownUntil.Valid {
		return ErrUnavailable
	}
	state := bucketState{available: row.AvailableTokens, refilledAt: row.RefilledAt.Time, cooldownUntil: row.CooldownUntil.Time}
	result := consume(controller.policy, state, now)
	if result.Decision == DecisionRetry {
		return ErrExhausted
	}
	if result.Decision != DecisionAdmitted {
		return ErrUnavailable
	}
	state = appliedState(controller.policy, state, now)
	if err := queries.UpdateResolvedIdentityAdmissionQuota(ctx, quotadb.UpdateResolvedIdentityAdmissionQuotaParams{
		BucketName: string(BucketCatalogueRequestLocalUser), IdentityClass: string(IdentityClassAuthenticatedDeviceLocalUser), IdentityID: pgconv.UUID(identity),
		AvailableTokens: state.available, RefilledAt: pgconv.Timestamptz(state.refilledAt.UTC()), CooldownUntil: pgconv.Timestamptz(state.cooldownUntil.UTC()),
	}); err != nil {
		return ErrUnavailable
	}
	return nil
}

func catalogueRequestIdentity(deviceID uuid.UUID, uid uint64) uuid.UUID {
	preimage := make([]byte, 0, len("brewmdm.catalogue-request-local-user.v1")+len(deviceID)+8)
	preimage = append(preimage, "brewmdm.catalogue-request-local-user.v1"...)
	preimage = append(preimage, deviceID[:]...)
	preimage = binary.BigEndian.AppendUint64(preimage, uid)
	digest := sha256.Sum256(preimage)
	var identity uuid.UUID
	copy(identity[:], digest[:len(identity)])
	return identity
}
