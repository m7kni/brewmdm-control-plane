package policy

import (
	"context"
	"crypto/sha256"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// LockEnrollmentPolicyCommitment establishes and locks the policy signing
// authority from which a device may derive its enrollment-time trust floor.
// Callers must retain tx through challenge persistence or completion.
func (service *Service) LockEnrollmentPolicyCommitment(ctx context.Context, tx pgx.Tx) (*int64, error) {
	if service == nil || service.keys == nil || ctx == nil || tx == nil {
		return nil, ErrPolicyUnavailable
	}
	queries := policydb.New(tx)
	instanceRow, err := queries.LockPolicyInstance(ctx)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	instanceID, _, err := policyInstance(instanceRow)
	if err != nil {
		return nil, err
	}
	// Read the epoch without a lock first. Only the first enrolment creates a
	// signing root (epoch 0 -> 1) and needs an exclusive lock; the epoch never
	// returns to 0, so every later enrolment takes a shared lock.
	observedEpoch, err := queries.GetActivePolicySigningEpoch(ctx)
	if err != nil || observedEpoch < 0 {
		return nil, ErrPolicyUnavailable
	}
	if observedEpoch == 0 {
		state, err := LockStateForUpdate(ctx, tx)
		if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch < 0 {
			return nil, ErrPolicyUnavailable
		}
		if state.ActiveSigningEpoch == 0 {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return nil, ErrPolicyUnavailable
			}
			root, err := service.activeSigningRoot(ctx, queries, instanceID, state.ActiveSigningEpoch, now)
			if err != nil || root.Epoch == 0 || root.Epoch > math.MaxInt64 {
				return nil, ErrPolicyUnavailable
			}
			epoch := int64(root.Epoch)
			return &epoch, nil
		}
		root, err := service.activeSigningRoot(ctx, queries, instanceID, state.ActiveSigningEpoch, time.Time{})
		if err != nil || root.Epoch == 0 || root.Epoch > math.MaxInt64 || int64(root.Epoch) != state.ActiveSigningEpoch {
			return nil, ErrPolicyUnavailable
		}
		epoch := int64(root.Epoch)
		return &epoch, nil
	}
	state, err := LockStateForShare(ctx, tx)
	if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch <= 0 {
		return nil, ErrPolicyUnavailable
	}
	root, err := service.activeSigningRoot(ctx, queries, instanceID, state.ActiveSigningEpoch, time.Time{})
	if err != nil || root.Epoch == 0 || root.Epoch > math.MaxInt64 || int64(root.Epoch) != state.ActiveSigningEpoch {
		return nil, ErrPolicyUnavailable
	}
	epoch := int64(root.Epoch)
	return &epoch, nil
}

// RecordEnrollmentPolicyBootstrap is the transaction-local endpoint completion
// hook. The endpoint package owns the transaction and invokes this only after
// creating the exact endpoint, key, and enrollment session hierarchy.
func (service *Service) RecordEnrollmentPolicyBootstrap(ctx context.Context, tx pgx.Tx, deviceID, keyID, enrollmentSessionID string, expected endpoint.EnrollmentPolicyCommitment) (endpoint.EnrollmentPolicyCommitment, error) {
	if service == nil || ctx == nil || tx == nil || expected.DeviceAuthorityVersion <= 0 || expected.ExpectedPolicyKeyEpoch == nil || *expected.ExpectedPolicyKeyEpoch <= 0 {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	device, err := parseCanonicalUUID(deviceID)
	if err != nil {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	key, err := parseCanonicalUUID(keyID)
	if err != nil {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	session, err := parseCanonicalUUID(enrollmentSessionID)
	if err != nil {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	lockedEpoch, err := service.LockEnrollmentPolicyCommitment(ctx, tx)
	if err != nil || !sameEnrollmentPolicyEpoch(lockedEpoch, expected.ExpectedPolicyKeyEpoch) {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	queries := policydb.New(tx)
	if _, err := deviceauthority.LockSession(ctx, tx, session, device, key); err != nil {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	locked, err := queries.LockPolicyEnrollmentAuthority(ctx, policydb.LockPolicyEnrollmentAuthorityParams{
		EnrollmentSessionID: pgconv.UUID(session), DeviceID: pgconv.UUID(device), KeyID: pgconv.UUID(key),
	})
	if err != nil || !locked.EnrollmentSessionID.Valid || !locked.DeviceID.Valid || !locked.KeyID.Valid ||
		locked.EnrollmentSessionID.Bytes != session || locked.DeviceID.Bytes != device || locked.KeyID.Bytes != key ||
		locked.SessionStatus != "active" || locked.ChallengePurpose != "claim-consumption" || locked.ChallengeStatus != "pending" ||
		locked.EndpointStatus != "active" || locked.KeyStatus != "active" || locked.AuthorityVersion <= 0 ||
		len(locked.KeyFingerprint) != sha256.Size || !locked.PublicOrigin.Valid || locked.PublicOrigin.String == "" || !locked.CreatedAt.Valid {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	if locked.AuthorityVersion != expected.DeviceAuthorityVersion {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	origin, err := policyAgentOrigin(ctx, queries)
	if err != nil {
		return endpoint.EnrollmentPolicyCommitment{}, err
	}
	if err := queries.InsertPolicyBootstrapEntitlement(ctx, policydb.InsertPolicyBootstrapEntitlementParams{
		DeviceID: locked.DeviceID, KeyID: locked.KeyID, EnrollmentSessionID: locked.EnrollmentSessionID,
		KeyFingerprint: append([]byte(nil), locked.KeyFingerprint...), DeviceAuthorityVersion: locked.AuthorityVersion,
		ExpectedPolicyKeyEpoch: *lockedEpoch, CanonicalOrigin: origin, CreatedAt: locked.CreatedAt,
	}); err != nil {
		return endpoint.EnrollmentPolicyCommitment{}, ErrPolicyUnavailable
	}
	return endpoint.EnrollmentPolicyCommitment{DeviceAuthorityVersion: locked.AuthorityVersion, ExpectedPolicyKeyEpoch: cloneEnrollmentPolicyEpoch(lockedEpoch)}, nil
}

func sameEnrollmentPolicyEpoch(left, right *int64) bool {
	if (left == nil) != (right == nil) {
		return false
	}
	return left == nil || *left == *right
}

func cloneEnrollmentPolicyEpoch(value *int64) *int64 {
	if value == nil {
		return nil
	}
	clone := *value
	return &clone
}
