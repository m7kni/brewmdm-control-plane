package policy

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// Stored states of a signing key. A retired key signs nothing.
const (
	signingRootActive   = "active"
	signingRootRetiring = "retiring"
	signingRootRetired  = "retired"
)

func (service *Service) activeSigningRoot(ctx context.Context, queries *policydb.Queries, instanceID uuid.UUID, activeEpoch int64, now time.Time) (sealedSigningRoot, error) {
	if activeEpoch == 0 {
		var nextEpoch uint64 = 1
		latest, err := queries.LockLatestPolicySigningRoot(ctx)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return sealedSigningRoot{}, ErrPolicyUnavailable
		case latest.Epoch <= 0 || latest.Epoch == math.MaxInt64 || latest.State != signingRootRetired:
			return sealedSigningRoot{}, ErrPolicyUnavailable
		default:
			nextEpoch = uint64(latest.Epoch + 1)
		}
		generated, err := generateSigningRoot(ctx, service.keys, instanceID, nextEpoch)
		if err != nil {
			return sealedSigningRoot{}, ErrPolicyUnavailable
		}
		if generated.Epoch == 0 || generated.Epoch > math.MaxInt64 {
			return sealedSigningRoot{}, ErrPolicyUnavailable
		}
		epoch := int64(generated.Epoch)
		if err := queries.InsertPolicySigningRoot(ctx, policydb.InsertPolicySigningRootParams{
			Epoch: epoch, InstanceID: pgUUID(instanceID), PublicKey: generated.PublicKey,
			PublicKeyFingerprint: generated.Fingerprint, WrappingKeyVersion: int64(generated.WrappingKeyVersion),
			Nonce: generated.Nonce, Ciphertext: generated.Ciphertext, Tag: generated.Tag, CreatedAt: pgTime(now),
		}); err != nil {
			return sealedSigningRoot{}, ErrPolicyUnavailable
		}
		storedEpoch, err := queries.SetActivePolicySigningEpoch(ctx, epoch)
		if err != nil || storedEpoch != epoch {
			return sealedSigningRoot{}, ErrPolicyUnavailable
		}
		return generated, nil
	}
	return loadSigningRootIn(ctx, queries, instanceID, activeEpoch, signingRootActive)
}

// loadSigningRoot returns a key that may still sign: the active key, or a
// retiring one for a Mac that holds it.
func loadSigningRoot(ctx context.Context, queries *policydb.Queries, instanceID uuid.UUID, epoch int64) (sealedSigningRoot, error) {
	return loadSigningRootIn(ctx, queries, instanceID, epoch, signingRootActive, signingRootRetiring)
}

func loadSigningRootIn(ctx context.Context, queries *policydb.Queries, instanceID uuid.UUID, epoch int64, states ...string) (sealedSigningRoot, error) {
	if epoch <= 0 {
		return sealedSigningRoot{}, ErrPolicyUnavailable
	}
	stored, err := queries.GetSigningPolicyRootShared(ctx, epoch)
	if err != nil {
		return sealedSigningRoot{}, ErrPolicyUnavailable
	}
	return validateLoadedSigningRoot(stored, instanceID, epoch, states)
}

func loadSigningRootForUpdate(ctx context.Context, queries *policydb.Queries, instanceID uuid.UUID, epoch int64, states ...string) (sealedSigningRoot, error) {
	if epoch <= 0 {
		return sealedSigningRoot{}, ErrPolicyUnavailable
	}
	stored, err := queries.GetSigningPolicyRoot(ctx, epoch)
	if err != nil {
		return sealedSigningRoot{}, ErrPolicyUnavailable
	}
	return validateLoadedSigningRoot(stored, instanceID, epoch, states)
}

func validateLoadedSigningRoot(stored policydb.PolicySigningRoot, instanceID uuid.UUID, epoch int64, states []string) (sealedSigningRoot, error) {
	if !stored.InstanceID.Valid || uuid.UUID(stored.InstanceID.Bytes) != instanceID || stored.Epoch != epoch || !slices.Contains(states, stored.State) {
		return sealedSigningRoot{}, ErrPolicyUnavailable
	}
	root, valid := sealedRoot(stored)
	if !valid {
		return sealedSigningRoot{}, ErrPolicyUnavailable
	}
	return root, nil
}

// sealedRoot reports false for a row that holds no usable sealed key, as a
// retired one does not.
func sealedRoot(stored policydb.PolicySigningRoot) (sealedSigningRoot, bool) {
	if stored.Epoch <= 0 || stored.WrappingKeyVersion <= 0 || stored.WrappingKeyVersion > math.MaxUint32 {
		return sealedSigningRoot{}, false
	}
	root := sealedSigningRoot{
		Epoch: uint64(stored.Epoch), PublicKey: append([]byte(nil), stored.PublicKey...),
		Fingerprint: append([]byte(nil), stored.PublicKeyFingerprint...), WrappingKeyVersion: uint32(stored.WrappingKeyVersion),
		Nonce: append([]byte(nil), stored.Nonce...), Ciphertext: append([]byte(nil), stored.Ciphertext...), Tag: append([]byte(nil), stored.Tag...),
	}
	return root, validSealedSigningRoot(root)
}

// policySigner is one opened signing key.
type policySigner struct {
	root sealedSigningRoot
	key  *ecdsa.PrivateKey
}

func (service *Service) openSigner(ctx context.Context, queries *policydb.Queries, instanceID uuid.UUID, epoch int64) (policySigner, error) {
	root, err := loadSigningRoot(ctx, queries, instanceID, epoch)
	if err != nil {
		return policySigner{}, err
	}
	key, err := openSigningRoot(ctx, service.keys, instanceID, root)
	if err != nil {
		return policySigner{}, ErrPolicyUnavailable
	}
	return policySigner{root: root, key: key}, nil
}

func policyInstance(row policydb.LockPolicyInstanceRow) (uuid.UUID, string, error) {
	if !row.InstanceID.Valid || !row.PublicOrigin.Valid || row.PublicOrigin.String == "" {
		return uuid.Nil, "", ErrPolicyUnavailable
	}
	return uuid.UUID(row.InstanceID.Bytes), row.PublicOrigin.String, nil
}

// policyAgentOrigin is independent of browser identity. An unbound
// instance cannot record an enrolment entitlement or issue a bootstrap.
func policyAgentOrigin(ctx context.Context, queries *policydb.Queries) (string, error) {
	origin, err := queries.GetPolicyAgentOrigin(ctx)
	if err != nil || !origin.Valid || origin.String == "" {
		return "", ErrPolicyUnavailable
	}
	return origin.String, nil
}

func pgUUID(value uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }

func pgTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

func policyTimestampAfter(value pgtype.Timestamptz, now time.Time) bool {
	return value.Valid && value.InfinityModifier == pgtype.Finite && value.Time.After(now)
}
