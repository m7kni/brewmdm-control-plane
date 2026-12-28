package policy

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// UbuntuUpdateKey reports whether the signing key epoch and public key
// fingerprint pinned on an Ubuntu host may still sign requests on this server.
// Epoch is zero when nothing may be signed, and hold names why (ScriptKeyUnknown,
// ScriptKeyRetired or ScriptKeyLost). A key that does not match or cannot sign
// is never substituted with another key.
//
// The answer holds until tx ends only if tx locks the policy state.
func UbuntuUpdateKey(ctx context.Context, tx pgx.Tx, keys WrappingKeyProvider, instanceID uuid.UUID, pinnedEpoch int64, pinnedFingerprint string) (epoch int64, hold string, err error) {
	if ctx == nil || tx == nil || instanceID == uuid.Nil {
		return 0, "", ErrPolicyUnavailable
	}
	if pinnedEpoch <= 0 || pinnedFingerprint == "" {
		return 0, ScriptKeyUnknown, nil
	}
	var state string
	var fingerprint []byte
	err = tx.QueryRow(ctx, `SELECT state, public_key_fingerprint FROM policy_signing_roots WHERE instance_id=$1 AND epoch=$2`, instanceID, pinnedEpoch).Scan(&state, &fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ScriptKeyUnknown, nil
	}
	if err != nil {
		return 0, "", ErrPolicyUnavailable
	}
	if base64.RawURLEncoding.EncodeToString(fingerprint) != pinnedFingerprint {
		return 0, ScriptKeyUnknown, nil
	}
	switch state {
	case signingRootActive:
		return pinnedEpoch, "", nil
	case signingRootRetiring:
		lost, err := lostKeys(ctx, tx, keys)
		if err != nil {
			return 0, "", err
		}
		if lost[pinnedEpoch] {
			return 0, ScriptKeyLost, nil
		}
		return pinnedEpoch, "", nil
	case signingRootRetired:
		return 0, ScriptKeyRetired, nil
	default:
		return 0, ScriptKeyUnknown, nil
	}
}

// UbuntuUpdateKey is the package function with this service's wrapping keys.
func (service *Service) UbuntuUpdateKey(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, pinnedEpoch int64, pinnedFingerprint string) (epoch int64, hold string, err error) {
	if service == nil || service.keys == nil || ctx == nil || tx == nil {
		return 0, "", ErrPolicyUnavailable
	}
	return UbuntuUpdateKey(ctx, tx, service.keys, instanceID, pinnedEpoch, pinnedFingerprint)
}

// SignUbuntuSecurityUpdate signs only the protocol's Ubuntu security update
// domain with the key at epoch if that key may still sign. The caller locks
// the policy state in tx so the key cannot retire before tx ends, and composed
// payload for the device it authenticated in that transaction.
func (service *Service) SignUbuntuSecurityUpdate(ctx context.Context, tx pgx.Tx, epoch int64, instanceID uuid.UUID, payload []byte) (string, error) {
	if service == nil || service.keys == nil || ctx == nil || tx == nil || epoch <= 0 || instanceID == uuid.Nil {
		return "", ErrPolicyUnavailable
	}
	preimage, err := protocol.BuildUbuntuSecurityUpdateSignedBytesV1(payload)
	if err != nil {
		return "", ErrPolicyUnavailable
	}
	// Never initialise or rotate key custody as a side effect of delivery.
	signer, err := service.openSigner(ctx, policydb.New(tx), instanceID, epoch)
	if err != nil {
		return "", err
	}
	return signPolicyBytes(signer.key, preimage)
}
