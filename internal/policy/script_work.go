package policy

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Why the server signs no script work for a Mac.
const (
	// ScriptKeyUnknown means the runner holds a key this server does not have.
	ScriptKeyUnknown = "key-unknown"
	// ScriptKeyRetired means the server stopped using the key the runner holds.
	ScriptKeyRetired = "key-retired"
	// ScriptKeyLost means the key the runner holds was replaced because the
	// server could not open it, and it still does not open.
	ScriptKeyLost = "key-lost"
)

// ScriptWorkKey returns the epoch of the key that signs one Mac's script work:
// the key its runner last reported, or until it reports one the key the Mac
// enrolled with. Epoch is zero when nothing may be signed. Hold then says why,
// and is empty for a Mac without a runner. The report comes from the Mac's
// service account, which may forge it, so it only chooses between keys that
// may still sign. A key that does not fit is never replaced by another one.
//
// keys tells a lost key from one that opens. With nil, every key before a change
// that was not signed counts as lost.
//
// The answer holds until tx ends only if tx locks the policy state.
func ScriptWorkKey(ctx context.Context, tx pgx.Tx, keys WrappingKeyProvider, device uuid.UUID) (epoch int64, hold string, err error) {
	queries := policydb.New(tx)
	enrolled, err := queries.GetPolicyDeviceSigningEpoch(ctx, pgconv.UUID(device))
	if err != nil {
		return 0, "", ErrPolicyUnavailable
	}
	key, err := queries.GetScriptRunnerKey(ctx, policydb.GetScriptRunnerKeyParams{EnrolledEpoch: enrolled, DeviceID: pgconv.UUID(device)})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", ErrPolicyUnavailable
	}
	switch key.State {
	case signingRootActive:
		return key.Epoch, "", nil
	case signingRootRetiring:
		lost, err := lostKeys(ctx, tx, keys)
		if err != nil {
			return 0, "", err
		}
		if lost[key.Epoch] {
			return 0, ScriptKeyLost, nil
		}
		return key.Epoch, "", nil
	case signingRootRetired:
		return 0, ScriptKeyRetired, nil
	default:
		return 0, ScriptKeyUnknown, nil
	}
}

// ScriptWorkKey is the package function with this service's wrapping keys.
func (service *Service) ScriptWorkKey(ctx context.Context, tx pgx.Tx, device uuid.UUID) (epoch int64, hold string, err error) {
	if service == nil || service.keys == nil || ctx == nil || tx == nil {
		return 0, "", ErrPolicyUnavailable
	}
	return ScriptWorkKey(ctx, tx, service.keys, device)
}

// SignScriptWork signs only the protocol's script work domain, with the key at
// epoch if that key may still sign. The caller locks the policy state in tx, so
// that the key cannot retire before tx ends, and composed payload for the device
// it authenticated in that transaction.
func (service *Service) SignScriptWork(ctx context.Context, tx pgx.Tx, epoch int64, instanceID uuid.UUID, payload []byte) (string, error) {
	if service == nil || service.keys == nil || ctx == nil || tx == nil || epoch <= 0 || instanceID == uuid.Nil {
		return "", ErrPolicyUnavailable
	}
	preimage, err := protocol.BuildScriptWorkSignedBytesV1(payload)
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

// PolicyRoot returns the public half of the active policy key. It is served to
// anyone, so it takes no lock and does not read the sealed private key.
func (service *Service) PolicyRoot(ctx context.Context) ([]byte, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return nil, ErrPolicyUnavailable
	}
	var instanceID uuid.UUID
	var origin string
	var epoch int64
	var publicKey []byte
	if err := service.pool.QueryRow(ctx, `SELECT i.instance_id, i.agent_origin, r.epoch, r.public_key
		FROM brewmdm_instance_identity i, policy_state s
		JOIN policy_signing_roots r ON r.epoch = s.active_signing_epoch AND r.state = 'active'
		WHERE i.singleton AND s.singleton AND r.instance_id = i.instance_id AND i.agent_origin IS NOT NULL`).Scan(&instanceID, &origin, &epoch, &publicKey); err != nil || epoch <= 0 {
		return nil, ErrPolicyUnavailable
	}
	document, err := protocol.EncodePolicyRootV1(protocol.PolicyRootV1{
		SchemaVersion: protocol.ScriptWorkV1FormatVersion, InstanceID: instanceID.String(), Origin: origin,
		SigningKeyEpoch: uint64(epoch), PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
	})
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	return document, nil
}
