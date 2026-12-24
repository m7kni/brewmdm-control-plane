package policy

import (
	"context"

	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// SignMirrorAdmissionGrant signs only the protocol's mirror grant domain with
// the existing policy root. The caller holds the policy state lock for epoch
// in tx and has already authorised the exact endpoint operation in that tx.
func (service *Service) SignMirrorAdmissionGrant(ctx context.Context, tx pgx.Tx, epoch int64, grant protocol.HomebrewMirrorArtefactAdmissionGrantV1) (string, error) {
	if service == nil || service.keys == nil || ctx == nil || tx == nil || epoch <= 0 || grant.SigningKeyEpoch != uint64(epoch) { // #nosec G115 -- epoch is positive.
		return "", ErrPolicyUnavailable
	}
	instanceID, err := canonicalid.Read(grant.InstanceID)
	if err != nil {
		return "", ErrPolicyUnavailable
	}
	preimage, err := protocol.BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(grant)
	if err != nil {
		return "", ErrPolicyUnavailable
	}
	// Never initialise or rotate key custody as a side effect of admission.
	root, err := loadSigningRoot(ctx, policydb.New(tx), instanceID, epoch)
	if err != nil {
		return "", err
	}
	key, err := openSigningRoot(ctx, service.keys, instanceID, root)
	if err != nil {
		return "", ErrPolicyUnavailable
	}
	return signPolicyBytes(key, preimage)
}
