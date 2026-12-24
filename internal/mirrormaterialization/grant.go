package mirrormaterialization

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/google/uuid"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func mintAdmissionGrant(ctx context.Context, tx Transaction, epoch int64, request AdmissionRequest, authority AgentAuthority, operation OperationAdmission, record MaterialisationRecord, now time.Time) ([]byte, *admissionGrantAudit, error) {
	// Round down to whole seconds: the wire grant must not outlive any of
	// the authority that the transaction just checked.
	issued := now.Truncate(time.Second)
	deadline := issued.Add(time.Duration(protocol.HomebrewMirrorArtefactAdmissionGrantV1MaximumLifetimeSeconds) * time.Second)
	for _, bound := range []time.Time{operation.OperationExpiresAt, operation.LeaseExpiresAt, record.ValidUntil, authority.SessionIdleExpiresAt, authority.SessionAbsoluteExpiresAt} {
		if bound.Before(deadline) {
			deadline = bound
		}
	}
	expires := deadline.Truncate(time.Second)
	if epoch <= 0 || issued.Unix() < 0 || !expires.After(issued) {
		return nil, nil, ErrUnavailable
	}
	kind := protocol.HomebrewMirrorArtefactAdmissionGrantV1OperationInstall
	if operation.CommandKind == "homebrew-upgrade" {
		kind = protocol.HomebrewMirrorArtefactAdmissionGrantV1OperationUpgrade
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	grant := protocol.HomebrewMirrorArtefactAdmissionGrantV1{
		SchemaID: protocol.HomebrewMirrorArtefactAdmissionGrantV1SchemaID, ProtocolVersion: protocol.HomebrewMirrorArtefactAdmissionGrantV1ProtocolVersion,
		GrantID: id.String(), InstanceID: authority.InstanceID, DeviceID: authority.EndpointID,
		OperationID: request.OperationID, DeliveryAttemptID: request.DeliveryAttemptID, OfferDigest: request.OfferDigest, Operation: kind,
		MaterialisationJobID: request.MaterialisationJobID, MaterialisationJobDigest: request.MaterialisationJobDigest,
		AssignmentID: request.AssignmentID, AssignmentRevision: request.AssignmentRevision, AssignmentDigest: request.AssignmentDigest,
		MaterialisationPlanID: request.MaterialisationPlanID, MaterialisationPlanDigest: request.MaterialisationDigest,
		FormulaName: request.FormulaName, BottleTag: request.BottleTag, ArtefactSHA256: request.ArtefactSHA256, MirrorURL: request.MirrorURL,
		SigningKeyEpoch: uint64(epoch), IssuedAt: uint64(issued.Unix()), ExpiresAt: uint64(expires.Unix()), // #nosec G115 -- checked positive epoch and ordered non-negative timestamps above.
	}
	grant.Signature, err = tx.SignAdmissionGrant(ctx, epoch, grant)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	encoded, err := protocol.EncodeHomebrewMirrorArtefactAdmissionGrantV1(grant)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	// Reading the signing root can itself wait. Do not record a grant whose
	// entire lifetime elapsed during signing, or admit an expired session.
	finished, err := tx.DatabaseNow(ctx)
	if err != nil || finished.IsZero() {
		return nil, nil, ErrUnavailable
	}
	if !authority.SessionLiveAt(finished) {
		return nil, nil, ErrUnauthorized
	}
	if !expires.After(finished) {
		return nil, nil, ErrUnavailable
	}
	return encoded, &admissionGrantAudit{ID: id, SigningKeyEpoch: epoch, IssuedAt: issued, ExpiresAt: expires, Digest: sha256.Sum256(encoded)}, nil
}
