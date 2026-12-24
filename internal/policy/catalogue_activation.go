package policy

import (
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// RequireCatalogueActivationInTx takes the normal activation authority locks
// before the catalogue service locks the fleet baseline or replays a decision.
func RequireCatalogueActivationInTx(ctx context.Context, tx pgx.Tx, actor auth.Session) error {
	owner, err := parseCanonicalUUID(actor.UserID)
	if err != nil {
		return ErrActivationForbidden
	}
	request := ActivationRequest{ownerUserID: owner}
	if actor.AgentGrant != nil {
		request.agent = &actor
	} else {
		request.sessionID, err = parseCanonicalUUID(actor.ID)
		if err != nil {
			return ErrActivationForbidden
		}
	}
	_, _, err = lockActivationAuthority(ctx, tx, policydb.New(tx), request)
	return err
}

// ActivateCatalogueProposalInTx publishes the exact server-authored draft.
// Its ID becomes the immutable baseline ID, so a separately published baseline
// with the same package or payload cannot count as activation of the proposal.
func (service *Service) ActivateCatalogueProposalInTx(ctx context.Context, tx pgx.Tx, actor auth.Session, proposalID string, expectedRevision uint64, canonical []byte) (ActivationReceipt, error) {
	id, err := parseCanonicalUUID(proposalID)
	if err != nil || expectedRevision == 0 {
		return ActivationReceipt{}, ErrActivationInvalid
	}
	input := AuthoringInput{canonical: canonical}
	if err := json.Unmarshal(canonical, &input.payload); err != nil {
		return ActivationReceipt{}, ErrActivationInvalid
	}
	idempotency := sha256.Sum256([]byte("brewmdm.policy-activation.catalogue-proposal/v1:" + proposalID))
	fingerprint := sha256.Sum256(canonical)
	var request ActivationRequest
	if actor.AgentGrant != nil {
		request, err = NewAgentActivationRequest(actor, expectedRevision, idempotency[:], fingerprint[:], input)
	} else {
		request, err = NewActivationRequest(actor.UserID, actor.ID, expectedRevision, idempotency[:], fingerprint[:], input)
	}
	if err != nil {
		return ActivationReceipt{}, err
	}
	request.policyID = id
	return service.ActivateInTx(ctx, tx, request)
}
