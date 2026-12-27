package catalogue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cataloguedb"
)

// BrowserPolicyProposal is the saved draft and its publication status.
// The browser projection omits the administrator contact.
type BrowserPolicyProposal struct {
	ProposalID              string          `json:"proposalId"`
	RequestID               string          `json:"requestId"`
	Kind                    string          `json:"kind"`
	Identity                string          `json:"identity"`
	Status                  string          `json:"status"`
	BaseRevision            int64           `json:"baseRevision"`
	ActivatedPolicyRevision *int64          `json:"activatedPolicyRevision"`
	ProposedAt              int64           `json:"proposedAt"`
	Payload                 json.RawMessage `json:"payload"`
}

// ReadPolicyProposal reads a linked approved draft for callers who may read
// both catalogue requests and policy. It does not activate or rebase the draft.
func (service *PostgresBrowserService) ReadPolicyProposal(ctx context.Context, session auth.Session, proposalID string) (BrowserPolicyProposal, error) {
	if !canonicalid.Valid(proposalID) {
		return BrowserPolicyProposal{}, ErrInvalidRequest
	}
	var proposal BrowserPolicyProposal
	err := service.readAuthorized(ctx, session, func(ctx context.Context, tx pgx.Tx, _ *cataloguedb.Queries) error {
		var requestID pgtype.UUID
		var proposedAt pgtype.Timestamptz
		var payload []byte
		var baseIsCurrent, activationIsCurrent bool
		var activatedRevision pgtype.Int8
		err := tx.QueryRow(ctx, `
SELECT p.request_id, r.package_kind, r.package_identity, p.active_baseline_revision,
       p.proposed_at, p.canonical_payload,
       COALESCE(s.current_baseline_revision = p.active_baseline_revision, false),
       b.revision, COALESCE(s.current_baseline_revision = b.revision, false)
FROM catalogue_request_policy_proposals p
JOIN catalogue_requests r ON r.id = p.request_id AND r.proposed_policy_revision_id = p.id
LEFT JOIN policy_state s ON s.singleton
LEFT JOIN policy_baselines b ON b.id = p.id
WHERE p.id = $1 AND r.state = 'approved'`, canonicalUUID(proposalID)).Scan(
			&requestID, &proposal.Kind, &proposal.Identity, &proposal.BaseRevision, &proposedAt, &payload, &baseIsCurrent, &activatedRevision, &activationIsCurrent,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read approved request policy proposal: %w", err)
		}
		if !proposedAt.Valid || proposedAt.InfinityModifier != pgtype.Finite || !json.Valid(payload) || payload[0] != '{' {
			return ErrUnavailable
		}
		proposal.ProposalID = proposalID
		proposal.RequestID = uuidText(requestID)
		proposal.ProposedAt = proposedAt.Time.Unix()
		// A proposal can preserve the administrator contact on activation
		// without disclosing it through this read surface.
		var terms map[string]json.RawMessage
		if err := json.Unmarshal(payload, &terms); err != nil {
			return ErrUnavailable
		}
		delete(terms, "administratorContact")
		proposal.Payload, err = json.Marshal(terms)
		if err != nil {
			return ErrUnavailable
		}
		switch {
		case activatedRevision.Valid && activationIsCurrent:
			proposal.Status = "active"
			proposal.ActivatedPolicyRevision = &activatedRevision.Int64
		case activatedRevision.Valid:
			proposal.Status = "superseded"
			proposal.ActivatedPolicyRevision = &activatedRevision.Int64
		case baseIsCurrent:
			proposal.Status = "awaiting-activation"
		default:
			proposal.Status = "stale-base"
		}
		return nil
	}, authz.PolicyRead)
	if err != nil {
		return BrowserPolicyProposal{}, err
	}
	return proposal, nil
}
