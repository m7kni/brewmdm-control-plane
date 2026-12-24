package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// GitGroupProposal records the intent to publish, and again the resulting pull request.
const GitGroupProposal FoundationEventName = "fleet-config.group.proposal"

type gitProposalEntry struct {
	actor, subject uuid.UUID
	Kind           string    `json:"kind,omitempty"`
	SchemaVersion  int       `json:"schemaVersion"`
	Proposal       uuid.UUID `json:"proposalId"`
	Base           string    `json:"baseCommit"`
	Target         string    `json:"target"`
	Number         int64     `json:"pullRequest,omitempty"`
}

func (gitProposalEntry) auditEntry() {}

// NewGitProposal takes a zero number before the first write to GitHub.
// Proposal identifies the branch across both events, even if publication fails.
func NewGitProposal(actor, subject, proposal uuid.UUID, kind, base, target string, number int64) (Entry, error) {
	if actor == uuid.Nil || subject == uuid.Nil || proposal == uuid.Nil || !fleetConfigRevision.MatchString(base) || (target != "base" && target != "preprod" && target != "prod") || number < 0 {
		return nil, errors.New("invalid Git proposal")
	}
	switch kind {
	case "DynamicGroup":
		kind = "" // Keep the original group event shape.
	case "PackageAssignment", "AppStoreAssignment":
	default:
		return nil, errors.New("invalid Git proposal kind")
	}
	return gitProposalEntry{actor, subject, kind, 1, proposal, base, target, number}, nil
}

func (e gitProposalEntry) record() (postgresAuditRecord, error) {
	event := string(GitGroupProposal)
	if e.Kind != "" {
		event = "fleet-config.assignment.proposal"
	}
	data, err := json.Marshal(e)
	return postgresAuditRecord{eventType: event, actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.subject, Valid: true}, data: data}, err
}
