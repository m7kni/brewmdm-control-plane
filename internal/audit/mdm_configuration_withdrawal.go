package audit

import (
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// MDMConfigurationWithdrawn records one withdraw-from-all-targets operation:
// the closed audit record of a configuration leaving every direct, layer and
// cohort target together. The subject is the withdrawal receipt.
const MDMConfigurationWithdrawn FoundationEventName = "mdm.configuration.withdrawn"

const (
	ConfigurationKindDeclaration = "declaration"
	ConfigurationKindProfile     = "profile"
	// MaxConfigurationReferenceBytes bounds a profile PayloadIdentifier.
	MaxConfigurationReferenceBytes = 1024
	errInvalidMDMConfigurationText = "invalid MDM configuration withdrawal audit"
	// maxAuditCount keeps every count inside the nine digits the SQL shape admits.
	maxAuditCount = 999_999_999
)

// MDMConfigurationWithdrawal carries identifiers and counts only. It never
// holds a profile body, a payload, a device list or an acknowledgement reason.
type MDMConfigurationWithdrawal struct {
	Receipt        uuid.UUID
	Kind           string
	Reference      string
	Preview        uuid.UUID
	Devices        int
	DirectTargets  int
	LayerTargets   int
	CohortTargets  int
	PublicationRef uuid.UUID
	// DeadlineAcknowledgements is how many update-deadline extensions the actor
	// approved, with DeadlineMutationFingerprint naming the mutation they were
	// bound to. Both are zero values when the withdrawal needed none.
	DeadlineAcknowledgements    int
	DeadlineMutationFingerprint string
}

type mdmConfigurationWithdrawalEntry struct {
	actor uuid.UUID
	w     MDMConfigurationWithdrawal
	at    time.Time
}

func (mdmConfigurationWithdrawalEntry) auditEntry() {}

// NewMDMConfigurationWithdrawn refuses every combination the service cannot
// produce. A zero PublicationRef means no cohort grant existed.
func NewMDMConfigurationWithdrawn(actor uuid.UUID, withdrawal MDMConfigurationWithdrawal, at time.Time) (Entry, error) {
	e := mdmConfigurationWithdrawalEntry{actor, withdrawal, at}
	if !validMDMConfigurationWithdrawal(e) {
		return nil, errors.New(errInvalidMDMConfigurationText)
	}
	return e, nil
}

func validMDMConfigurationWithdrawal(e mdmConfigurationWithdrawalEntry) bool {
	w := e.w
	if e.actor == uuid.Nil || w.Receipt == uuid.Nil || w.Preview == uuid.Nil || !validAuditOccurredAt(e.at) {
		return false
	}
	if w.Reference == "" || len(w.Reference) > MaxConfigurationReferenceBytes || !utf8.ValidString(w.Reference) {
		return false
	}
	switch w.Kind {
	case ConfigurationKindDeclaration:
		if !canonicalid.Valid(w.Reference) {
			return false
		}
	case ConfigurationKindProfile:
	default:
		return false
	}
	if w.Devices < 0 || w.DirectTargets < 0 || w.LayerTargets < 0 || w.CohortTargets < 0 || w.DeadlineAcknowledgements < 0 || w.DeadlineAcknowledgements > maxAuditCount {
		return false
	}
	// The count and the fingerprint are given together or not at all.
	if (w.DeadlineAcknowledgements > 0) != (w.DeadlineMutationFingerprint != "") || (w.DeadlineMutationFingerprint != "" && !lowerHexDigest(w.DeadlineMutationFingerprint)) {
		return false
	}
	if (w.CohortTargets > 0) != (w.PublicationRef != uuid.Nil) {
		return false
	}
	// A device is counted only through a target. A group layer claim whose
	// composer attribution is empty is a target on no counted device.
	targets := w.DirectTargets + w.LayerTargets + w.CohortTargets
	return targets > 0 || w.Devices == 0
}

func postgresMDMConfigurationWithdrawal(e mdmConfigurationWithdrawalEntry) (postgresAuditRecord, error) {
	if !validMDMConfigurationWithdrawal(e) {
		return postgresAuditRecord{}, errors.New(errInvalidMDMConfigurationText)
	}
	w := e.w
	var publication *string
	if w.PublicationRef != uuid.Nil {
		text := w.PublicationRef.String()
		publication = &text
	}
	// The acknowledgement pair is additive and optional: absent unless the
	// withdrawal carried approvals, so earlier events keep their exact shape.
	var acknowledgements *int
	var acknowledgementFingerprint *string
	if w.DeadlineAcknowledgements > 0 {
		acknowledgements, acknowledgementFingerprint = &w.DeadlineAcknowledgements, &w.DeadlineMutationFingerprint
	}
	data, err := json.Marshal(struct {
		SchemaVersion               int     `json:"schemaVersion"`
		ConfigurationKind           string  `json:"configurationKind"`
		Configuration               string  `json:"configuration"`
		PreviewID                   string  `json:"previewId"`
		Devices                     int     `json:"devices"`
		DirectTargets               int     `json:"directTargets"`
		LayerTargets                int     `json:"layerTargets"`
		CohortTargets               int     `json:"cohortTargets"`
		PublicationID               *string `json:"publicationId"`
		DeadlineAcknowledgements    *int    `json:"deadlineAcknowledgements,omitempty"`
		DeadlineMutationFingerprint *string `json:"deadlineMutationFingerprint,omitempty"`
	}{1, w.Kind, w.Reference, w.Preview.String(), w.Devices, w.DirectTargets, w.LayerTargets, w.CohortTargets, publication, acknowledgements, acknowledgementFingerprint})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMConfigurationWithdrawn), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: w.Receipt, Valid: true}, occurredAt: e.at, data: data}, nil
}

// lowerHexDigest reports whether text is exactly 64 lowercase hexadecimal digits.
func lowerHexDigest(text string) bool {
	if len(text) != 64 {
		return false
	}
	for _, c := range text {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
