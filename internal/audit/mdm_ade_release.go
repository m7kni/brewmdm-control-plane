package audit

import (
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// MDMADEReleaseTimedOut records that an ADE device was released from Setup
// Assistant because its profile hold reached the bound with items unmet (#279).
const MDMADEReleaseTimedOut FoundationEventName = "mdm.ade.release-timed-out"

// MDMADEReleaseUnmetProfilesLimit bounds the identifiers one event names;
// unmetProfileCount always carries the full count.
const MDMADEReleaseUnmetProfilesLimit = 32

// mdmADEReleaseProfileIdentifierRunes is the persisted identifier domain:
// mdm_profiles and mdm_profile_assignments hold it in varchar(1024), which
// counts characters, so a multi-byte identifier can exceed 1024 bytes.
const mdmADEReleaseProfileIdentifierRunes = 1024

type mdmADEReleaseTimedOutEntry struct {
	enrolment          uuid.UUID
	holdStartedAt      time.Time
	unmet              []string
	unmetCount         int
	compositionPending bool
	at                 time.Time
}

func (mdmADEReleaseTimedOutEntry) auditEntry() {}

// NewMDMADEReleaseTimedOut names what was still unmet when the hold expired.
// At least one profile must be unmet or the composition pending.
func NewMDMADEReleaseTimedOut(actor ServerActor, enrolment uuid.UUID, holdStartedAt time.Time, unmet []string, compositionPending bool, at time.Time) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	named := unmet
	if len(named) > MDMADEReleaseUnmetProfilesLimit {
		named = named[:MDMADEReleaseUnmetProfilesLimit]
	}
	e := mdmADEReleaseTimedOutEntry{enrolment: enrolment, holdStartedAt: holdStartedAt.UTC(), unmet: append([]string{}, named...), unmetCount: len(unmet), compositionPending: compositionPending, at: at}
	if _, err := e.record(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e mdmADEReleaseTimedOutEntry) record() (postgresAuditRecord, error) {
	if e.enrolment == uuid.Nil || !validAuditOccurredAt(e.at) || !validAuditOccurredAt(e.holdStartedAt) || e.holdStartedAt.After(e.at) || (e.unmetCount == 0 && !e.compositionPending) {
		return postgresAuditRecord{}, errors.New("invalid MDM ADE release timeout audit")
	}
	for _, identifier := range e.unmet {
		if identifier == "" || !utf8.ValidString(identifier) || utf8.RuneCountInString(identifier) > mdmADEReleaseProfileIdentifierRunes {
			return postgresAuditRecord{}, errors.New("invalid MDM ADE release timeout audit")
		}
	}
	data, err := json.Marshal(struct {
		SchemaVersion      int       `json:"schemaVersion"`
		HoldStartedAt      time.Time `json:"holdStartedAt"`
		UnmetProfiles      []string  `json:"unmetProfiles"`
		UnmetProfileCount  int       `json:"unmetProfileCount"`
		CompositionPending bool      `json:"compositionPending"`
	}{1, e.holdStartedAt, e.unmet, e.unmetCount, e.compositionPending})
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(MDMADEReleaseTimedOut), subject: pgtype.UUID{Bytes: e.enrolment, Valid: true}, occurredAt: e.at, data: data}, nil
}
