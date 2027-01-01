package audit

import (
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	MDMProfileRevisionValuesRead FoundationEventName = "mdm.profile.revision-values-read"
	MDMEffectiveValuesRead       FoundationEventName = "mdm.configuration.effective-values-read"
)

// Only identifiers reach this event. The subject is a profile for a
// comparison and an enrolment for the effective configuration.
type configurationView struct {
	name                     FoundationEventName
	actor, subject, from, to uuid.UUID
}

func (configurationView) auditEntry() {}
func NewProfileRevisionValuesRead(actor, profile, from, to uuid.UUID) (Entry, error) {
	e := configurationView{MDMProfileRevisionValuesRead, actor, profile, from, to}
	_, err := e.record()
	return e, err
}
func NewEffectiveValuesRead(actor, enrolment uuid.UUID) (Entry, error) {
	e := configurationView{name: MDMEffectiveValuesRead, actor: actor, subject: enrolment}
	_, err := e.record()
	return e, err
}
func (e configurationView) record() (postgresAuditRecord, error) {
	if e.actor == uuid.Nil || e.subject == uuid.Nil {
		return postgresAuditRecord{}, errors.New("invalid configuration view subject or actor")
	}
	data := []byte(`{"schemaVersion":1}`)
	switch e.name {
	case MDMProfileRevisionValuesRead:
		if e.from == uuid.Nil || e.to == uuid.Nil {
			return postgresAuditRecord{}, errors.New("invalid profile revision pair")
		}
		var err error
		data, err = json.Marshal(struct {
			SchemaVersion int       `json:"schemaVersion"`
			From          uuid.UUID `json:"fromRevisionId"`
			To            uuid.UUID `json:"toRevisionId"`
		}{1, e.from, e.to})
		if err != nil {
			return postgresAuditRecord{}, err
		}
	case MDMEffectiveValuesRead:
	default:
		return postgresAuditRecord{}, errors.New("invalid configuration view")
	}
	return postgresAuditRecord{eventType: string(e.name), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, subject: pgtype.UUID{Bytes: e.subject, Valid: true}, data: data}, nil
}
