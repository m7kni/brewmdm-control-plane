package audit

import (
	"encoding/json"
	"errors"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Portable macOS baseline facts. Each is a closed, value-free record: a binding
// revision number, published revision labels, a template name and a byte count.
// No constructor accepts a bound tenant value, a row key, a name or free text.
const (
	MDMBaselineBindingSaved FoundationEventName = "mdm.baseline.binding-saved"
	MDMBaselineBindingRead  FoundationEventName = "mdm.baseline.binding-read"
	MDMBaselineExportServed FoundationEventName = "mdm.baseline.export-served"
	MDMBaselineDiffServed   FoundationEventName = "mdm.baseline.diff-served"
)

// MDMBaselineMaxResponseBytes is the largest document size a fact may record.
const MDMBaselineMaxResponseBytes = 16 << 20

var mdmBaselineRevisionPattern = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}$`)

type mdmBaselineEntry struct {
	name            FoundationEventName
	actor           uuid.UUID
	bindingRevision int64
	revision, to    string
	template        string
	responseBytes   int64
}

func (mdmBaselineEntry) auditEntry() {}

// NewMDMBaselineBindingEvent records a binding revision save or read.
func NewMDMBaselineBindingEvent(name FoundationEventName, actorUserID string, bindingRevision int64) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || (name != MDMBaselineBindingSaved && name != MDMBaselineBindingRead) || bindingRevision < 1 {
		return nil, errors.New("baseline binding audit entry is invalid")
	}
	return mdmBaselineEntry{name: name, actor: actor, bindingRevision: bindingRevision}, nil
}

// NewMDMBaselineExportEvent records one served export of a published revision.
func NewMDMBaselineExportEvent(actorUserID, revision, template string, responseBytes int64) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || !mdmBaselineRevisionPattern.MatchString(revision) || (template != "laptop" && template != "server") || responseBytes < 0 || responseBytes > MDMBaselineMaxResponseBytes {
		return nil, errors.New("baseline export audit entry is invalid")
	}
	return mdmBaselineEntry{name: MDMBaselineExportServed, actor: actor, revision: revision, template: template, responseBytes: responseBytes}, nil
}

// NewMDMBaselineDiffEvent records one served diff between published revisions.
func NewMDMBaselineDiffEvent(actorUserID, from, to string, responseBytes int64) (Entry, error) {
	actor, err := parseCanonicalAuditUUID(actorUserID)
	if err != nil || !mdmBaselineRevisionPattern.MatchString(from) || !mdmBaselineRevisionPattern.MatchString(to) || responseBytes < 0 || responseBytes > MDMBaselineMaxResponseBytes {
		return nil, errors.New("baseline diff audit entry is invalid")
	}
	return mdmBaselineEntry{name: MDMBaselineDiffServed, actor: actor, revision: from, to: to, responseBytes: responseBytes}, nil
}

func (entry mdmBaselineEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil {
		return postgresAuditRecord{}, errors.New("baseline audit actor is required")
	}
	var data []byte
	var err error
	switch entry.name {
	case MDMBaselineBindingSaved, MDMBaselineBindingRead:
		if entry.bindingRevision < 1 {
			return postgresAuditRecord{}, errors.New("baseline binding audit entry is invalid")
		}
		data, err = json.Marshal(struct {
			SchemaVersion   int   `json:"schemaVersion"`
			BindingRevision int64 `json:"bindingRevision"`
		}{1, entry.bindingRevision})
	case MDMBaselineExportServed:
		if !mdmBaselineRevisionPattern.MatchString(entry.revision) || (entry.template != "laptop" && entry.template != "server") || entry.responseBytes < 0 || entry.responseBytes > MDMBaselineMaxResponseBytes {
			return postgresAuditRecord{}, errors.New("baseline export audit entry is invalid")
		}
		data, err = json.Marshal(struct {
			SchemaVersion int    `json:"schemaVersion"`
			Revision      string `json:"revision"`
			Template      string `json:"template"`
			ResponseBytes int64  `json:"responseBytes"`
		}{1, entry.revision, entry.template, entry.responseBytes})
	case MDMBaselineDiffServed:
		if !mdmBaselineRevisionPattern.MatchString(entry.revision) || !mdmBaselineRevisionPattern.MatchString(entry.to) || entry.responseBytes < 0 || entry.responseBytes > MDMBaselineMaxResponseBytes {
			return postgresAuditRecord{}, errors.New("baseline diff audit entry is invalid")
		}
		data, err = json.Marshal(struct {
			SchemaVersion int    `json:"schemaVersion"`
			From          string `json:"from"`
			To            string `json:"to"`
			ResponseBytes int64  `json:"responseBytes"`
		}{1, entry.revision, entry.to, entry.responseBytes})
	default:
		return postgresAuditRecord{}, errors.New("baseline audit entry is invalid")
	}
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(entry.name), actor: pgtype.UUID{Bytes: entry.actor, Valid: true}, data: data}, nil
}
