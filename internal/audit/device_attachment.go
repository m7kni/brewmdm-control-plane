package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Device attachment facts (#2943 AC4). Each names the device as subject and
// records only the attachment ID, byte size and SHA-256 digest beside the
// browser session or agent credential that acted; file names and contents never
// enter the audit log.
const (
	DeviceAttachmentAdded   FoundationEventName = "device.attachment.added"
	DeviceAttachmentRemoved FoundationEventName = "device.attachment.removed"
)

// DeviceAttachment is one attachment lifecycle fact.
type DeviceAttachment struct {
	Event           FoundationEventName
	Actor           uuid.UUID
	Session         uuid.UUID
	AgentCredential uuid.UUID
	AgentUse        uuid.UUID
	Device          uuid.UUID
	Attachment      uuid.UUID
	ByteSize        int64
	SHA256          string
	At              time.Time
}

type deviceAttachmentEntry struct{ fact DeviceAttachment }

func (deviceAttachmentEntry) auditEntry() {}

// NewDeviceAttachment validates the closed fact set against the schema constraint.
func NewDeviceAttachment(fact DeviceAttachment) (Entry, error) {
	if !validDeviceAttachment(fact) {
		return nil, errors.New("invalid device attachment audit")
	}
	return deviceAttachmentEntry{fact}, nil
}

func validDeviceAttachment(f DeviceAttachment) bool {
	if (f.Event != DeviceAttachmentAdded && f.Event != DeviceAttachmentRemoved) ||
		f.Actor == uuid.Nil || f.Device == uuid.Nil || f.Attachment == uuid.Nil ||
		!validAuditOccurredAt(f.At) || f.ByteSize < 1 || !validLowerHexSHA256(f.SHA256) {
		return false
	}
	return (f.Session == uuid.Nil) != (f.AgentCredential == uuid.Nil) &&
		(f.AgentUse != uuid.Nil) == (f.AgentCredential != uuid.Nil)
}

func validLowerHexSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (e deviceAttachmentEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validDeviceAttachment(f) {
		return postgresAuditRecord{}, errors.New("invalid device attachment audit")
	}
	data := map[string]any{
		"schemaVersion": 1,
		"attachmentId":  f.Attachment.String(),
		"byteSize":      f.ByteSize,
		"sha256":        f.SHA256,
	}
	if f.AgentCredential != uuid.Nil {
		data["agentCredentialId"], data["agentUseId"] = f.AgentCredential.String(), f.AgentUse.String()
	} else {
		data["sessionId"] = f.Session.String()
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{
		eventType:  string(f.Event),
		actor:      pgtype.UUID{Bytes: f.Actor, Valid: true},
		subject:    pgtype.UUID{Bytes: f.Device, Valid: true},
		occurredAt: f.At,
		data:       encoded,
	}, nil
}
