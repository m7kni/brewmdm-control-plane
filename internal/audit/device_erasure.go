package audit

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// DeviceErased is an Owner or Admin erasing one revoked device's record and
// collected data (#255). The person is the actor and the erased device the
// subject. The serial number, null when the device never reported one, is the
// only device content the fact keeps. Older audit events keep only the bare
// device id.
const DeviceErased FoundationEventName = "device.erased"

type deviceErasedEntry struct {
	actor  uuid.UUID
	device uuid.UUID
	serial string
	at     time.Time
}

func (deviceErasedEntry) auditEntry() {}

// NewDeviceErased records that actor erased device at the given database time.
// An empty serial means none was reported.
func NewDeviceErased(actor, device uuid.UUID, serial string, at time.Time) (Entry, error) {
	entry := deviceErasedEntry{actor: actor, device: device, serial: serial, at: at}
	if _, err := entry.record(); err != nil {
		return nil, err
	}
	return entry, nil
}

func (entry deviceErasedEntry) record() (postgresAuditRecord, error) {
	if entry.actor == uuid.Nil || entry.device == uuid.Nil || !validAuditOccurredAt(entry.at) ||
		!utf8.ValidString(entry.serial) || strings.ContainsRune(entry.serial, '\x00') {
		return postgresAuditRecord{}, errors.New("device erasure audit entry is invalid")
	}
	var serial *string
	if entry.serial != "" {
		serial = &entry.serial
	}
	data, err := json.Marshal(struct {
		SchemaVersion int     `json:"schemaVersion"`
		SerialNumber  *string `json:"serialNumber"`
	}{SchemaVersion: 1, SerialNumber: serial})
	if err != nil {
		return postgresAuditRecord{}, errors.New("device erasure audit entry is invalid")
	}
	return postgresAuditRecord{
		eventType: string(DeviceErased), actor: pgtype.UUID{Bytes: entry.actor, Valid: true},
		subject: pgtype.UUID{Bytes: entry.device, Valid: true}, occurredAt: entry.at, data: data,
	}, nil
}
