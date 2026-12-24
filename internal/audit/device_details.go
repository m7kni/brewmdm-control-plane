package audit

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// DeviceDetailsChanged is one device's operator details changing (#1576). The
// device is the subject and the console user the actor. The fact names the
// fields that changed and never their values.
const DeviceDetailsChanged FoundationEventName = "device.details.changed"

// The sources of a details change.
const (
	DeviceDetailsSourceConsole = "console"
	DeviceDetailsSourceImport  = "import"
)

// deviceDetailFields is the closed field vocabulary, sorted.
var deviceDetailFields = []string{"assetTag", "custodian", "department", "leaseEnd", "location", "logicalName", "notes", "orderNumber", "price", "purchaseDate", "supplier", "tags", "warrantyEnd"}

// DeviceDetails is one such fact. Import is set exactly when the source is an
// import. Fields is sorted, distinct and not empty.
type DeviceDetails struct {
	Actor  uuid.UUID
	Device uuid.UUID
	Source string
	Import uuid.UUID
	Fields []string
	At     time.Time
}

type deviceDetailsEntry struct{ fact DeviceDetails }

func (deviceDetailsEntry) auditEntry() {}

// NewDeviceDetails validates the closed fact set.
func NewDeviceDetails(fact DeviceDetails) (Entry, error) {
	fact.Fields = slices.Clone(fact.Fields)
	if !validDeviceDetails(fact) {
		return nil, errors.New("invalid device details audit")
	}
	return deviceDetailsEntry{fact}, nil
}

func validDeviceDetails(f DeviceDetails) bool {
	if f.Actor == uuid.Nil || f.Device == uuid.Nil || !validAuditOccurredAt(f.At) || len(f.Fields) == 0 {
		return false
	}
	if f.Source != DeviceDetailsSourceConsole && f.Source != DeviceDetailsSourceImport || (f.Source == DeviceDetailsSourceImport) != (f.Import != uuid.Nil) {
		return false
	}
	for i, field := range f.Fields {
		if !slices.Contains(deviceDetailFields, field) || (i > 0 && f.Fields[i-1] >= field) {
			return false
		}
	}
	return true
}

func (e deviceDetailsEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validDeviceDetails(f) {
		return postgresAuditRecord{}, errors.New("invalid device details audit")
	}
	data := map[string]any{"schemaVersion": 1, "source": f.Source, "fields": f.Fields}
	if f.Source == DeviceDetailsSourceImport {
		data["importId"] = f.Import.String()
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(DeviceDetailsChanged), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, subject: pgtype.UUID{Bytes: f.Device, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
