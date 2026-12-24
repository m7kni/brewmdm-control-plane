package audit

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

const PackageLocalCommandReported FoundationEventName = "package.local-command.outcome"

// PackageLocalCommandOutcome is the closed evidence stored for a reported local command.
type PackageLocalCommandOutcome struct {
	CommandKind string `json:"commandKind"`
	Disposition string `json:"disposition"`
}

type packageLocalCommandEntry struct {
	device     uuid.UUID
	receivedAt time.Time
	outcome    PackageLocalCommandOutcome
}

// NewPackageLocalCommandReported projects a verified endpoint record. It uses
// the authenticated reporting device and the server receipt time, not the
// local caller's identity or clock. Untagged records produce no audit entry.
func NewPackageLocalCommandReported(device uuid.UUID, receivedAt time.Time, record contract.RecordV1) (Entry, error) {
	outcome, err := contract.ReadLocalCommandOutcomeV1(record)
	if err != nil || outcome == nil {
		return nil, err
	}
	if device == uuid.Nil || receivedAt.IsZero() {
		return nil, errors.New("local command audit source is invalid")
	}
	return packageLocalCommandEntry{
		device: device, receivedAt: receivedAt.UTC(),
		outcome: PackageLocalCommandOutcome{CommandKind: string(outcome.Kind), Disposition: outcome.Disposition},
	}, nil
}

func (packageLocalCommandEntry) auditEntry() {}

func (entry packageLocalCommandEntry) postgresRecord() (postgresAuditRecord, error) {
	data, err := json.Marshal(entry.outcome)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	device := pgtype.UUID{Bytes: entry.device, Valid: true}
	return postgresAuditRecord{
		eventType: string(PackageLocalCommandReported), actorDevice: device, subject: device,
		occurredAt: entry.receivedAt, data: data,
	}, nil
}
