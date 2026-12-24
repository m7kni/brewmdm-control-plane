package audit

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Migration wave facts (#4374). The subject is the wave. The database admits
// the wave's revision, its name when it is saved, how many devices were added
// or removed, and the serial numbers of removed devices.
const (
	// MDMMigrationWaveCreated is a person creating a wave.
	MDMMigrationWaveCreated FoundationEventName = "mdm.migration-wave.created"
	// MDMMigrationWaveUpdated is a person changing a wave's details.
	MDMMigrationWaveUpdated FoundationEventName = "mdm.migration-wave.updated"
	// MDMMigrationWaveClosed is a person closing a wave.
	MDMMigrationWaveClosed FoundationEventName = "mdm.migration-wave.closed"
	// MDMMigrationWaveDevicesAdded is a person adding devices to a wave.
	MDMMigrationWaveDevicesAdded FoundationEventName = "mdm.migration-wave.devices-added"
	// MDMMigrationWaveDevicesRemoved is a person removing devices from a wave.
	MDMMigrationWaveDevicesRemoved FoundationEventName = "mdm.migration-wave.devices-removed"
)

// MDMMigrationWave is one migration wave fact. Event selects which optional
// fields apply; NewMDMMigrationWave validates the combination.
type MDMMigrationWave struct {
	Event           FoundationEventName
	Actor           uuid.UUID
	Session         uuid.UUID
	AgentCredential uuid.UUID // token ID of an agent grant, instead of Session
	AgentUse        uuid.UUID // the exact admitted grant use, with AgentCredential
	Wave            uuid.UUID
	Revision        int64    // the wave's revision after the write
	Name            string   // created and updated only
	DeviceCount     int      // devices added only
	SerialNumbers   []string // devices removed only
	At              time.Time
}

type mdmMigrationWaveEntry struct{ fact MDMMigrationWave }

func (mdmMigrationWaveEntry) auditEntry() {}

// NewMDMMigrationWave validates the closed fact set.
func NewMDMMigrationWave(fact MDMMigrationWave) (Entry, error) {
	fact.SerialNumbers = slices.Clone(fact.SerialNumbers)
	if !validMDMMigrationWave(fact) {
		return nil, errors.New("invalid migration wave audit")
	}
	return mdmMigrationWaveEntry{fact}, nil
}

func validMDMMigrationWave(f MDMMigrationWave) bool {
	if f.Actor == uuid.Nil || f.Wave == uuid.Nil || f.Revision < 1 || !validAuditOccurredAt(f.At) ||
		(f.Session == uuid.Nil) == (f.AgentCredential == uuid.Nil) || (f.AgentUse != uuid.Nil) != (f.AgentCredential != uuid.Nil) {
		return false
	}
	named, added, removed := f.Name != "", f.DeviceCount > 0, len(f.SerialNumbers) > 0
	if f.DeviceCount < 0 || slices.Contains(f.SerialNumbers, "") {
		return false
	}
	switch f.Event {
	case MDMMigrationWaveCreated, MDMMigrationWaveUpdated:
		return named && !added && !removed
	case MDMMigrationWaveClosed:
		return !named && !added && !removed
	case MDMMigrationWaveDevicesAdded:
		return !named && added && !removed
	case MDMMigrationWaveDevicesRemoved:
		return !named && !added && removed
	default:
		return false
	}
}

func (e mdmMigrationWaveEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validMDMMigrationWave(f) {
		return postgresAuditRecord{}, errors.New("invalid migration wave audit")
	}
	data := map[string]any{"schemaVersion": 1, "waveId": f.Wave.String(), "revision": f.Revision}
	if f.AgentCredential != uuid.Nil {
		data["agentCredentialId"], data["agentUseId"] = f.AgentCredential.String(), f.AgentUse.String()
	} else {
		data["sessionId"] = f.Session.String()
	}
	switch f.Event {
	case MDMMigrationWaveCreated, MDMMigrationWaveUpdated:
		data["name"] = f.Name
	case MDMMigrationWaveDevicesAdded:
		data["deviceCount"] = f.DeviceCount
	case MDMMigrationWaveDevicesRemoved:
		data["deviceCount"], data["serialNumbers"] = len(f.SerialNumbers), f.SerialNumbers
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(f.Event), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, subject: pgtype.UUID{Bytes: f.Wave, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
