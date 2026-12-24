package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
)

//go:embed migration-wave-limits.v1.json
var migrationWaveLimitsJSON []byte

// MigrationWaveLimits bound migration waves: the lists of serial numbers an
// administrator keeps while moving devices from another MDM.
// migration-wave-limits.v1.json is their only source.
type MigrationWaveLimits struct {
	NameBytes       int
	NoteBytes       int
	DeviceNoteBytes int
	// SerialNumberBytes is the width of the column every serial number is
	// stored in. Apple publishes no serial number grammar.
	SerialNumberBytes int
	// DetailsStructureBytes is what a request with a wave's own details may
	// hold besides its texts.
	DetailsStructureBytes int
	DevicesPerWave        int
	OpenWaves             int
	ImportBytes           int
	PageItems             int
	// ScheduleMinimumLeadHours is the shortest notice a scheduled migration
	// deadline may give.
	ScheduleMinimumLeadHours int
	// OverdueGraceHours is how long after its deadline a device that has not
	// arrived counts as failed.
	OverdueGraceHours int
	// AppleReadStaleHours is the age at which a wave's readiness warns about
	// the last complete read from Apple.
	AppleReadStaleHours int
}

// MigrationWaveLimitsV1 reads the embedded limits strictly.
func MigrationWaveLimitsV1() (MigrationWaveLimits, error) {
	return parseMigrationWaveLimits(migrationWaveLimitsJSON)
}

func parseMigrationWaveLimits(raw []byte) (MigrationWaveLimits, error) {
	invalid := errors.New("invalid migration wave limits")
	if duplicateJSONKeys(raw) {
		return MigrationWaveLimits{}, invalid
	}
	var document struct {
		FormatVersion            int `json:"formatVersion"`
		NameBytes                int `json:"nameBytes"`
		NoteBytes                int `json:"noteBytes"`
		DeviceNoteBytes          int `json:"deviceNoteBytes"`
		SerialNumberBytes        int `json:"serialNumberBytes"`
		DetailsStructureBytes    int `json:"detailsStructureBytes"`
		DevicesPerWave           int `json:"devicesPerWave"`
		OpenWaves                int `json:"openWaves"`
		ImportBytes              int `json:"importBytes"`
		PageItems                int `json:"pageItems"`
		ScheduleMinimumLeadHours int `json:"scheduleMinimumLeadHours"`
		OverdueGraceHours        int `json:"overdueGraceHours"`
		AppleReadStaleHours      int `json:"appleReadStaleHours"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || decoder.Decode(&struct{}{}) != io.EOF || document.FormatVersion != 1 {
		return MigrationWaveLimits{}, invalid
	}
	limits := MigrationWaveLimits{
		NameBytes:                document.NameBytes,
		NoteBytes:                document.NoteBytes,
		DeviceNoteBytes:          document.DeviceNoteBytes,
		SerialNumberBytes:        document.SerialNumberBytes,
		DetailsStructureBytes:    document.DetailsStructureBytes,
		DevicesPerWave:           document.DevicesPerWave,
		OpenWaves:                document.OpenWaves,
		ImportBytes:              document.ImportBytes,
		PageItems:                document.PageItems,
		ScheduleMinimumLeadHours: document.ScheduleMinimumLeadHours,
		OverdueGraceHours:        document.OverdueGraceHours,
		AppleReadStaleHours:      document.AppleReadStaleHours,
	}
	for _, bound := range []int{
		limits.NameBytes,
		limits.NoteBytes,
		limits.DeviceNoteBytes,
		limits.SerialNumberBytes,
		limits.DetailsStructureBytes,
		limits.DevicesPerWave,
		limits.OpenWaves,
		limits.ImportBytes,
		limits.PageItems,
		limits.ScheduleMinimumLeadHours,
		limits.OverdueGraceHours,
		limits.AppleReadStaleHours,
	} {
		if bound < 1 {
			return MigrationWaveLimits{}, invalid
		}
	}
	return limits, nil
}
