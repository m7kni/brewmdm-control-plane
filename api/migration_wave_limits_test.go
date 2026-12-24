package adminapi

import (
	"strings"
	"testing"
)

func TestMigrationWaveLimitsAreReadStrictly(t *testing.T) {
	t.Parallel()
	limits, err := MigrationWaveLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	want := MigrationWaveLimits{
		NameBytes: 120, NoteBytes: 2000, DeviceNoteBytes: 200, SerialNumberBytes: 127, DetailsStructureBytes: 1024, DevicesPerWave: 1000, OpenWaves: 100, ImportBytes: 262144,
		PageItems: 200, ScheduleMinimumLeadHours: 24, OverdueGraceHours: 24, AppleReadStaleHours: 24,
	}
	if limits != want {
		t.Fatalf("limits = %+v, want %+v", limits, want)
	}
	source := string(migrationWaveLimitsJSON)
	for name, raw := range map[string]string{
		"zero bound":     strings.Replace(source, "\"openWaves\": 100", "\"openWaves\": 0", 1),
		"missing bound":  strings.Replace(source, "  \"openWaves\": 100,\n", "", 1),
		"unknown member": strings.Replace(source, "{", "{\"unknown\": 1,", 1),
		"duplicate":      strings.Replace(source, "{", "{\"formatVersion\": 1,", 1),
		"version":        strings.Replace(source, "\"formatVersion\": 1", "\"formatVersion\": 2", 1),
		"trailing":       source + "{}",
	} {
		if raw == source {
			t.Fatalf("%s: the fixture did not change", name)
		}
		if _, err := parseMigrationWaveLimits([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
