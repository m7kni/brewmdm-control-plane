package audit

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestMigrationWaveFactsCarryOnlyWhatTheirEventAdmits(t *testing.T) {
	t.Parallel()
	base := MDMMigrationWave{Actor: uuid.New(), Session: uuid.New(), Wave: uuid.New(), Revision: 3, At: time.Now().UTC()}
	with := func(change func(*MDMMigrationWave)) MDMMigrationWave {
		fact := base
		change(&fact)
		return fact
	}
	for name, test := range map[string]struct {
		fact MDMMigrationWave
		want map[string]any // beyond schemaVersion, waveId and revision; nil means refused
	}{
		"created":                {with(func(f *MDMMigrationWave) { f.Event, f.Name = MDMMigrationWaveCreated, "Pilot" }), map[string]any{"name": "Pilot", "sessionId": base.Session.String()}},
		"updated without a name": {with(func(f *MDMMigrationWave) { f.Event = MDMMigrationWaveUpdated }), nil},
		"closed":                 {with(func(f *MDMMigrationWave) { f.Event = MDMMigrationWaveClosed }), map[string]any{"sessionId": base.Session.String()}},
		"added":                  {with(func(f *MDMMigrationWave) { f.Event, f.DeviceCount = MDMMigrationWaveDevicesAdded, 2 }), map[string]any{"deviceCount": 2.0, "sessionId": base.Session.String()}},
		"added naming serial numbers": {with(func(f *MDMMigrationWave) {
			f.Event, f.DeviceCount, f.SerialNumbers = MDMMigrationWaveDevicesAdded, 1, []string{"SYNTHETIC1"}
		}), nil},
		"removed": {with(func(f *MDMMigrationWave) {
			f.Event, f.SerialNumbers = MDMMigrationWaveDevicesRemoved, []string{"SYNTHETIC1", "SYNTHETIC2"}
		}), map[string]any{"deviceCount": 2.0, "serialNumbers": []any{"SYNTHETIC1", "SYNTHETIC2"}, "sessionId": base.Session.String()}},
		"removed nothing": {with(func(f *MDMMigrationWave) { f.Event = MDMMigrationWaveDevicesRemoved }), nil},
		"two actors": {with(func(f *MDMMigrationWave) {
			f.Event, f.AgentCredential, f.AgentUse = MDMMigrationWaveClosed, uuid.New(), uuid.New()
		}), nil},
		"no revision": {with(func(f *MDMMigrationWave) { f.Event, f.Revision = MDMMigrationWaveClosed, 0 }), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			entry, err := NewMDMMigrationWave(test.fact)
			if test.want == nil {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			record, err := postgresEvent(entry)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(record.data, &got); err != nil {
				t.Fatal(err)
			}
			test.want["schemaVersion"], test.want["waveId"], test.want["revision"] = 1.0, base.Wave.String(), 3.0
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(test.want)
			if string(gotJSON) != string(wantJSON) {
				t.Fatalf("data = %s, want %s", gotJSON, wantJSON)
			}
		})
	}
}
