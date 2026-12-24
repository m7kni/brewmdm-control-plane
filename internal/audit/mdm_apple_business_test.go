package audit

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAppleBusinessRequestNamesItsMigrationWave(t *testing.T) {
	t.Parallel()
	wave := uuid.New()
	for name, test := range map[string]struct {
		wave uuid.UUID
		want any
	}{
		"for a wave":     {wave, wave.String()},
		"without a wave": {uuid.Nil, nil},
	} {
		entry, err := NewMDMAppleBusinessActivityRequested(uuid.New(), uuid.New(), "CANCEL_MDM_MIGRATION", 2, time.Time{}, test.wave, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		record, err := entry.(mdmAppleBusinessActivityEntry).record()
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(record.data, &got); err != nil {
			t.Fatal(err)
		}
		if got["waveId"] != test.want || got["deviceCount"] != 2.0 {
			t.Errorf("%s: data = %v, want waveId %v", name, got, test.want)
		}
	}
}
