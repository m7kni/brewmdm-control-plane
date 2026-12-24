package runtimesettings

import (
	"errors"
	"testing"
)

func TestADEConsolePollAndFullFetchSettings(t *testing.T) {
	for _, tc := range []struct {
		key, unit        string
		minimum, maximum int64
		shipped          int64
	}{
		{"mdm.ade.syncIntervalSeconds", UnitSeconds, 900, 3600, 3600},
		{"mdm.ade.fullSyncIntervalDays", "", 1, 7, 7},
	} {
		t.Run(tc.key, func(t *testing.T) {
			definition, ok := Shipped.Lookup(tc.key)
			if !ok {
				t.Fatal("missing from the console settings registry")
			}
			if definition.Group != "automated-device-enrolment" || definition.Unit != tc.unit || string(definition.Default()) != string(mustJSON(tc.shipped)) {
				t.Fatalf("wrong console group, unit or shipped default: %s / %q / %s", definition.Group, definition.Unit, definition.Default())
			}
			for _, good := range []int64{tc.minimum, tc.maximum} {
				if raw, err := definition.Canonical(mustJSON(good)); err != nil || string(raw) != string(mustJSON(good)) {
					t.Errorf("console rejected valid value %d: %v", good, err)
				}
			}
			for _, bad := range []int64{tc.minimum - 1, tc.maximum + 1} {
				if _, err := definition.Canonical(mustJSON(bad)); !errors.Is(err, ErrInvalidValue) {
					t.Errorf("console accepted out-of-range value %d: %v", bad, err)
				}
			}
		})
	}
}
