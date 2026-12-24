package capture

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

func TestSettingsWindowBoundaryAndInactiveBuild(t *testing.T) {
	previous := BuildSourceSHA
	BuildSourceSHA = strings.Repeat("b", 40)
	t.Cleanup(func() { BuildSourceSHA = previous })
	now := time.Date(2026, 10, 8, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Private test directory requires owner traversal, unlike a regular file.
		t.Fatal(err)
	}
	values := map[string]string{"BREWMDM_MDM_CAPTURE_UNTIL": now.Add(time.Hour).Format(time.RFC3339), "BREWMDM_MDM_CAPTURE_DIR": directory}
	lookup := func(key string) (string, bool) { value, set := values[key]; return value, set }
	if _, err := LoadSettings(lookup, now); err != nil {
		t.Fatalf("exactly 60 minutes refused: %v", err)
	}
	values["BREWMDM_MDM_CAPTURE_UNTIL"] = now.Add(time.Hour + time.Second).Format(time.RFC3339)
	if _, err := LoadSettings(lookup, now); err == nil {
		t.Fatal("over 60 minutes accepted")
	}
	BuildSourceSHA = "unknown"
	values["BREWMDM_MDM_CAPTURE_UNTIL"] = now.Format(time.RFC3339)
	settings, err := LoadSettings(lookup, now)
	if err != nil || !settings.Until.IsZero() {
		t.Fatal("exact expiry was not off")
	}
	disabled, err := New(Settings{}, nil)
	if err != nil || disabled != nil {
		t.Fatal("disarmed unknown local build did not work")
	}
	expired, err := New(Settings{Until: time.Now().Add(-time.Second), Directory: directory}, nil)
	if err != nil || expired != nil {
		t.Fatal("expired capture did not stay off")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("inactive capture touched disk")
	}
}

func TestInactiveAndUserChannelHooksPreserveLifecycleOutcome(t *testing.T) {
	sentinel := errors.New("fixture lifecycle error")
	calls := 0
	next := func() error { calls++; return sentinel }
	var disabled *Capture
	if err := disabled.Authenticate(context.Background(), nil, nil, next); err != sentinel || calls != 1 { //nolint:errorlint // The disarmed hook must return the exact lifecycle error without wrapping.
		t.Fatal("nil capture changed lifecycle")
	}
	expired := &Capture{settings: Settings{Until: time.Now().Add(-time.Minute)}, now: time.Now, key: []byte("ephemeral"), authenticate: []byte("redacted")}
	if err := expired.Authenticate(context.Background(), nil, nil, next); err != sentinel || calls != 2 || !expired.done || expired.key != nil || expired.authenticate != nil { //nolint:errorlint // Expiry must preserve exact lifecycle error identity.
		t.Fatal("expired capture changed lifecycle or retained material")
	}
	user := &Capture{settings: Settings{Until: time.Now().Add(time.Minute)}, now: time.Now}
	if err := user.Authenticate(context.Background(), &mdm.Enrollment{UDID: "fixture-device", UserID: "fixture-user"}, nil, next); err != sentinel || calls != 3 || user.channel != "" { //nolint:errorlint // An excluded user channel must preserve exact lifecycle error identity.
		t.Fatal("user channel was captured or lifecycle changed")
	}
}

func TestMalformedSensitiveScalarRefusesWithoutOutput(t *testing.T) {
	for _, field := range []string{"UDID", "ICCID", "EID", "BluetoothMAC", "PhoneNumber", "UserID"} {
		for _, value := range []any{true, uint64(123)} {
			raw, err := plist.Marshal(map[string]any{field: value, "MessageType": "Authenticate"})
			if err != nil {
				t.Fatal(err)
			}
			output, keys, err := redact(raw, bytes.Repeat([]byte{1}, 32))
			if err == nil || output != nil || keys != nil {
				t.Fatal("unexpected sensitive scalar did not fail closed")
			}
		}
	}
	for _, raw := range [][]byte{nil, []byte("not a plist"), bytes.Repeat([]byte{'x'}, (1<<20)+1)} {
		output, _, err := redact(raw, bytes.Repeat([]byte{1}, 32))
		if err == nil || output != nil {
			t.Fatal("malformed or oversized plist did not fail closed")
		}
	}
}
