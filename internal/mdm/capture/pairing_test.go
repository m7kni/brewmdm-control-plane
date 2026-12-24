package capture

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// This boundary test deliberately exercises simultaneous Authenticate callbacks
// in one runtime. The separate signed-HTTP test covers the real lifecycle/queue
// handlers. Neither test claims globally-first ordering across deployments.
func TestSimultaneousSelectionPairingAndExpiry(t *testing.T) {
	previous := BuildSourceSHA
	BuildSourceSHA = strings.Repeat("c", 40)
	t.Cleanup(func() { BuildSourceSHA = previous })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	pool := harness.ApplicationPool()
	t.Run("simultaneous-selection-and-pairing", func(t *testing.T) {
		evidence, directory := newBoundaryCapture(t, pool)
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		start := make(chan struct{})
		outcomes := make(chan error, 2)
		var callbacks atomic.Int32
		for _, channel := range []string{"concurrent-a", "concurrent-b"} {
			raw := boundaryMessage(t, map[string]any{"UDID": channel, "MessageType": "Authenticate", "ProductName": "iPhone17,1"})
			go func(channel string, raw []byte) {
				<-start
				callbacks.Add(1)
				outcome, err := boundaryAuthenticate(bounded, pool, channel)
				if err == nil {
					evidence.ObserveAuthenticate(bounded, outcome, raw)
				}
				outcomes <- err
			}(channel, raw)
		}
		close(start)
		for range 2 {
			select {
			case err := <-outcomes:
				if err != nil {
					t.Fatal(err)
				}
			case <-bounded.Done():
				t.Fatal("concurrent Authenticate exceeded bound")
			}
		}
		if callbacks.Load() != 2 {
			t.Fatal("capture changed lifecycle callback count")
		}
		selected := evidence.channel
		if selected != "concurrent-a" && selected != "concurrent-b" {
			t.Fatal("no eligible channel selected")
		}
		assertBoundaryFiles(t, directory, 0)
		start = make(chan struct{})
		finished := make(chan struct{}, 6)
		for _, channel := range []string{"concurrent-a", "concurrent-b", "concurrent-a", "concurrent-b", "concurrent-a", "concurrent-b"} {
			commandID := "command-" + channel
			raw := boundaryMessage(t, map[string]any{"UDID": channel, "CommandUUID": commandID, "Status": "Acknowledged", "QueryResponses": map[string]any{"UDID": channel, "ProductName": "iPhone17,1"}})
			go func(channel, commandID string, raw []byte) {
				<-start
				evidence.DeviceInformation(bounded, boundaryResult(bounded, t, pool, channel, commandID), raw)
				finished <- struct{}{}
			}(channel, commandID, raw)
		}
		close(start)
		for range 6 {
			select {
			case <-finished:
			case <-bounded.Done():
				t.Fatal("concurrent pairing exceeded bound")
			}
		}
		assertBoundaryFiles(t, directory, 3)
		entries, err := os.ReadDir(directory)
		if err != nil || len(entries) != 1 {
			t.Fatal("one arming directory expected")
		}
		var authenticate, reply map[string]any
		for name, target := range map[string]*map[string]any{"authenticate.plist": &authenticate, "device-information.plist": &reply} {
			raw, err := os.ReadFile(filepath.Join(directory, entries[0].Name(), name)) // #nosec G304 -- Fixed plist names in generated evidence under this test's private temporary directory.
			if err != nil {
				t.Fatal(err)
			}
			if err := plist.Unmarshal(raw, target); err != nil {
				t.Fatal(err)
			}
		}
		if authenticate["UDID"] != reply["UDID"] || authenticate["UDID"] != reply["QueryResponses"].(map[string]any)["UDID"] {
			t.Fatal("mixed-channel pair emitted")
		}
		if !strings.HasPrefix(authenticate["UDID"].(string), "hmac-sha256:") {
			t.Fatal("pair channel was not redacted")
		}
		if !evidence.done || evidence.key != nil || evidence.authenticate != nil {
			t.Fatal("completed capture retained material")
		}
	})
	for _, scenario := range []string{"expired-between-messages", "expired-before-first-write"} {
		t.Run(scenario, func(t *testing.T) {
			evidence, directory := newBoundaryCapture(t, pool)
			channel := "expiry-" + scenario
			raw := boundaryMessage(t, map[string]any{"UDID": channel, "MessageType": "Authenticate"})
			outcome, err := boundaryAuthenticate(ctx, pool, channel)
			if err != nil {
				t.Fatal(err)
			}
			evidence.ObserveAuthenticate(ctx, outcome, raw)
			if evidence.channel != channel {
				t.Fatal("armed Authenticate was not selected")
			}
			keyMemory, authMemory := evidence.key, evidence.authenticate
			if scenario == "expired-between-messages" {
				evidence.now = func() time.Time { return evidence.settings.Until }
			} else {
				evidence.persist = func(name string, body []byte) error {
					evidence.now = func() time.Time { return evidence.settings.Until }
					return evidence.write(name, body)
				}
			}
			reply := boundaryMessage(t, map[string]any{"UDID": channel, "CommandUUID": "expiry-command", "Status": "Acknowledged", "QueryResponses": map[string]any{"UDID": channel, "ProductName": "iPhone17,1"}})
			evidence.DeviceInformation(ctx, boundaryResult(ctx, t, pool, channel, "expiry-command"), reply)
			evidence.DeviceInformation(ctx, boundaryResult(ctx, t, pool, channel, "expiry-command"), reply)
			assertBoundaryFiles(t, directory, 0)
			if !evidence.done || evidence.key != nil || evidence.authenticate != nil || !bytes.Equal(keyMemory, make([]byte, len(keyMemory))) || !bytes.Equal(authMemory, make([]byte, len(authMemory))) {
				t.Fatal("expired pair retained capture material")
			}
		})
	}
}

func TestStageCaptureReservationRejectsInvalidExistingPath(t *testing.T) {
	previous := BuildSourceSHA
	BuildSourceSHA = strings.Repeat("c", 40)
	t.Cleanup(func() { BuildSourceSHA = previous })
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	now := time.Now()
	until := now.Add(30 * time.Minute).UTC().Truncate(time.Second)
	for _, name := range []string{"file", "symlink"} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Private fixture directory.
				t.Fatal(err)
			}
			reservation := filepath.Join(directory, "capture-"+until.Format("20060102T150405.000000000Z"))
			if name == "file" {
				if err := os.WriteFile(reservation, nil, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink(".", reservation); err != nil {
				t.Fatal(err)
			}
			// Use the existing stage renderer's new-channel environment shape.
			values := map[string]string{
				"BREWMDM_MDM_CAPTURE_UNTIL": until.Format(time.RFC3339),
				"BREWMDM_MDM_CAPTURE_DIR":   directory,
			}
			settings, err := LoadSettings(func(key string) (string, bool) {
				value, ok := values[key]
				return value, ok
			}, now)
			if err != nil {
				t.Fatalf("load synthetic stage window: %v", err)
			}
			evidence, err := New(settings, pool)
			t.Cleanup(func() { _ = evidence.Close() })
			if err == nil || evidence != nil {
				t.Fatal("stage capture started despite an invalid reservation path")
			}
			if strings.Contains(err.Error(), directory) {
				t.Fatal("reservation refusal leaks the capture path")
			}
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(reservation) || entries[0].IsDir() {
				t.Fatal("refused capture changed the reservation directory")
			}
		})
	}
}

func newBoundaryCapture(t *testing.T, pool *pgxpool.Pool) (*Capture, string) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Private test directory requires owner traversal, unlike a regular file.
		t.Fatal(err)
	}
	evidence, err := New(Settings{Until: time.Now().Add(30 * time.Minute).Truncate(time.Second), Directory: directory}, pool)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := evidence.Close(); err != nil {
			t.Error(err)
		}
	})
	return evidence, directory
}

func boundaryMessage(t *testing.T, message map[string]any) []byte {
	t.Helper()
	raw, err := plist.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertBoundaryFiles(t *testing.T, directory string, want int) {
	t.Helper()
	count := 0
	if err := filepath.WalkDir(directory, func(_ string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		count++
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm() != 0600 {
			return fmt.Errorf("capture output is not private")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("capture files=%d want=%d", count, want)
	}
}

// These isolated observer tests use explicit committed storage witnesses. The
// signed HTTP tests independently prove production producers and NULL handoff.
func boundaryAuthenticate(ctx context.Context, pool *pgxpool.Pool, channel string) (mdmboundary.AuthenticateOutcome, error) {
	generation := uuid.New()
	signer := [32]byte{42}
	_, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,$2)`, channel, generation)
	if err == nil {
		_, err = pool.Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, signer[:])
	}
	return mdmboundary.AuthenticateOutcome{Witness: mdmboundary.AuthenticationWitness{DeviceChannelID: channel, Generation: pgtype.UUID{Bytes: generation, Valid: true}, SignerSHA256: signer}}, err
}

func boundaryResult(ctx context.Context, t *testing.T, pool *pgxpool.Pool, channel, command string) mdmboundary.DeviceInformationOutcome {
	t.Helper()
	id := uuid.New()
	_, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'fixture-topic','fixture-push','00') ON CONFLICT(normalised_id) DO NOTHING`, id, channel)
	if err != nil {
		t.Fatal(err)
	}
	var stored pgtype.UUID
	var generation pgtype.UUID
	if err := pool.QueryRow(ctx, `SELECT e.id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id=$1`, channel).Scan(&stored, &generation); err != nil {
		t.Fatal(err)
	}
	return mdmboundary.DeviceInformationOutcome{Witness: mdmboundary.AuthenticationWitness{DeviceChannelID: channel, EnrolmentID: stored, Generation: generation, SignerSHA256: [32]byte{42}}, QueueID: uuid.New(), CommandID: uuid.New(), CommandUUID: command}
}
