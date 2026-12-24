package capture

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCaptureCurrentnessAcceptanceAndOwnedWriterBuffers(t *testing.T) {
	previous := BuildSourceSHA
	BuildSourceSHA = strings.Repeat("e", 40)
	t.Cleanup(func() { BuildSourceSHA = previous })
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	for _, scenario := range []string{"two-delayed-old-callbacks", "reauth-before-acceptance", "reauth-after-acceptance-and-close", "partial-disk-failure"} {
		t.Run(scenario, func(t *testing.T) {
			evidence, directory := newBoundaryCapture(t, pool)
			channel := "acceptance-" + scenario
			auth, err := boundaryAuthenticate(ctx, pool, channel)
			if err != nil {
				t.Fatal(err)
			}
			raw := boundaryMessage(t, map[string]any{"UDID": channel, "MessageType": "Authenticate", "ProductName": "iPhone17,1", "SerialNumber": "fixture-writer-serial"})
			if scenario != "two-delayed-old-callbacks" {
				evidence.ObserveAuthenticate(ctx, auth, raw)
			}
			outcome := boundaryResult(ctx, t, pool, channel, "fixture-command")
			result := boundaryMessage(t, map[string]any{"UDID": channel, "CommandUUID": "fixture-command", "Status": "Acknowledged", "QueryResponses": map[string]any{"UDID": channel, "ProductName": "iPhone17,1", "UnfamiliarExtension": []any{"fixture-writer-string", []byte("fixture-writer-data")}}})
			assertRedactedWrite := func(body []byte) {
				t.Helper()
				for _, value := range []string{channel, "fixture-writer-serial", "fixture-writer-string", "fixture-writer-data"} {
					if bytes.Contains(body, []byte(value)) || bytes.Contains(body, []byte(base64.StdEncoding.EncodeToString([]byte(value)))) {
						t.Error("unredacted fixture value crossed the first writer boundary")
					}
				}
			}
			reauth := func() {
				if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New()); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "two-delayed-old-callbacks":
				reauth()
				evidence.ObserveAuthenticate(ctx, auth, raw)
				evidence.DeviceInformation(ctx, outcome, result)
				assertBoundaryFiles(t, directory, 0)
			case "reauth-before-acceptance":
				reauth()
				evidence.DeviceInformation(ctx, outcome, result)
				assertBoundaryFiles(t, directory, 0)
			case "reauth-after-acceptance-and-close":
				authMemory, keyMemory := evidence.authenticate, evidence.key
				entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
				var first atomic.Bool
				evidence.persist = func(name string, body []byte) error {
					assertRedactedWrite(body)
					if first.CompareAndSwap(false, true) {
						close(entered)
						select {
						case <-release:
						case <-ctx.Done():
							return ctx.Err()
						}
						if len(body) == 0 || bytes.Equal(body, make([]byte, len(body))) {
							return errors.New("frozen byte ownership lost")
						}
					}
					return evidence.write(name, body)
				}
				go func() { evidence.DeviceInformation(ctx, outcome, result); close(finished) }()
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal("writer not reached")
				}
				if !bytes.Equal(authMemory, make([]byte, len(authMemory))) || !bytes.Equal(keyMemory, make([]byte, len(keyMemory))) {
					t.Fatal("accepted pair retained mutable material")
				}
				// A lifecycle writer proceeds while persistence waits; acceptance is a
				// historical observation and may not be retroactively revoked.
				reauth()
				closed := make(chan error, 1)
				go func() { closed <- evidence.Close() }()
				select {
				case err := <-closed:
					t.Fatalf("Close failed to retain the active writer root: %v", err)
				default:
				}
				close(release)
				select {
				case <-finished:
				case <-ctx.Done():
					t.Fatal("writer did not finish")
				}
				select {
				case err := <-closed:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("Close did not finish")
				}
				assertBoundaryFiles(t, directory, 3)
				entries, err := os.ReadDir(directory)
				if err != nil || len(entries) != 1 {
					t.Fatal("reservation lost")
				}
				written, err := os.ReadFile(filepath.Join(directory, entries[0].Name(), "authenticate.plist")) // #nosec G304 -- Fixed generated file under private test directory.
				if err != nil || len(written) == 0 || bytes.Equal(written, make([]byte, len(written))) {
					t.Fatal("frozen Authenticate was zeroed")
				}
			case "partial-disk-failure":
				evidence.persist = func(name string, body []byte) error {
					assertRedactedWrite(body)
					if name == "device-information.plist" {
						return errors.New("fixture disk failure")
					}
					return evidence.write(name, body)
				}
				evidence.DeviceInformation(ctx, outcome, result)
				assertBoundaryFiles(t, directory, 1)
				evidence.DeviceInformation(ctx, outcome, result)
				assertBoundaryFiles(t, directory, 1)
				restarted, err := New(evidence.settings, pool)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = restarted.Close() }()
				restarted.ObserveAuthenticate(ctx, auth, raw)
				restarted.DeviceInformation(ctx, outcome, result)
				assertBoundaryFiles(t, directory, 1)
				if !restarted.done {
					t.Fatal("partial reservation rearmed")
				}
			}
		})
	}
}
