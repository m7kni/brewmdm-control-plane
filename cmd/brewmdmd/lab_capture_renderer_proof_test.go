//go:build capture_renderer_proof

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// This opt-in hosted proof requires a pinned peer checkout. Only the Python
// fixture's fake Docker edge runs. No lab socket, service, device or issue is used.
func TestIsolatedLabCaptureRendererConsumer(t *testing.T) {
	revision := os.Getenv("CAPTURE_PROOF_SOURCE_SHA")
	peer := os.Getenv("CAPTURE_PROOF_ENVIRONMENTS")
	if revision == "" || !filepath.IsAbs(peer) {
		t.Fatal("exact consumer SHA and pinned environments checkout required")
	}
	if !capture.LabBuild() {
		directory := t.TempDir()
		overlays := labCaptureRender(t, peer, revision, uuid.New(), directory)
		t.Run("ordinary-refuses-same-render", func(t *testing.T) {
			_, err := labCaptureConfig(overlays[1], "/fixture/scep.json")
			if err == nil || !strings.Contains(err.Error(), "operative only in a lab capture build") {
				t.Fatal("ordinary build did not refuse actual armed render")
			}
			for key, value := range overlays[1] {
				_, err := labCaptureConfig(map[string]string{key: ""}, "")
				if err == nil || !strings.Contains(err.Error(), key) || strings.Contains(err.Error(), value) {
					t.Fatal("ordinary missing-MDM configuration did not refuse capture key presence by name only")
				}
			}
			if _, err := labCaptureConfig(overlays[2], "/fixture/scep.json"); err != nil {
				t.Fatal("ordinary build refused recreated disarmed input")
			}
		})
		assertCaptureRootCount(t, directory, 0)
		t.Log("ordinary build refused the armed render and accepted the disarmed render without a reservation")
		return
	}

	testMDMCompositionSCEPAndCommandLoop(t, func(t *testing.T, target uuid.UUID, directory, material string, compose func(config.Config) *httpapi.MDMRoutesConfig, transportFor func(string) *protocol.Transport, renewSigner func(), pool *pgxpool.Pool) {
		capture.BuildSourceSHA = revision // The existing composition fixture restores it.
		overlays := labCaptureRender(t, peer, revision, target, directory)
		for key, value := range map[string]string{
			"BREWMDM_DEPLOYMENT_ENVIRONMENT": "production", "BREWMDM_PUBLIC_ORIGIN": "https://public.example.test",
		} {
			_, err := labCaptureConfig(overlays[0], material, key, value)
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatal("disarmed lab build accepted a non-lab configuration")
			}
		}
		load := func(overlay map[string]string) config.Config {
			t.Helper()
			process, err := labCaptureConfig(overlay, material)
			if err != nil || process.MDM == nil {
				t.Fatal("lab settings parser refused actual render")
			}
			return process
		}
		before := load(overlays[0])
		labCaptureExchange(t, compose(before), transportFor, renewSigner, pool, target)
		assertCaptureRootCount(t, directory, 0)
		armed := load(overlays[1])
		expiry, err := time.Parse(time.RFC3339, overlays[1]["BREWMDM_MDM_CAPTURE_UNTIL"])
		if err != nil || !armed.MDM.Capture.Until.Equal(expiry) || armed.MDM.Capture.EnrolmentID != target || armed.MDM.Capture.Directory != directory {
			t.Fatal("lab parser did not preserve the rendered expiry, existing enrolment and private mount")
		}
		routes := compose(armed)
		names := assertCaptureRootCount(t, directory, 1)
		path := filepath.Join(directory, names[0].Name())
		if info, err := os.Lstat(path); err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatal("render did not produce a fresh private reservation")
		}
		assertCaptureRootCount(t, path, 0)
		labCaptureExchange(t, routes, transportFor, renewSigner, pool, target)
		pair := readLabCapturePair(t, path, revision, armed.MDM.Capture.Until)
		// A same-expiry recreation is inert, not a new arming.
		labCaptureExchange(t, compose(armed), transportFor, renewSigner, pool, target)
		// Repeat the same signed exchange on the same target with the actual
		// disarm render. No directory or prior byte may change.
		labCaptureExchange(t, compose(load(overlays[2])), transportFor, renewSigner, pool, target)
		assertCaptureRootCount(t, directory, 1)
		if after := readLabCapturePair(t, path, revision, armed.MDM.Capture.Until); after != pair {
			t.Fatal("disarm or same-expiry recreation changed retained evidence")
		}
		t.Log("lab build accepted one redacted signed pair; same-expiry recreation and disarm left it unchanged")
	})
}

func labCaptureRender(t *testing.T, peer, revision string, target uuid.UUID, directory string) []map[string]string {
	t.Helper()
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Private synthetic mount must be traversable by its owner.
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string]string{"revision": revision, "target": target.String(), "mount": directory})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "python3", "-B", filepath.Join(peer, "lab", "test-capture-lab.py"), "--render-fixture") // #nosec G204 -- Hosted test driver in the pinned peer checkout.
	command.Stdin = bytes.NewReader(input)
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	out, err := command.Output()
	if err != nil {
		const missingRenderer = "isolated lab cannot supply and remove capture inputs: renderer missing"
		if strings.Contains(diagnostic.String(), missingRenderer) {
			t.Fatal(missingRenderer)
		}
		t.Fatal("synthetic renderer did not complete the arm, inspect and disarm handoff")
	}
	var sequence [][]string
	if err := json.Unmarshal(out, &sequence); err != nil || len(sequence) != 3 {
		t.Fatal("render did not supply before, arm and disarm inputs")
	}
	overlays := make([]map[string]string, len(sequence))
	for i, lines := range sequence {
		overlays[i] = make(map[string]string, len(lines))
		for _, line := range lines {
			key, value, ok := strings.Cut(line, "=")
			if !ok || !strings.HasPrefix(key, "BREWMDM_MDM_CAPTURE_") {
				t.Fatal("unexpected assignment at the synthetic consumer boundary")
			}
			if _, exists := overlays[i][key]; exists {
				t.Fatal("duplicate rendered assignment")
			}
			overlays[i][key] = value
		}
	}
	if len(overlays[0]) != 0 || len(overlays[1]) != 3 || len(overlays[2]) != 0 {
		t.Fatal("capture keys must be present only in the armed render")
	}
	return overlays
}

func labCaptureConfig(overlay map[string]string, material string, override ...string) (config.Config, error) {
	values := absentOIDCTestConfiguration()
	values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
	if material != "" {
		values["BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE"] = material
		values["BREWMDM_MDM_SCEP_CA_SECRET_VERSION"] = "1"
		values["BREWMDM_MDM_ASSET_ORIGIN"] = "https://mdm.example.test"
	}
	for key, value := range overlay {
		values[key] = value
	}
	if len(override) != 0 {
		values[override[0]] = override[1]
	}
	return config.Load(environmentLookup(values))
}

func labCaptureExchange(t *testing.T, routes *httpapi.MDMRoutesConfig, transportFor func(string) *protocol.Transport, renewSigner func(), pool *pgxpool.Pool, target uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	const channel = "lab-device" // Existing channel from the real SCEP fixture.
	router := chi.NewRouter()
	if err := httpapi.MountMDMRoutes(router, *routes); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	transport := transportFor(server.URL)
	send := func(checkIn bool, body map[string]any) []byte {
		t.Helper()
		wire, err := plist.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		var resp *http.Response
		if checkIn {
			resp, err = transport.DoCheckIn(ctx, bytes.NewReader(wire))
		} else {
			resp, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(wire))
		}
		if err != nil {
			t.Fatal("synthetic signed transport failed")
		}
		defer func() { _ = resp.Body.Close() }()
		got, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("synthetic signed request status %d, want 200", resp.StatusCode)
		}
		return got
	}
	// The mounted producer refuses replaying an already-used identity. Sign
	// CheckOut with the current identity and obtain a fresh SCEP certificate
	// per trial, just as the ordinary composition fixture does on re-enrolment.
	send(true, map[string]any{"MessageType": "CheckOut", "UDID": channel, "Topic": "com.apple.mgmt.test"})
	renewSigner()
	send(true, map[string]any{"MessageType": "Authenticate", "UDID": channel, "Topic": "com.apple.mgmt.test", "SerialNumber": "fixture-serial-canary", "ProductName": "iPhone17,1"})
	send(true, map[string]any{"MessageType": "TokenUpdate", "UDID": channel, "Topic": "com.apple.mgmt.test", "PushMagic": "fixture-push", "Token": []byte{1, 2, 3}})
	var delivered struct {
		CommandUUID string
		Command     struct{ RequestType string }
	}
	if reply := send(false, map[string]any{"UDID": channel, "Status": "Idle"}); plist.Unmarshal(reply, &delivered) != nil || delivered.CommandUUID == "" || delivered.Command.RequestType != "DeviceInformation" {
		t.Fatal("composed queue did not deliver the initial DeviceInformation query")
	}
	id := delivered.CommandUUID
	send(false, map[string]any{"UDID": channel, "Status": "Acknowledged", "CommandUUID": id,
		"QueryResponses": map[string]any{"ProductName": "iPhone17,1", "UDID": channel, "IsSupervised": false,
			"UnlockToken": []byte("fixture-token-canary"), "UnfamiliarExtension": []any{"fixture-extension-canary"}}})
	var status string
	if err := pool.QueryRow(ctx, `SELECT r.status FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id WHERE r.enrolment_id=$1 AND c.command_uuid=$2`, target, id).Scan(&status); err != nil || status != "Acknowledged" {
		t.Fatal("signed DeviceInformation did not commit for the selected enrolment")
	}
}

func assertCaptureRootCount(t *testing.T, dir string, count int) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != count {
		t.Fatalf("capture directory has %d entries, want %d", len(entries), count)
	}
	return entries
}

func readLabCapturePair(t *testing.T, dir, revision string, expiry time.Time) [3][32]byte {
	t.Helper()
	entries := assertCaptureRootCount(t, dir, 3)
	var digests [3][32]byte
	var provenance struct {
		SourceSHA, Mode        string
		AcceptedAt, ArmedUntil time.Time
		Files                  map[string]struct {
			SHA256       string
			RedactedKeys []string
		}
	}
	for i, name := range []string{"authenticate.plist", "device-information.plist", "provenance.json"} {
		if entries[i].Name() != name {
			t.Fatal("unexpected capture file")
		}
		info, err := entries[i].Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatal("capture file is not private")
		}
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- Read only fixed fixture files in the private test directory.
		if err != nil {
			t.Fatal("missing generated evidence")
		}
		digests[i] = sha256.Sum256(data)
		for _, canary := range []string{"lab-device", "fixture-serial-canary", "fixture-token-canary", "fixture-extension-canary"} {
			if bytes.Contains(data, []byte(canary)) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString([]byte(canary)))) {
				t.Fatal("fixture value reached retained evidence")
			}
		}
		if name == "provenance.json" {
			if err := json.Unmarshal(data, &provenance); err != nil {
				t.Fatal("invalid fixture provenance")
			}
		} else if !bytes.Contains(data, []byte("iPhone17,1")) {
			t.Fatal("expected kept platform value absent")
		}
	}
	if provenance.SourceSHA != revision || provenance.Mode != "existing-enrolment" || len(provenance.Files) != 2 ||
		provenance.AcceptedAt.IsZero() || !provenance.AcceptedAt.Before(expiry) || !provenance.ArmedUntil.Equal(expiry) {
		t.Fatal("capture provenance did not bind the signed exchange to the approved window")
	}
	for i, name := range []string{"authenticate.plist", "device-information.plist"} {
		file := provenance.Files[name]
		if file.SHA256 != fmt.Sprintf("%x", digests[i]) || !slices.Contains(file.RedactedKeys, "/UDID") {
			t.Fatal("capture hash or redaction provenance does not match")
		}
	}
	return digests
}
