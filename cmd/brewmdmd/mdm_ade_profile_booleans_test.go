package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

const adeBooleanKeysFixture = `"is_mandatory":true,"is_supervised":true,"is_mdm_removable":false,"await_device_configured":false`

// Apple defaults is_mdm_removable to true, so an omitted key must never be sent
// as false on the operator's behalf. Each required boolean is refused by name.
func TestADEHostProfileRequiresExplicitManagementBooleans(t *testing.T) {
	keys := map[string]string{
		"is_mdm_removable":        `"is_mdm_removable":false`,
		"await_device_configured": `"await_device_configured":false`,
		"is_supervised":           `"is_supervised":true`,
		"is_mandatory":            `"is_mandatory":true`,
	}
	order := []string{"is_mdm_removable", "await_device_configured", "is_supervised", "is_mandatory"}
	for _, omitted := range order {
		var kept []string
		for _, key := range order {
			if key != omitted {
				kept = append(kept, keys[key])
			}
		}
		raw := `{"profile_name":"P","skip_setup_items":[],` + strings.Join(kept, ",") + `}`
		_, err := decodeADEHostProfile([]byte(raw))
		if !errors.Is(err, adesync.ErrInvalid) || !strings.Contains(err.Error(), omitted) {
			t.Fatalf("omitting %s: want ErrInvalid naming the key, got %v", omitted, err)
		}
		for _, other := range order {
			if other != omitted && strings.Contains(err.Error(), other) {
				t.Fatalf("omitting %s: error also names %s: %v", omitted, other, err)
			}
		}
	}
	for _, key := range order {
		raw := `{"profile_name":"P","skip_setup_items":[]`
		for _, other := range order {
			if other == key {
				raw += `,"` + key + `":null`
			} else {
				raw += `,` + keys[other]
			}
		}
		raw += `}`
		if _, err := decodeADEHostProfile([]byte(raw)); !errors.Is(err, adesync.ErrInvalid) || !strings.Contains(err.Error(), key) {
			t.Fatalf("null %s: want ErrInvalid naming the key, got %v", key, err)
		}
	}
}

func TestADEHostProfileAcceptsExplicitBooleansAndKeepsWireShape(t *testing.T) {
	raw := `{"profile_name":"P","skip_setup_items":["LiquidGlass"],` + adeBooleanKeysFixture + `}`
	p, err := decodeADEHostProfile([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !p.IsMandatory || !p.IsSupervised || p.IsMDMRemovable || p.AwaitDeviceConfigured {
		t.Fatalf("explicit values not carried: %+v", p)
	}
	encoded, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err = json.Unmarshal(encoded, &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"profile_name", "url", "is_mandatory", "is_supervised", "is_mdm_removable", "await_device_configured", "skip_setup_items"} {
		if _, ok := wire[key]; !ok {
			t.Fatalf("wire JSON lost %s: %s", key, encoded)
		}
	}
	if string(wire["is_mdm_removable"]) != "false" || string(wire["is_supervised"]) != "true" || len(wire) != 7 {
		t.Fatalf("wire JSON shape changed: %s", encoded)
	}
}

// Every explicit value, true and false, must reach the request Apple receives
// exactly as the operator wrote it. One boolean varies per case; the others sit
// at values the removable/supervised rule allows.
func TestADEDefineProfileSendsExplicitBooleansUnchanged(t *testing.T) {
	order := []string{"is_mdm_removable", "await_device_configured", "is_supervised", "is_mandatory"}
	base := map[string]bool{"is_mdm_removable": true, "await_device_configured": false, "is_supervised": true, "is_mandatory": false}
	for _, key := range order {
		for _, value := range []bool{true, false} {
			t.Run(key+"="+strconv.FormatBool(value), func(t *testing.T) {
				want := map[string]bool{}
				for k, v := range base {
					want[k] = v
				}
				want[key] = value
				raw := `{"profile_name":"P","skip_setup_items":[]`
				for _, k := range order {
					raw += `,"` + k + `":` + strconv.FormatBool(want[k])
				}
				raw += `}`
				var sent []byte
				client, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM constructed host test", Now: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }, Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
					body := `{"auth_session_token":"CONSTRUCTED-SESSION"}`
					if r.URL.Path == "/profile" {
						sent, _ = io.ReadAll(r.Body)
						body = `{"profile_uuid":"profile"}`
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				})}, lifecycleTokenFixture{})
				if err != nil {
					t.Fatal(err)
				}
				defer client.ClearCredential()
				if err = client.BindCredential(t.Context(), ade.CredentialCoordinates{Reference: "constructed-custody", Version: "v1"}); err != nil {
					t.Fatal(err)
				}
				service, err := adesync.New(client, &lifecycleStoreFixture{}, adesync.Binding{ServerID: "constructed-server", CredentialVersion: "v1"}, "https://control.example.invalid")
				if err != nil {
					t.Fatal(err)
				}
				file := filepath.Join(t.TempDir(), "profile.json")
				if err = os.WriteFile(file, []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
				if err = executeADELifecycle(t.Context(), service, []string{"define-profile", "macos", "27.0", file}, new(bytes.Buffer)); err != nil {
					t.Fatal(err)
				}
				var wire map[string]json.RawMessage
				if json.Unmarshal(sent, &wire) != nil || len(wire) != 7 {
					t.Fatalf("wire JSON shape changed: %s", sent)
				}
				for _, k := range order {
					if string(wire[k]) != strconv.FormatBool(want[k]) {
						t.Fatalf("%s: operator wrote %v, wire carries %s", k, want[k], wire[k])
					}
				}
			})
		}
	}
}

// A definition refused by the operator path must never reach Apple: neither the
// session exchange nor the profile call may be attempted.
func TestADEDefineProfileRefusalsNeverCallProvider(t *testing.T) {
	cases := []struct {
		name, raw, key string
	}{
		{"omitted key", `{"profile_name":"P","skip_setup_items":[],"is_mandatory":true,"is_supervised":true,"await_device_configured":false}`, "is_mdm_removable"},
		{"unsupervised non-removable", `{"profile_name":"P","skip_setup_items":[],"is_mandatory":true,"is_supervised":false,"is_mdm_removable":false,"await_device_configured":false}`, "is_mdm_removable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM constructed host test", Now: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }, Transport: lifecycleTransportFixture(func(*http.Request) (*http.Response, error) {
				calls++
				return nil, errors.New("provider reached")
			})}, lifecycleTokenFixture{})
			if err != nil {
				t.Fatal(err)
			}
			defer client.ClearCredential()
			if err = client.BindCredential(t.Context(), ade.CredentialCoordinates{Reference: "constructed-custody", Version: "v1"}); err != nil {
				t.Fatal(err)
			}
			store := &lifecycleStoreFixture{}
			service, err := adesync.New(client, store, adesync.Binding{ServerID: "constructed-server", CredentialVersion: "v1"}, "https://control.example.invalid")
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "profile.json")
			if err = os.WriteFile(file, []byte(tc.raw), 0600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			err = executeADELifecycle(t.Context(), service, []string{"define-profile", "macos", "27.0", file}, &output)
			if !errors.Is(err, adesync.ErrInvalid) || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("want ErrInvalid naming %s, got %v", tc.key, err)
			}
			if calls != 0 || output.Len() != 0 || store.profile {
				t.Fatal("refused definition reached the provider, the store or the output")
			}
		})
	}
}

// logADEOperatorFailure is the function main hands every mdm-ade failure to, so
// its stderr bytes are what the operator sees. A missing key and the
// removable/supervised refusal must be distinguishable there, by closed
// vocabulary only, never by an input value.
func TestADEOperatorStderrNamesRefusedProfileField(t *testing.T) {
	args := []string{"mdm-ade", "define-profile", "macos", "27.0", "profile.json"}
	stderr := func(t *testing.T, err error) map[string]any {
		t.Helper()
		var logged bytes.Buffer
		if !logADEOperatorFailure(&logged, args, err) {
			t.Fatal("ADE operator boundary did not capture the failure")
		}
		var event map[string]any
		if json.Unmarshal(logged.Bytes(), &event) != nil {
			t.Fatalf("stderr is not one JSON event: %q", logged.String())
		}
		for key := range event {
			switch key {
			case "time", "level", "msg", "error.type", "error.subsystem", "error.field", "error.cause":
			default:
				t.Fatalf("unexpected stderr field %q", key)
			}
		}
		if event["error.type"] != "invalid-input" || event["error.subsystem"] != "ade" {
			t.Fatalf("lost the closed invalid-input classification: %v", event)
		}
		return event
	}
	order := []string{"is_mdm_removable", "await_device_configured", "is_supervised", "is_mandatory"}
	for _, omitted := range order {
		raw := `{"profile_name":"PRIVATE-PROFILE-NAME-123","skip_setup_items":[]`
		for _, key := range order {
			if key != omitted {
				raw += `,"` + key + `":true`
			}
		}
		_, err := decodeADEHostProfile([]byte(raw + `}`))
		event := stderr(t, err)
		if event["error.field"] != omitted {
			t.Fatalf("omitting %s: stderr field %v", omitted, event["error.field"])
		}
		if _, ok := event["error.cause"]; ok {
			t.Fatal("a missing key carried a refusal cause")
		}
	}
	// Bad JSON, an unknown key and a refusal elsewhere never name a field.
	for _, raw := range []string{`not json`, `{"PRIVATE-UNKNOWN-KEY-123":true}`} {
		_, err := decodeADEHostProfile([]byte(raw))
		event := stderr(t, err)
		if _, ok := event["error.field"]; ok {
			t.Fatalf("%q named a field: %v", raw, event)
		}
		if _, ok := event["error.cause"]; ok {
			t.Fatalf("%q carried a cause: %v", raw, event)
		}
	}
	// The removable/supervised refusal comes from the real Define path.
	client, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM constructed host test", Now: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }, Transport: lifecycleTransportFixture(func(*http.Request) (*http.Response, error) {
		t.Fatal("refused definition reached the provider")
		return nil, nil
	})}, lifecycleTokenFixture{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.ClearCredential()
	if err = client.BindCredential(t.Context(), ade.CredentialCoordinates{Reference: "constructed-custody", Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	service, err := adesync.New(client, &lifecycleStoreFixture{}, adesync.Binding{ServerID: "constructed-server", CredentialVersion: "v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "profile.json")
	if err = os.WriteFile(file, []byte(`{"profile_name":"PRIVATE-PROFILE-NAME-123","skip_setup_items":[],"is_mandatory":true,"is_supervised":false,"is_mdm_removable":false,"await_device_configured":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	err = executeADELifecycle(t.Context(), service, []string{"define-profile", "macos", "27.0", file}, new(bytes.Buffer))
	event := stderr(t, err)
	if event["error.cause"] != "non-removable-requires-supervised" {
		t.Fatalf("removable/supervised refusal not distinguishable on stderr: %v", event)
	}
	if _, ok := event["error.field"]; ok {
		t.Fatal("the refusal also named a missing field")
	}
	var logged bytes.Buffer
	logADEOperatorFailure(&logged, args, err)
	if strings.Contains(logged.String(), "PRIVATE-PROFILE-NAME-123") {
		t.Fatal("stderr disclosed an input value")
	}
}

// encoding/json matches keys case-insensitively and lets the last one win, so
// a differently cased or Unicode-folded duplicate would override a reviewed
// value after the exact-string duplicate guard passed.
func TestADEHostProfileRefusesFoldedKeyVariants(t *testing.T) {
	const base = `{"profile_name":"P","skip_setup_items":[],"is_mandatory":true,"is_supervised":true,"is_mdm_removable":true,"await_device_configured":false`
	if _, err := decodeADEHostProfile([]byte(base + `}`)); err != nil {
		t.Fatal("control document refused:", err)
	}
	for _, extra := range []string{`"IS_MDM_REMOVABLE":false`, `"Is_Supervised":false`, "\"iſ_supervised\":false", `"PROFILE_NAME":"Q"`, `"Skip_Setup_Items":[]`} {
		if _, err := decodeADEHostProfile([]byte(base + `,` + extra + `}`)); !errors.Is(err, adesync.ErrInvalid) {
			t.Fatalf("folded key variant %q accepted: %v", extra, err)
		}
	}
	// A folded spelling is refused even when it stands in for a required key.
	if _, err := decodeADEHostProfile([]byte(`{"profile_name":"P","skip_setup_items":[],"IS_MDM_REMOVABLE":true,"is_mandatory":true,"is_supervised":true,"await_device_configured":false}`)); !errors.Is(err, adesync.ErrInvalid) {
		t.Fatal("folded spelling satisfied the explicit-key requirement")
	}
}
