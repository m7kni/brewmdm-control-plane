package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
)

func captureConfiguration() map[string]string {
	values := validConfiguration()
	values["BREWMDM_MDM_ENABLED"] = "true"
	values["BREWMDM_MDM_TOPIC"] = "com.apple.mgmt.capture-test"
	values["BREWMDM_MDM_PUSH_SECRET_REFERENCE"] = "secret://push/test"
	values["BREWMDM_MDM_PUSH_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE"] = "secret://scep/test"
	values["BREWMDM_MDM_SCEP_CA_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_ASSET_ORIGIN"] = "https://assets.example.test"
	return values
}

func TestMDMCaptureConfiguration(t *testing.T) {
	previous := capture.BuildSourceSHA
	capture.BuildSourceSHA = strings.Repeat("a", 40)
	t.Cleanup(func() { capture.BuildSourceSHA = previous })
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Private test directory requires owner traversal, unlike a regular file.
		t.Fatal(err)
	}
	public := filepath.Join(directory, "public")
	if err := os.Mkdir(public, 0755); err != nil { // #nosec G301 -- Deliberately public negative fixture must be refused by configuration.
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0755); err != nil { // #nosec G302 -- Preserve the public negative fixture regardless of the process umask.
		t.Fatal(err)
	}
	ordinaryFile := filepath.Join(directory, "file")
	if err := os.WriteFile(ordinaryFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(directory, "link")
	if err := os.Symlink(directory, symlink); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, until, dir  string
		set, valid, armed bool
	}{
		{name: "unset", valid: true},
		{name: "directory alone stays off", dir: public, valid: true},
		{name: "expired", set: true, until: time.Now().Add(-time.Minute).Format(time.RFC3339), valid: true},
		{name: "malformed", set: true, until: "not-a-time"},
		{name: "empty", set: true},
		{name: "over sixty minutes", set: true, until: time.Now().Add(61 * time.Minute).Format(time.RFC3339), dir: directory},
		{name: "armed", set: true, until: time.Now().Add(30 * time.Minute).Format(time.RFC3339), dir: directory, valid: true, armed: true},
		{name: "missing directory", set: true, until: time.Now().Add(time.Minute).Format(time.RFC3339)},
		{name: "relative directory", set: true, until: time.Now().Add(time.Minute).Format(time.RFC3339), dir: "relative"},
		{name: "public directory", set: true, until: time.Now().Add(time.Minute).Format(time.RFC3339), dir: public},
		{name: "nonexistent directory", set: true, until: time.Now().Add(time.Minute).Format(time.RFC3339), dir: filepath.Join(directory, "missing")},
		{name: "file not directory", set: true, until: time.Now().Add(time.Minute).Format(time.RFC3339), dir: ordinaryFile},
		{name: "symlink directory", set: true, until: time.Now().Add(time.Minute).Format(time.RFC3339), dir: symlink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := captureConfiguration()
			values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
			if tc.set {
				values["BREWMDM_MDM_CAPTURE_UNTIL"] = tc.until
			}
			if tc.dir != "" {
				values["BREWMDM_MDM_CAPTURE_DIR"] = tc.dir
			}
			loaded, err := config.LoadAsLabBuild(mapLookup(values))
			if (err == nil) != tc.valid {
				t.Fatalf("configuration validity: err=%v", err)
			}
			if err == nil && (!loaded.MDM.Capture.Until.IsZero()) != tc.armed {
				t.Fatal("capture arming mismatch")
			}
		})
	}
	for _, sha := range []string{"unknown", "abcdef0", strings.Repeat("g", 40), strings.Repeat("0", 40)} {
		capture.BuildSourceSHA = sha
		values := captureConfiguration()
		values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
		values["BREWMDM_MDM_CAPTURE_UNTIL"] = time.Now().Add(time.Minute).Format(time.RFC3339)
		values["BREWMDM_MDM_CAPTURE_DIR"] = directory
		if _, err := config.LoadAsLabBuild(mapLookup(values)); err == nil {
			t.Fatal("armed capture accepted invalid build identity")
		}
		delete(values, "BREWMDM_MDM_CAPTURE_UNTIL")
		if _, err := config.LoadAsLabBuild(mapLookup(values)); err != nil {
			t.Fatalf("disarmed local build refused: %v", err)
		}
	}
}

func TestMDMCaptureExactSelectorRequiresActivePrivateWindow(t *testing.T) {
	previous := capture.BuildSourceSHA
	capture.BuildSourceSHA = strings.Repeat("a", 40)
	t.Cleanup(func() { capture.BuildSourceSHA = previous })
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	} // #nosec G302 -- Private test capture directory.
	const target = "33333333-3333-4333-8333-333333333333"
	for _, tc := range []struct {
		name, selector, until, dir string
		enabled, valid             bool
	}{
		{"exact existing UUID", target, time.Now().Add(time.Minute).Format(time.RFC3339), directory, true, true},
		{"selector without window", target, "", directory, true, false},
		{"selector with expired window", target, time.Now().Add(-time.Minute).Format(time.RFC3339), directory, true, false},
		{"selector without private directory", target, time.Now().Add(time.Minute).Format(time.RFC3339), "", true, false},
		{"noncanonical selector", "urn:uuid:" + target, time.Now().Add(time.Minute).Format(time.RFC3339), directory, true, false},
		{"malformed selector", "fixture-sensitive-target", time.Now().Add(time.Minute).Format(time.RFC3339), directory, true, false},
		{"nil selector", "00000000-0000-0000-0000-000000000000", time.Now().Add(time.Minute).Format(time.RFC3339), directory, true, false},
		{"selector while MDM is disabled", target, "", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := captureConfiguration()
			values["BREWMDM_MDM_CAPTURE_ENROLMENT_ID"] = tc.selector
			if !tc.enabled {
				values = validConfiguration()
				values["BREWMDM_MDM_CAPTURE_ENROLMENT_ID"] = tc.selector
			}
			values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
			if tc.until != "" {
				values["BREWMDM_MDM_CAPTURE_UNTIL"] = tc.until
			}
			if tc.dir != "" {
				values["BREWMDM_MDM_CAPTURE_DIR"] = tc.dir
			}
			loaded, err := config.LoadAsLabBuild(mapLookup(values))
			if (err == nil) != tc.valid {
				t.Fatalf("selector validity err=%v", err)
			}
			if err != nil && strings.Contains(err.Error(), tc.selector) {
				t.Fatal("selector diagnostic leaks input")
			}
			if err == nil && loaded.MDM.Capture.EnrolmentID.String() != target {
				t.Fatal("exact selector not retained")
			}
		})
	}
}
