//go:build linux || darwin

package mirrormaterializer

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMirrorReportValidatesRequestsBeforeTakingImportLock(t *testing.T) {
	fixture := newImportFixture(t, importVariant{})
	fixture.options.Offline, fixture.options.CAFile = true, ""
	if err := Import(t.Context(), fixture.options); err != nil {
		t.Fatalf("import inventory generation: %v", err)
	}
	mirror, err := openImportDirectory(fixture.mirror)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(mirror)
	workspace, err := exactImportDirectoryAt(mirror, importWorkspace)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(workspace)
	lock, err := lockImportWorkspace(workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(lock)

	requestDir := filepath.Dir(fixture.bundle)
	options := ReportOptions{
		BundleDirectory:     fixture.bundle,
		RequestDigest:       fixture.options.RequestDigest,
		MirrorBaseURL:       fixture.options.MirrorBaseURL,
		MirrorDirectory:     fixture.mirror,
		CurrentRequestFiles: []string{filepath.Join(requestDir, "request.json"), filepath.Join(requestDir, "missing.json")},
		MaxArtefactBytes:    fixture.options.MaxArtefactBytes,
		Timeout:             fixture.options.Timeout,
	}
	// An ordinary missing file is enough to observe validation order.
	// The acquisition attempt is nonblocking: neither report waits for the lock.
	rows, err := RetentionReport(t.Context(), options)
	var refusal *ImportRefusal
	if rows != nil || !errors.As(err, &refusal) || refusal.Class != ImportIncomplete || refusal.Role != roleRequest {
		t.Fatalf("report with a missing current request and busy import lock = %v, %v; want incomplete request before lock refusal", rows, err)
	}

	options.CurrentRequestFiles = options.CurrentRequestFiles[:1]
	if rows, err := RetentionReport(t.Context(), options); rows != nil || !errors.Is(err, errRefused) {
		t.Fatalf("report with valid inputs and busy import lock = %v, %v; want lock refusal", rows, err)
	}
}

func TestMirrorReportKeepsObjectsReferencedByCurrentRequests(t *testing.T) {
	previous := newImportFixture(t, importVariant{
		plan: func(request *exportRequest) { request.ValidUntil = "2000-01-01T00:00:00Z" },
	})
	previous.options.Offline, previous.options.CAFile = true, ""
	if err := Import(t.Context(), previous.options); err != nil {
		t.Fatalf("import inventory generation: %v", err)
	}
	current := newImportFixture(t, importVariant{
		bottles: [2][]byte{[]byte("replacement app bottle"), nil},
		plan:    func(request *exportRequest) { request.Generation++ },
	})
	current.options.Offline, current.options.CAFile = true, ""
	current.options.MirrorDirectory = previous.mirror
	if err := Import(t.Context(), current.options); err != nil {
		t.Fatalf("import current generation: %v", err)
	}

	before := importTree(t, previous.mirror)
	binary := filepath.Join(t.TempDir(), "brewmdm-mirror")
	// Bound the build from the test binary's own deadline rather than a fixed
	// minute: a cold build cache on a busy 4-CPU runner can pass 60s.
	buildCtx, cancelBuild := t.Context(), func() {}
	if deadline, ok := t.Deadline(); ok {
		buildCtx, cancelBuild = context.WithDeadline(t.Context(), time.Now().Add(time.Until(deadline)/2))
	}
	defer cancelBuild()
	build := exec.CommandContext(buildCtx, "go", "build", "-o", binary, "../../cmd/brewmdm-mirror") // #nosec G204 -- fixed build into a test-owned directory.
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build mirror CLI: %v: %s", err, output)
	}

	if previous.request.Formulae[1].Bottles[0].Blob.SHA256 != current.request.Formulae[1].Bottles[0].Blob.SHA256 {
		t.Fatal("fixture needs one bottle shared by both generations")
	}
	runReport := func(inventory *importFixture, asJSON bool, currentRequests ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), previous.options.Timeout)
		defer cancel()
		args := []string{"report",
			"-bundle-directory", inventory.bundle, "-request-digest", inventory.options.RequestDigest,
			"-mirror-directory", previous.mirror, "-mirror-base-url", previous.options.MirrorBaseURL,
			"-max-artefact-bytes", strconv.FormatInt(previous.options.MaxArtefactBytes, 10), "-timeout", previous.options.Timeout.String()}
		if asJSON {
			args = append(args, "-json")
		}
		for _, bundle := range currentRequests {
			args = append(args, "-current-request", filepath.Join(filepath.Dir(bundle), "request.json"))
		}
		cmd := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- the executable built above with fixture arguments.
		return cmd.Output()
	}
	report := func(inventory *importFixture, currentRequests ...string) map[string]string {
		t.Helper()
		output, err := runReport(inventory, true, currentRequests...)
		if err != nil {
			t.Fatalf("report on imported generation: %v: %s", err, output)
		}
		var rows []struct {
			SHA256      string
			Status      string
			Disposition string
		}
		if err := json.Unmarshal(output, &rows); err != nil {
			t.Fatalf("read retention report: %v: %s", err, output)
		}
		got := map[string]string{}
		for _, row := range rows {
			if _, duplicate := got[row.SHA256]; duplicate {
				t.Fatalf("duplicate digest in report: %s", row.SHA256)
			}
			if row.Disposition != "retain" {
				t.Errorf("JSON report for %s (%s): disposition = %q, want retain", row.SHA256, row.Status, row.Disposition)
			}
			got[row.SHA256] = row.Status
		}
		return got
	}
	app, lib := previous.request.Formulae[0].Bottles[0], previous.request.Formulae[1].Bottles[0]
	want := map[string]string{
		previous.request.APIDocuments[0].SHA256: "unreferenced-by-input",
		app.Blob.SHA256:                         "unreferenced-by-input",
		app.Manifest.SHA256:                     "unreferenced-by-input",
		lib.Blob.SHA256:                         "referenced",
		lib.Manifest.SHA256:                     "referenced",
	}
	if got := report(previous, current.bundle); !maps.Equal(got, want) {
		t.Errorf("expired publication report = %v, want %v", got, want)
	}
	text, err := runReport(previous, false, current.bundle)
	if err != nil {
		t.Fatalf("read text report: %v", err)
	}
	gotText := map[string]string{}
	for line := range strings.Lines(string(text)) {
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[3] != "retain" {
			t.Errorf("text report row lacks a retain disposition: %q", line)
			continue
		}
		gotText[fields[2]] = fields[0]
	}
	if !maps.Equal(gotText, want) {
		t.Errorf("expired publication text report = %v, want %v", gotText, want)
	}
	app, lib = current.request.Formulae[0].Bottles[0], current.request.Formulae[1].Bottles[0]
	wantLive := map[string]string{
		current.request.APIDocuments[0].SHA256: "within-validity-window",
		app.Blob.SHA256:                        "within-validity-window",
		app.Manifest.SHA256:                    "within-validity-window",
		lib.Blob.SHA256:                        "referenced",
		lib.Manifest.SHA256:                    "referenced",
	}
	if got := report(current, previous.bundle); !maps.Equal(got, wantLive) {
		t.Errorf("unexpired publication report = %v, want %v", got, wantLive)
	}
	for digest := range want {
		want[digest] = "referenced"
	}
	if got := report(previous, previous.bundle, current.bundle); !maps.Equal(got, want) {
		t.Errorf("report with both current requests = %v, want %v", got, want)
	}
	assertRefused := func(t *testing.T, requests ...string) {
		t.Helper()
		output, err := runReport(previous, true, requests...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(output) != 0 {
			t.Errorf("got stdout %q and error %v, want refusal without report", output, err)
		}
	}
	t.Run("refuses conflicting current generation", func(t *testing.T) {
		// A valid request for the current generation number is not evidence
		// that this is the closure actually being served under that number.
		conflicting := newImportFixture(t, importVariant{
			bottles: [2][]byte{[]byte("different current app bottle"), nil},
			plan:    func(request *exportRequest) { request.Generation++ },
		})
		assertRefused(t, conflicting.bundle)
		assertRefused(t, current.bundle, conflicting.bundle)
	})
	t.Run("refuses current generation missing from the store", func(t *testing.T) {
		missing := newImportFixture(t, importVariant{
			plan: func(request *exportRequest) { request.Generation += 2 },
		})
		assertRefused(t, current.bundle, missing.bundle)
	})
	if !maps.Equal(before, importTree(t, previous.mirror)) {
		t.Error("report changed the mirror")
	}
}
