package main_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOnlineMirrorRetentionCLI(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "brewmdm-mirror")
	buildContext := t.Context()
	if deadline, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		buildContext, cancel = context.WithDeadline(buildContext, time.Now().Add(time.Until(deadline)/2))
		defer cancel()
	}
	build := exec.CommandContext(buildContext, "go", "build", "-o", binary, ".") // #nosec G204 -- build this package in a test-owned temporary directory.
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fixture executable: %v: %s", err, output)
	}

	scratch, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(scratch, "online-mirror")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	contents := map[string]string{}
	object := func(data string) string {
		t.Helper()
		name := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(data)))
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		contents[name] = data
		return name
	}
	assigned := object("current assignment fixture")
	inFlight := object("active attempt fixture")
	rollback := object("superseded assignment fixture")
	pinnedLater := object("attempt admitted after the report fixture")
	unpinned := object("former assignment fixture")
	unknown := object("untracked fixture")

	const base = "https://mirror.example.test/bottles/"
	const instance = "11111111-2222-4333-8444-555555555555"
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x52}, 32))
	observed := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	var phase atomic.Int32
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Base string `json:"mirrorBaseUrl"`
		}
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/homebrew-mirror-pins" || r.Header.Get("Authorization") != "Bearer "+token ||
			json.NewDecoder(r.Body).Decode(&input) != nil || input.Base != base {
			t.Error("unexpected request to fixture control plane")
			http.Error(w, "fixture request refused", http.StatusBadRequest)
			return
		}
		// Phase 0 is the saved report. Every later phase is a fresh read in
		// which an object that was unpinned at report time has since been
		// admitted to an operation.
		at, later := observed, []string{}
		switch phase.Load() {
		case 1:
			at, later = observed.Add(time.Second), []string{"in-flight-operation"}
		case 2:
			at, later = observed.AddDate(0, 0, 1), []string{"in-flight-operation"}
		case 3:
			at, later = observed.Add(-time.Second), []string{"in-flight-operation"}
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{"instanceId": instance, "observedAt": at, "objects": map[string][]string{
			assigned: {"assigned-snapshot"}, inFlight: {"in-flight-operation"}, rollback: {"rollback-window"},
			pinnedLater: later, unpinned: {},
		}}); err != nil {
			t.Error(err)
		}
	}))
	defer control.Close()
	ca := filepath.Join(scratch, "ca.pem")
	credential := filepath.Join(scratch, "fixture-credential")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: control.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credential, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	invoke := func(command string, flags ...string) (string, string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		args := append([]string{command, "--control-plane", control.URL, "--mirror-base-url", base, "--mirror-directory", root,
			"--ca-file", ca, "--credential-file", credential, "--max-artefact-bytes", "1024", "--timeout", "10s"}, flags...)
		cmd := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- test-built executable with synthetic inputs only.
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	assertOutput := func(output string, rows ...string) {
		t.Helper()
		for _, row := range rows {
			if !strings.Contains("\n"+output, "\n"+row+"\n") {
				t.Errorf("missing row %q in %q", row, output)
			}
		}
	}
	assertContents := func(removed ...string) {
		t.Helper()
		entries, err := os.ReadDir(root)
		if err != nil || len(entries) != len(contents)-len(removed) {
			t.Fatalf("mirror directory holds %d entries, want %d: %v", len(entries), len(contents)-len(removed), err)
		}
		for name, want := range contents {
			got, err := os.ReadFile(filepath.Join(root, name)) // #nosec G304 -- names are digests of test fixture bytes.
			if slices.Contains(removed, name) {
				if !os.IsNotExist(err) {
					t.Fatalf("object %s survived its removal: %v", name, err)
				}
				continue
			}
			if err != nil || string(got) != want {
				t.Fatalf("object %s was changed or removed: %v", name, err)
			}
		}
	}
	text, stderr, err := invoke("report")
	if err != nil {
		t.Fatalf("online report did not run: %v: %s", err, stderr)
	}
	assertOutput(text, "pinned "+assigned+" assigned-snapshot", "pinned "+inFlight+" in-flight-operation",
		"pinned "+rollback+" rollback-window", "unpinned "+pinnedLater, "unpinned "+unpinned, "untracked "+unknown)
	output, stderr, err := invoke("report", "--json")
	if err != nil {
		t.Fatalf("online JSON report: %v: %s", err, stderr)
	}
	var report struct {
		Scope   string `json:"scope"`
		Objects []struct {
			Name, Status string
			Reasons      []string
		} `json:"objects"`
	}
	if err := json.Unmarshal([]byte(output), &report); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{assigned: "pinned", inFlight: "pinned", rollback: "pinned", pinnedLater: "unpinned", unpinned: "unpinned", unknown: "untracked"}
	for _, row := range report.Objects {
		if want[row.Name] != row.Status || row.Status == "" {
			t.Fatalf("unexpected JSON row: %+v", row)
		}
		delete(want, row.Name)
	}
	if report.Scope != "online-only" || len(want) != 0 || strings.Contains(output, token) || strings.Contains(output, root) || strings.Contains(output, control.URL) || strings.Contains(output, base) {
		t.Fatal("report omitted its boundary or rows, or disclosed the fixture credential or targets")
	}
	reportFile := filepath.Join(scratch, "retention.json")
	if err := os.WriteFile(reportFile, []byte(output), 0o600); err != nil {
		t.Fatal(err)
	}

	// A report outside the age bound, or ahead of the fresh read, is refused
	// before anything is removed, even with the confirm flag.
	for _, invalid := range []int32{2, 3} {
		phase.Store(invalid)
		if stdout, stderr, err := invoke("prune", "--report", reportFile, "--confirm"); err == nil || stdout != "" || !strings.Contains(stderr, "stale or from the future") {
			t.Fatalf("stale or future report was not refused: %v %q %q", err, stdout, stderr)
		}
		assertContents()
	}

	phase.Store(1)
	skipped := []string{"skip-pinned " + assigned + " assigned-snapshot", "skip-pinned " + inFlight + " in-flight-operation",
		"skip-pinned " + rollback + " rollback-window", "skip-pinned " + pinnedLater + " in-flight-operation", "skip-untracked " + unknown}
	preview, stderr, err := invoke("prune", "--report", reportFile)
	if err != nil {
		t.Fatalf("prune preview: %v: %s", err, stderr)
	}
	assertOutput(preview, append(skipped, "would-remove "+unpinned)...)
	if countRows(preview, "would-remove ") != 1 || countRows(preview, "removed ") != 0 {
		t.Fatalf("preview lists an extra object to remove: %q", preview)
	}
	assertContents()

	confirmed, stderr, err := invoke("prune", "--report", reportFile, "--confirm")
	if err != nil {
		t.Fatalf("confirmed prune: %v: %s", err, stderr)
	}
	assertOutput(confirmed, append(skipped, "removed "+unpinned)...)
	if countRows(confirmed, "removed ") != 1 || countRows(confirmed, "would-remove ") != 0 {
		t.Fatalf("confirmed prune removed an extra object: %q", confirmed)
	}
	assertContents(unpinned)
}

func countRows(output, prefix string) int {
	return strings.Count("\n"+output, "\n"+prefix)
}
