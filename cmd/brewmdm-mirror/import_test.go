package main_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestImportCLIRefusesPartialBundlesWithoutPublishing(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "brewmdm-mirror")
	// Bound the build from the test binary's own deadline rather than a fixed
	// minute: a cold build cache on a busy 4-CPU runner can pass 60s.
	buildContext, cancelBuild := t.Context(), func() {}
	if deadline, ok := t.Deadline(); ok {
		buildContext, cancelBuild = context.WithDeadline(t.Context(), time.Now().Add(time.Until(deadline)/2))
	}
	defer cancelBuild()
	build := exec.CommandContext(buildContext, "go", "build", "-o", binary, ".") // #nosec G204 -- fixed build into a test-owned directory.
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build mirror CLI: %v: %s", err, output)
	}

	for _, tc := range []struct {
		name, class, role string
		manifest          []byte
	}{
		{name: "manifest not written yet", class: "incomplete", role: "bundle"},
		{name: "truncated manifest with matching sidecar", class: "altered", role: "manifest", manifest: []byte(`{"schemaId":`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			for _, name := range []string{"bundle/objects/sha256", "mirror/generations/1/api", "mirror/.brewmdm-import"} {
				if err := root.MkdirAll(name, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			request := []byte(`{}`)
			files := map[string][]byte{
				"bundle/request.json":          request,
				"bundle/manifest.sha256":       fmt.Appendf(nil, "%x\n", sha256.Sum256(tc.manifest)),
				"mirror/.brewmdm-import/lock":  nil,
				"mirror/generations/1/api/old": []byte("previous generation"),
			}
			if tc.manifest != nil {
				files["bundle/manifest.json"] = tc.manifest
			}
			for name, data := range files {
				if err := root.WriteFile(name, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			requestSum := sha256.Sum256(request)
			cmd := exec.CommandContext(ctx, binary, "import", // #nosec G204 -- the executable built above with test-owned arguments.
				"-bundle-directory", filepath.Join(dir, "bundle"),
				"-mirror-directory", filepath.Join(dir, "mirror"),
				"-mirror-base-url", "https://mirror.example.test/",
				"-request-digest", base64.RawURLEncoding.EncodeToString(requestSum[:]),
				"-max-artefact-bytes", "1048576", "-timeout", "20s")
			output, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || !bytes.Contains(output, []byte(tc.class+" ("+tc.role+")")) {
				t.Fatalf("import did not report the expected refusal: %v: %q", err, output)
			}
			if bytes.Contains(output, []byte(dir)) || bytes.Contains(output, []byte("https://")) {
				t.Fatalf("import diagnostic leaked a path or URL: %q", output)
			}
			old, err := root.ReadFile("mirror/generations/1/api/old")
			if err != nil || !bytes.Equal(old, files["mirror/generations/1/api/old"]) {
				t.Fatalf("prior generation changed: %v", err)
			}
			for parent, only := range map[string]string{"mirror/generations": "1", "mirror/.brewmdm-import": "lock"} {
				entries, err := os.ReadDir(filepath.Join(dir, parent))
				if err != nil || len(entries) != 1 || entries[0].Name() != only {
					t.Fatalf("%s changed after refusal: %v: %v", parent, entries, err)
				}
			}
		})
	}
}
