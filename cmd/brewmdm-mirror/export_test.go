package main_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestExportCLI runs the real executable: export needs no control plane or credential, writes a
// bundle whose bottle is byte-identical to the upstream fixture, and leaves nothing on a refusal.
func TestExportCLI(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "brewmdm-mirror")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".") // #nosec G204 -- fixed Go build of this package into a test-owned temporary directory.
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("executable is absent: %v: %s", err, output)
	}
	bottle := bytes.Repeat([]byte{0x1f, 0x8b, 0x08, 0xfe, 0x00}, 2048)
	manifest := []byte("oci manifest \xff\x00")
	api := []byte("{\"signed\":true}\n\xfe")
	objects := map[string][]byte{"/internal/packages.arm64_tahoe.jws.json": api, "/v2/jq/manifests/m": manifest, "/v2/jq/blobs/b": bottle}
	var requests int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if data, ok := objects[r.URL.Path]; ok {
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := func(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
	request := func(kind string) []byte {
		document := map[string]any{
			"apiDocuments":  []any{map[string]any{"requestPath": "internal/packages.arm64_tahoe.jws.json", "role": "packages", "sha256": digest(api)}},
			"cells":         []any{map[string]any{"architecture": "arm64", "bottleTag": "arm64_tahoe", "platform": "macos"}},
			"clientProfile": "homebrew-5", "generation": 1, "instanceId": "instance-1",
			"materialisationPlanId": "6f2c1c1e-0000-4000-8000-000000000001", "packageKind": kind, "protocolVersion": 1,
			"rootFormulae": []any{"jq"}, "schemaId": "urn:brewmdm:protocol:homebrew-offline-mirror-request:v1",
			"upstream":   map[string]any{"apiOrigin": server.URL, "artifactOrigin": server.URL},
			"validUntil": "2027-01-01T00:00:00Z",
			"formulae": []any{map[string]any{
				"declaredLicence": "MIT", "name": "jq", "runtimeDependencies": []any{}, "version": "1.7.1",
				"bottles": []any{map[string]any{"bottleTag": "arm64_tahoe",
					"manifest": map[string]any{"materialisationJobId": "6f2c1c1e-0000-4000-8000-000000000002", "requestPath": "v2/jq/manifests/m", "sha256": digest(manifest), "upstreamPath": "/v2/jq/manifests/m"},
					"blob":     map[string]any{"materialisationJobId": "6f2c1c1e-0000-4000-8000-000000000003", "requestPath": "v2/jq/blobs/b", "sha256": digest(bottle), "upstreamPath": "/v2/jq/blobs/b"},
				}},
			}},
		}
		// encoding/json sorts map keys, which is the canonical key order for these ASCII records.
		encoded, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	run := func(name string, requestBytes []byte) (string, string, error) {
		requestFile := filepath.Join(dir, name+"-request.json")
		if err := os.WriteFile(requestFile, requestBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		bundle := filepath.Join(dir, name+"-bundle")
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, binary, "export", "-request", requestFile, "-bundle-directory", bundle, "-ca-file", caFile, "-max-artefact-bytes", "1048576", "-timeout", "20s").CombinedOutput() // #nosec G204 -- the executable built above with test-owned arguments.
		return bundle, string(output), err
	}

	bundle, output, err := run("good", request("formula"))
	if err != nil || output != "bundle written\n" {
		t.Fatalf("export: %v: %q", err, output)
	}
	bundleRoot, err := os.OpenRoot(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bundleRoot.Close() }()
	exported, err := bundleRoot.Open("objects/sha256/" + digest(bottle))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = exported.Close() }()
	got, err := io.ReadAll(exported)
	if err != nil || !bytes.Equal(got, bottle) {
		t.Fatalf("exported bottle is not byte-identical to upstream: %v", err)
	}
	if _, err := os.Stat(filepath.Join(bundle, "manifest.json")); err != nil {
		t.Fatalf("no manifest: %v", err)
	}

	before := requests
	bundle, output, err = run("cask", request("cask"))
	if err == nil || requests != before {
		t.Fatalf("cask export err=%v upstream requests %d to %d", err, before, requests)
	}
	if _, statErr := os.Lstat(bundle); !os.IsNotExist(statErr) {
		t.Fatalf("a bundle remains after a refusal: %v", statErr)
	}
	if bytes.Contains([]byte(output), []byte(server.URL)) || bytes.Contains([]byte(output), []byte(dir)) {
		t.Fatalf("diagnostic names a URL or path: %q", output)
	}
}
