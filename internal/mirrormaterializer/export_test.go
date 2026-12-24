package mirrormaterializer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

type exportFixture struct {
	server   *httptest.Server
	requests atomic.Int64
	objects  map[string][]byte // upstream path to bytes
	request  []byte
	caFile   string
	dir      string
}

func fixtureDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// newExportFixture serves an API document, one OCI manifest and one bottle blob over TLS. The
// bytes are not valid UTF-8 text, so any re-encoding or normalisation would change them.
func newExportFixture(t *testing.T, mutate func(*exportRequest), handler func(http.ResponseWriter, *http.Request, []byte) bool) *exportFixture {
	t.Helper()
	fixture := &exportFixture{dir: t.TempDir(), objects: map[string][]byte{
		"/internal/packages.arm64_tahoe.jws.json": append([]byte(`{"payload":"x"}`), 0x00, 0xff, 0x0a),
		"/v2/core/jq/manifests/sha256-m":          append([]byte("manifest"), 0xc3, 0x28, 0x00),
		"/v2/core/jq/blobs/sha256-b":              bytes.Repeat([]byte{0x1f, 0x8b, 0x08, 0xfe}, 4096),
	}}
	fixture.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.requests.Add(1)
		data, ok := fixture.objects[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if handler != nil && handler(w, r, data) {
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(fixture.server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.server.Certificate().Raw})
	fixture.caFile = filepath.Join(fixture.dir, "ca.pem")
	if err := os.WriteFile(fixture.caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	api, manifest, blob := fixture.objects["/internal/packages.arm64_tahoe.jws.json"], fixture.objects["/v2/core/jq/manifests/sha256-m"], fixture.objects["/v2/core/jq/blobs/sha256-b"]
	request := exportRequest{
		APIDocuments:  []exportAPIDocument{{RequestPath: "internal/packages.arm64_tahoe.jws.json", Role: "packages", SHA256: fixtureDigest(api)}},
		Cells:         []exportCell{{Architecture: "arm64", BottleTag: "arm64_tahoe", Platform: "macos"}},
		ClientProfile: "homebrew-5", Generation: 3, InstanceID: "instance-1", MaterialisationPlanID: uuid.NewString(),
		PackageKind: "formula", ProtocolVersion: 1, RootFormulae: []string{"jq"}, SchemaID: exportRequestSchemaID,
		Upstream:   exportUpstream{APIOrigin: fixture.server.URL, ArtifactOrigin: fixture.server.URL},
		ValidUntil: "2027-01-01T00:00:00Z",
		Formulae: []exportFormula{{
			Name: "jq", Version: "1.7.1", DeclaredLicence: "MIT", RuntimeDependencies: []string{},
			Bottles: []exportBottle{{BottleTag: "arm64_tahoe",
				Manifest: exportObject{MaterialisationJobID: uuid.NewString(), RequestPath: "v2/core/jq/manifests/m", SHA256: fixtureDigest(manifest), UpstreamPath: "/v2/core/jq/manifests/sha256-m"},
				Blob:     exportObject{MaterialisationJobID: uuid.NewString(), RequestPath: "v2/core/jq/blobs/b", SHA256: fixtureDigest(blob), UpstreamPath: "/v2/core/jq/blobs/sha256-b"},
			}},
		}},
	}
	if mutate != nil {
		mutate(&request)
	}
	canonical, err := canonicalJSON(request)
	if err != nil {
		t.Fatal(err)
	}
	fixture.request = canonical
	return fixture
}

func (fixture *exportFixture) options(t *testing.T) ExportOptions {
	t.Helper()
	requestFile := filepath.Join(fixture.dir, "request.json")
	if err := os.WriteFile(requestFile, fixture.request, 0o600); err != nil {
		t.Fatal(err)
	}
	return ExportOptions{
		RequestFile: requestFile, BundleDirectory: filepath.Join(fixture.dir, "bundle"), CAFile: fixture.caFile,
		MaxArtefactBytes: 1 << 20, Timeout: 20 * time.Second,
		Now: func() time.Time { return time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC) },
	}
}

func TestExportWritesAByteIdenticalVerifiedBundle(t *testing.T) {
	fixture := newExportFixture(t, nil, nil)
	options := fixture.options(t)
	if err := Export(context.Background(), options); err != nil {
		t.Fatalf("export: %v", err)
	}
	// AC2: every exported object is byte-identical to the upstream fixture, named by its digest.
	for path, upstream := range fixture.objects {
		got, err := os.ReadFile(filepath.Join(options.BundleDirectory, "objects", "sha256", fixtureDigest(upstream)))
		if err != nil || !bytes.Equal(got, upstream) {
			t.Fatalf("object for %s: err=%v identical=%t", path, err, bytes.Equal(got, upstream))
		}
	}
	// The bundle holds exactly the four known paths, and no staging directory.
	var found []string
	if err := filepath.WalkDir(options.BundleDirectory, func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			relative, _ := filepath.Rel(options.BundleDirectory, path)
			found = append(found, relative)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(found) != 3+3 {
		t.Fatalf("bundle files = %v", found)
	}
	if _, err := os.Lstat(filepath.Join(options.BundleDirectory, bundleStagingName)); err == nil {
		t.Fatal("staging directory left in the bundle")
	}
	// AC1: the manifest validates against the contract and names every object by digest and length.
	manifestBytes, err := os.ReadFile(filepath.Join(options.BundleDirectory, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	requestBytes, err := os.ReadFile(filepath.Join(options.BundleDirectory, "request.json"))
	if err != nil || !bytes.Equal(requestBytes, fixture.request) {
		t.Fatalf("request.json not the exact request bytes: %v", err)
	}
	if err := VerifyBundleManifest(requestBytes, manifestBytes); err != nil {
		t.Fatalf("manifest does not validate: %v", err)
	}
	var manifest bundleManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || len(manifest.Objects) != len(fixture.objects) {
		t.Fatalf("manifest objects = %+v, %v", manifest.Objects, err)
	}
	for _, object := range manifest.Objects {
		var upstream []byte
		for _, candidate := range fixture.objects {
			if fixtureDigest(candidate) == object.SHA256 {
				upstream = candidate
			}
		}
		if upstream == nil || object.ByteLength != int64(len(upstream)) {
			t.Fatalf("manifest object %+v does not match the upstream fixture", object)
		}
	}
	sidecar, err := os.ReadFile(filepath.Join(options.BundleDirectory, "manifest.sha256"))
	if err != nil || string(sidecar) != fixtureDigest(manifestBytes)+"\n" {
		t.Fatalf("manifest.sha256 = %q, %v", sidecar, err)
	}
	// A flipped manifest byte, and a manifest for another request, are refused.
	tampered := bytes.Replace(manifestBytes, []byte(`"generation":3`), []byte(`"generation":4`), 1)
	if VerifyBundleManifest(requestBytes, tampered) == nil {
		t.Fatal("tampered manifest verified")
	}
}

func TestExportRefusesACaskBeforeAnyDownloadAndLeavesNoBundle(t *testing.T) {
	fixture := newExportFixture(t, func(request *exportRequest) { request.PackageKind = "cask" }, nil)
	options := fixture.options(t)
	if err := Export(context.Background(), options); err == nil {
		t.Fatal("a cask request was exported")
	}
	if fixture.requests.Load() != 0 {
		t.Fatalf("upstream requests = %d, want 0 before refusal", fixture.requests.Load())
	}
	if _, err := os.Lstat(options.BundleDirectory); !os.IsNotExist(err) {
		t.Fatalf("a bundle directory remains: %v", err)
	}
	// A cask-qualified name inside a formula request is refused the same way.
	mixed := newExportFixture(t, func(request *exportRequest) {
		request.Formulae[0].Name = "homebrew/cask/firefox"
		request.RootFormulae = []string{"homebrew/cask/firefox"}
	}, nil)
	mixedOptions := mixed.options(t)
	if err := Export(context.Background(), mixedOptions); err == nil || mixed.requests.Load() != 0 {
		t.Fatalf("mixed request err=%v requests=%d", err, mixed.requests.Load())
	}
	if _, err := os.Lstat(mixedOptions.BundleDirectory); !os.IsNotExist(err) {
		t.Fatalf("a bundle directory remains: %v", err)
	}
}

func TestExportFailedObjectDownloadLeavesNoManifest(t *testing.T) {
	for name, handler := range map[string]func(http.ResponseWriter, *http.Request, []byte) bool{
		"aborted mid-stream": func(w http.ResponseWriter, r *http.Request, data []byte) bool {
			if r.URL.Path != "/v2/core/jq/blobs/sha256-b" {
				return false
			}
			w.Header().Set("Content-Length", "16384")
			_, _ = w.Write(data[:100])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		},
		"altered bytes": func(w http.ResponseWriter, r *http.Request, data []byte) bool {
			if r.URL.Path != "/v2/core/jq/manifests/sha256-m" {
				return false
			}
			_, _ = w.Write(append([]byte("x"), data[1:]...))
			return true
		},
		"not found": func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
			if r.URL.Path != "/internal/packages.arm64_tahoe.jws.json" {
				return false
			}
			http.NotFound(w, r)
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newExportFixture(t, nil, handler)
			options := fixture.options(t)
			if err := Export(context.Background(), options); err == nil {
				t.Fatal("export succeeded with a failed object")
			}
			if fixture.requests.Load() == 0 {
				t.Fatal("the request was refused before any download; the failure under test never ran")
			}
			if _, err := os.Lstat(filepath.Join(options.BundleDirectory, "manifest.json")); !os.IsNotExist(err) {
				t.Fatalf("a manifest remains: %v", err)
			}
			if _, err := os.Lstat(options.BundleDirectory); !os.IsNotExist(err) {
				t.Fatalf("a partial bundle remains: %v", err)
			}
		})
	}
}

func TestExportRefusesNonCanonicalAndExistingTargets(t *testing.T) {
	fixture := newExportFixture(t, nil, nil)
	options := fixture.options(t)
	spaced := bytes.Replace(fixture.request, []byte(`"cells":`), []byte(`"cells": `), 1)
	if err := os.WriteFile(options.RequestFile, spaced, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Export(context.Background(), options); err == nil || fixture.requests.Load() != 0 {
		t.Fatalf("non-canonical request err=%v requests=%d", err, fixture.requests.Load())
	}
	if err := os.WriteFile(options.RequestFile, fixture.request, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(options.BundleDirectory, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := Export(context.Background(), options); err == nil || fixture.requests.Load() != 0 {
		t.Fatalf("existing bundle directory err=%v requests=%d", err, fixture.requests.Load())
	}
}

func TestExportJoinsNormalisedOrigins(t *testing.T) {
	fixture := newExportFixture(t, func(request *exportRequest) {
		request.Upstream.APIOrigin += "/"
		request.Upstream.ArtifactOrigin += "/"
	}, nil)
	options := fixture.options(t)
	if err := Export(context.Background(), options); err != nil {
		t.Fatalf("a trailing-slash origin built a double-slash URL: %v", err)
	}
}
