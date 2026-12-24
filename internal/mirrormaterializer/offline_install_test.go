//go:build linux && offline_mirror_harness

package mirrormaterializer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

const (
	offlineTarget     = "share/fixture/target.txt"
	offlineDependency = "share/fixture/dependency.txt"
	offlineTargetBody = "synthetic formula payload\n"
	offlineDepBody    = "synthetic dependency payload\n"
)

// offlineMirrorFixture is the consumer view of the retained-all import fixture.
// URLs and digests must come from the exported request and its published tree,
// not a second test mirror or a path guessed by the consumer.
type offlineMirrorFixture struct {
	artifactBase string // HTTPS generation artifact prefix, ending in a slash.
	caFile       string
	maxBytes     int64
	target       exportObject
	dependency   exportObject
}

func importOfflineConsumerFixture(t *testing.T, bottles [2][]byte, observe func(*http.Request) bool) offlineMirrorFixture {
	t.Helper()
	fixture := newImportFixture(t, importVariant{bottles: bottles, mirrorRequest: observe})
	if err := Import(t.Context(), fixture.options); err != nil {
		t.Fatalf("import the exported fixture and verify HTTPS readback: %v", err)
	}
	consumer := offlineMirrorFixture{
		artifactBase: fmt.Sprintf("%s%s/%d/%s/", fixture.options.MirrorBaseURL, GenerationsDirectory,
			fixture.request.Generation, generationArtifactPrefix),
		caFile:   fixture.options.CAFile,
		maxBytes: fixture.options.MaxArtefactBytes,
	}
	for _, formula := range fixture.request.Formulae {
		switch formula.Name {
		case importTestApp:
			if !slices.Equal(fixture.request.RootFormulae, []string{formula.Name}) ||
				!slices.Equal(formula.RuntimeDependencies, []string{importTestLib}) || len(formula.Bottles) != 1 {
				t.Fatal("expected the signed fixture root and its dependency")
			}
			consumer.target = formula.Bottles[0].Blob
		case importTestLib:
			if len(formula.Bottles) != 1 {
				t.Fatal("expected one dependency bottle in the fixture")
			}
			consumer.dependency = formula.Bottles[0].Blob
		}
	}
	if consumer.target.RequestPath == "" || consumer.dependency.RequestPath == "" {
		t.Fatal("exported fixture is missing the root or dependency bottle")
	}
	return consumer
}

// TestOfflineMirrorInstall exercises a fixture consumer, not Homebrew or an
// admitted endpoint. Only the fixture HTTPS handler reads the published tree.
func TestOfflineMirrorInstall(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatalf("expected a loopback-only container: %v", err)
	}

	var requests offlineMirrorRequests
	fixture := importOfflineConsumerFixture(t, [2][]byte{
		offlineArchive(t, offlineTarget, offlineTargetBody),
		offlineArchive(t, offlineDependency, offlineDepBody),
	}, requests.observe)
	targetURL := fixture.artifactBase + fixture.target.RequestPath
	depURL := fixture.artifactBase + fixture.dependency.RequestPath
	if readback := requests.drain(); !slices.Contains(readback, targetURL) || !slices.Contains(readback, depURL) {
		t.Fatalf("importer did not read both served bottles back: %v", readback)
	}

	client, closeIdle, err := exportClient(fixture.caFile, fixture.maxBytes)
	if err != nil {
		t.Fatalf("create fixture HTTPS client: %v", err)
	}
	defer closeIdle()

	// Keep the dependency location between attempts. Each target gets a new
	// scratch destination, so the harness never needs to remove an installed file.
	depFile := filepath.Join(t.TempDir(), offlineDependency)
	install := func(targetFile string) error {
		if _, err := os.Stat(depFile); errors.Is(err, os.ErrNotExist) {
			if err := installOfflineArchive(t.Context(), client, depURL, fixture.dependency.SHA256, depFile, offlineDependency, fixture.maxBytes); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		return installOfflineArchive(t.Context(), client, targetURL, fixture.target.SHA256, targetFile, offlineTarget, fixture.maxBytes)
	}

	for _, phase := range []struct {
		name string
		urls []string
	}{
		{name: "cold install", urls: []string{depURL, targetURL}},
		{name: "warm reinstall", urls: []string{targetURL}},
	} {
		targetFile := filepath.Join(t.TempDir(), offlineTarget)
		if err := install(targetFile); err != nil {
			t.Fatalf("%s: %v", phase.name, err)
		}
		if got := requests.drain(); !slices.Equal(got, phase.urls) {
			t.Fatalf("%s: unexpected fixture HTTPS requests: %v", phase.name, got)
		}
		assertOfflineFile(t, targetFile, offlineTargetBody)
		assertOfflineFile(t, depFile, offlineDepBody)
		t.Logf("%s: installed the expected synthetic payload from the imported mirror", phase.name)
	}

	// Withhold only the response in the fixture server. The published files,
	// retained generations, transfer bundle and installed dependency stay put.
	targetFile := filepath.Join(t.TempDir(), offlineTarget)
	requests.withhold(targetURL)
	var refusal offlineMirrorHTTPError
	if err := install(targetFile); !errors.As(err, &refusal) || refusal.status != http.StatusNotFound {
		t.Fatalf("withheld bottle: wanted a mirror 404, got %v", err)
	}
	if got := requests.drain(); !slices.Equal(got, []string{targetURL}) {
		t.Fatalf("withheld bottle: unexpected fixture HTTPS requests: %v", got)
	}
	if _, err := os.Stat(targetFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("withheld bottle must leave no installed target, stat: %v", err)
	}
	assertOfflineFile(t, depFile, offlineDepBody)
	t.Log("withheld bottle: mirror returned 404 and no target was installed")
}

type offlineMirrorRequests struct {
	mu      sync.Mutex
	urls    []string
	missing string
}

func (r *offlineMirrorRequests) observe(req *http.Request) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	// The fixture is TLS-only. Keep the escaped path used in the actual request.
	address := "https://" + req.Host + req.URL.RequestURI()
	r.urls = append(r.urls, address)
	return address == r.missing
}

func (r *offlineMirrorRequests) drain() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	urls := r.urls
	r.urls = nil
	return urls
}

func (r *offlineMirrorRequests) withhold(address string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.missing = address
}

func assertOfflineFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path) // #nosec G304 -- fixed fixture archive path under t.TempDir.
	if err != nil || string(got) != want {
		t.Fatalf("read fixture payload %q, want %q: %v", got, want, err)
	}
}

func offlineArchive(t *testing.T, name, content string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(archive, content); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

type offlineMirrorHTTPError struct{ status int }

func (e offlineMirrorHTTPError) Error() string { return fmt.Sprintf("mirror HTTP %d", e.status) }

func installOfflineArchive(ctx context.Context, client *http.Client, address, digest, destination, member string, maximum int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer closeQuietly(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return offlineMirrorHTTPError{status: resp.StatusCode}
	}
	blob, err := io.ReadAll(io.LimitReader(resp.Body, maximum+1))
	if err != nil {
		return err
	}
	if int64(len(blob)) > maximum || fixtureDigest(blob) != digest {
		return errors.New("fixture archive digest or length mismatch")
	}

	// This is not a general archive installer. Accept just the known regular
	// member, and never use a path from the archive as an output destination.
	compressed, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return err
	}
	defer closeQuietly(compressed)
	archive := tar.NewReader(compressed)
	header, err := archive.Next()
	if err != nil || header.Name != member || header.Typeflag != tar.TypeReg || header.Size > maximum {
		return fmt.Errorf("unexpected fixture archive member: %v", err)
	}
	body, err := io.ReadAll(archive)
	if err != nil {
		return err
	}
	if _, err := archive.Next(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("expected exactly one fixture archive member: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	return os.WriteFile(destination, body, 0o600) // #nosec G306 -- test-owned destination and restrictive mode.
}
