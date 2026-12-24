//go:build linux || darwin

package mirrormaterializer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/homebrewapi"
	"golang.org/x/sys/unix"
)

const (
	importTestTag = "arm64_tahoe"
	importTestApp = "sample-app"
	importTestLib = "sample-lib"
)

// importTestKeys are two signing keys: the one the fixture pins and another.
var importTestKeys = sync.OnceValue(func() [2]*rsa.PrivateKey {
	var keys [2]*rsa.PrivateKey
	for index := range keys {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		keys[index] = key
	}
	return keys
})

// importVariant changes one thing on the way to a bundle. A nil hook keeps the
// bundle valid there.
type importVariant struct {
	bottles  [2][]byte // Root and dependency archives; nil keeps the default bytes.
	signer   *rsa.PrivateKey
	header   string
	declare  func(formulae map[string]map[string]any)
	manifest func(blob []byte) []byte
	plan     func(*exportRequest)
	// The same fixture bytes are served at the alternate upstream path.
	upstreamAlias     func(*exportRequest) (original, alternate string)
	appName, appImage string
	mirrorPrefix      string
	bundle            func(t *testing.T, directory string, fixture *importFixture)
	mirror            func(t *testing.T, directory string)
	mirrorRequest     func(*http.Request) bool // A true result withholds the response as a 404.
	options           func(*ImportOptions)
}

type importFixture struct {
	request           exportRequest
	requestBytes      []byte
	bottle            []byte
	bundle            string
	mirror            string
	options           ImportOptions
	corrupt           atomic.Bool
	mirrorConnections atomic.Int64
}

func importManifest(blob []byte) []byte {
	return []byte(fmt.Sprintf(`{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:%s","size":%d}]}`, fixtureDigest(blob), len(blob)))
}

func signImportDocument(t *testing.T, signer *rsa.PrivateKey, header string, payload []byte) []byte {
	t.Helper()
	protected := base64.RawURLEncoding.EncodeToString([]byte(header))
	digest := sha512.Sum512([]byte(protected + "." + string(payload)))
	signature, err := rsa.SignPSS(rand.Reader, signer, crypto.SHA512, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		t.Fatal(err)
	}
	document, err := json.Marshal(map[string]any{"payload": string(payload), "signatures": []any{map[string]any{
		"protected": protected, "header": map[string]any{"kid": "homebrew-1"}, "signature": base64.RawURLEncoding.EncodeToString(signature),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// newImportFixture runs the real Export against a TLS upstream, so the bundle
// under test is one the connected side writes, and serves the customer mirror
// directory over TLS with hidden paths denied.
func newImportFixture(t *testing.T, variant importVariant) *importFixture {
	t.Helper()
	fixture := &importFixture{bottle: bytes.Repeat([]byte{0x1f, 0x8b, 0x08, 0xfe, 0x00}, 3000)}
	dependency := bytes.Repeat([]byte{0x1f, 0x8b, 0x08, 0xc3, 0x28}, 2000)
	if variant.bottles[0] != nil {
		fixture.bottle = variant.bottles[0]
	}
	if variant.bottles[1] != nil {
		dependency = variant.bottles[1]
	}
	if variant.signer == nil {
		variant.signer = importTestKeys()[0]
	}
	if variant.header == "" {
		variant.header = `{"alg":"PS512","b64":false,"crit":["b64"]}`
	}
	if variant.manifest == nil {
		variant.manifest = importManifest
	}
	if variant.appName == "" {
		variant.appName, variant.appImage = importTestApp, importTestApp
	}
	if variant.mirrorPrefix == "" {
		variant.mirrorPrefix = "/bottles/"
	}
	bottleManifest, dependencyManifest := variant.manifest(fixture.bottle), importManifest(dependency)
	formulae := map[string]map[string]any{
		variant.appName: {
			"stable_version": "1.8.2", "revision": 1, "license": "MIT", "bottle_checksum": fixtureDigest(fixture.bottle),
			"bottle_manifest_checksum": fixtureDigest(bottleManifest),
			"stable_dependencies":      []any{importTestLib, map[string]any{"sample-builder": ":build"}, map[string]any{":macos": ":build"}},
			"stable_uses_from_macos":   []any{[]any{"sample-system-lib"}},
		},
		importTestLib: {
			"stable_version": "6.9.10", "license": map[string]any{":any_of": []any{"BSD-2-Clause", "MIT"}}, "bottle_tag": ":all",
			"bottle_checksum": fixtureDigest(dependency), "bottle_manifest_checksum": fixtureDigest(dependencyManifest),
		},
	}
	if variant.declare != nil {
		variant.declare(formulae)
	}
	payload, err := json.Marshal(map[string]any{"formulae": formulae, "casks": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	document := signImportDocument(t, variant.signer, variant.header, payload)
	upstream := map[string][]byte{"/internal/packages." + importTestTag + ".jws.json": document}
	object := func(kind string, name string, data []byte) exportObject {
		path := "v2/homebrew/core/" + name + "/" + kind + "/sha256:" + fixtureDigest(data)
		upstream["/"+path] = data
		return exportObject{MaterialisationJobID: uuid.NewString(), RequestPath: path, SHA256: fixtureDigest(data), UpstreamPath: "/" + path}
	}
	fixture.request = exportRequest{
		APIDocuments:  []exportAPIDocument{{RequestPath: "internal/packages." + importTestTag + ".jws.json", Role: "packages", SHA256: fixtureDigest(document)}},
		Cells:         []exportCell{{Architecture: "arm64", BottleTag: importTestTag, Platform: "macos"}},
		ClientProfile: importClientProfile, Generation: 3, InstanceID: "instance-1", MaterialisationPlanID: uuid.NewString(),
		PackageKind: "formula", ProtocolVersion: 1, RootFormulae: []string{variant.appName}, SchemaID: exportRequestSchemaID,
		ValidUntil: "2099-01-01T00:00:00Z",
		Formulae: []exportFormula{
			{Name: variant.appName, Version: "1.8.2_1", DeclaredLicence: "MIT", RuntimeDependencies: []string{importTestLib}, Bottles: []exportBottle{
				{BottleTag: importTestTag, Manifest: object("manifests", variant.appImage, bottleManifest), Blob: object("blobs", variant.appImage, fixture.bottle)}}},
			{Name: importTestLib, Version: "6.9.10", DeclaredLicence: `{":any_of":["BSD-2-Clause","MIT"]}`, RuntimeDependencies: []string{}, Bottles: []exportBottle{
				{BottleTag: importTestTag, Manifest: object("manifests", importTestLib, dependencyManifest), Blob: object("blobs", importTestLib, dependency)}}},
		},
	}
	if variant.plan != nil {
		variant.plan(&fixture.request)
	}
	if variant.upstreamAlias != nil {
		original, alternate := variant.upstreamAlias(&fixture.request)
		upstream[alternate] = upstream[original]
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := upstream[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(server.Close)
	fixture.request.Upstream = exportUpstream{APIOrigin: server.URL, ArtifactOrigin: server.URL}
	if fixture.requestBytes, err = canonicalJSON(fixture.request); err != nil {
		t.Fatal(err)
	}
	// Some platforms return an aliased temporary path. The importer requires a
	// real absolute path rather than resolving links itself.
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(directory, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	requestFile := filepath.Join(directory, "request.json")
	if err := os.WriteFile(requestFile, fixture.requestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.bundle, fixture.mirror = filepath.Join(directory, "bundle"), filepath.Join(directory, "mirror")
	if err := Export(context.Background(), ExportOptions{RequestFile: requestFile, BundleDirectory: fixture.bundle, CAFile: caFile, MaxArtefactBytes: 1 << 20, Timeout: 20 * time.Second}); err != nil {
		t.Fatalf("export the bundle under test: %v", err)
	}
	server.Close() // The connected-side listener is gone before isolated import or readback.
	// The mirror already serves something: an earlier generation and a loose object.
	if err := os.MkdirAll(filepath.Join(fixture.mirror, "generations", "2", "api"), 0o750); err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(fixture.mirror, importWorkspace)
	if err := os.Mkdir(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, importLockFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"generations/2/api/earlier": "earlier generation", "loose": "loose object"} {
		if err := os.WriteFile(filepath.Join(fixture.mirror, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if variant.bundle != nil {
		variant.bundle(t, fixture.bundle, fixture)
	}
	if variant.mirror != nil {
		variant.mirror(t, fixture.mirror)
	}
	served := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/.") {
			http.NotFound(w, r)
			return
		}
		if variant.mirrorRequest != nil && variant.mirrorRequest(r) {
			http.NotFound(w, r)
			return
		}
		if fixture.corrupt.Load() {
			_, _ = w.Write([]byte("corrupt served object"))
			return
		}
		http.StripPrefix(variant.mirrorPrefix, http.FileServer(http.Dir(fixture.mirror))).ServeHTTP(w, r)
	}))
	served.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			fixture.mirrorConnections.Add(1)
		}
	}
	served.StartTLS()
	t.Cleanup(served.Close)
	fixture.options = ImportOptions{
		BundleDirectory: fixture.bundle, RequestDigest: requestDigest(fixture.requestBytes), MirrorBaseURL: served.URL + variant.mirrorPrefix,
		MirrorDirectory: fixture.mirror, CAFile: caFile, MaxArtefactBytes: 1 << 20, Timeout: 20 * time.Second,
		apiKey: &importTestKeys()[0].PublicKey,
	}
	if variant.options != nil {
		variant.options(&fixture.options)
	}
	return fixture
}

// importTree is every entry below a directory, hidden ones included, with its
// mode and content.
func importTree(t *testing.T, directory string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(directory, name)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		value := info.Mode().String()
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(name) // #nosec G304 G122 -- test-owned directory.
			if err != nil {
				return err
			}
			value += " " + fixtureDigest(data)
		}
		tree[relative] = value
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestImportPublishesTheExportedBytesUnchanged(t *testing.T) {
	fixture := newImportFixture(t, importVariant{})
	before := importTree(t, fixture.mirror)
	if err := Import(context.Background(), fixture.options); err != nil {
		t.Fatalf("import: %v", err)
	}
	// AC3: every published file is byte-identical to the exported object.
	app := fixture.request.Formulae[0].Bottles[0]
	want := map[string]string{
		"generations/3/api/" + fixture.request.APIDocuments[0].RequestPath: fixture.request.APIDocuments[0].SHA256,
	}
	for _, formula := range fixture.request.Formulae {
		want["generations/3/artifacts/"+formula.Bottles[0].Manifest.RequestPath] = formula.Bottles[0].Manifest.SHA256
		want["generations/3/artifacts/"+formula.Bottles[0].Blob.RequestPath] = formula.Bottles[0].Blob.SHA256
	}
	after := importTree(t, fixture.mirror)
	published := 0
	for name, value := range before {
		if after[name] != value {
			t.Fatalf("%s changed from %q to %q", name, value, after[name])
		}
	}
	for name, value := range after {
		if _, existed := before[name]; existed {
			continue
		}
		if strings.HasPrefix(value, "d") {
			continue
		}
		published++
		if digest, ok := want[name]; !ok || value != "-r--r--r-- "+digest {
			t.Fatalf("published %s as %q, want the exported object %q", name, value, digest)
		}
		exported, err := os.ReadFile(filepath.Join(fixture.bundle, "objects", "sha256", want[name]))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(fixture.mirror, name)) // #nosec G304 -- test-owned directory.
		if err != nil || !bytes.Equal(got, exported) {
			t.Fatalf("%s is not byte-identical to the exported object: %v", name, err)
		}
	}
	if published != len(want) {
		t.Fatalf("published %d files, want %d", published, len(want))
	}
	if _, err := os.Lstat(filepath.Join(fixture.mirror, bundleStagingName)); !os.IsNotExist(err) {
		t.Fatalf("legacy staging remains: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(fixture.mirror, importWorkspace))
	if err != nil || len(entries) != 1 || entries[0].Name() != importLockFile {
		t.Fatalf("import workspace did not return to its original inventory: %v, %v", entries, err)
	}
	// T7: the bottle read back from the served URL is the exported bottle.
	client, closeIdle, err := exportClient(fixture.options.CAFile, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIdle()
	response, err := fetch(context.Background(), client, fixture.options.MirrorBaseURL+"generations/3/artifacts/"+app.Blob.RequestPath, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(response.Body)
	served, err := io.ReadAll(response.Body)
	if err != nil || !bytes.Equal(served, fixture.bottle) {
		t.Fatalf("served bottle differs from the exported one: %v", err)
	}
	// The same bundle again is a resume, not a second publication.
	if err := Import(context.Background(), fixture.options); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if again := importTree(t, fixture.mirror); !maps.Equal(again, after) {
		t.Fatalf("the resume changed the mirror: %v", again)
	}
}

func TestImportOfflinePublishesWithoutContactingTheMirror(t *testing.T) {
	fixture := newImportFixture(t, importVariant{})
	fixture.options.Offline = true
	fixture.options.CAFile = ""
	if err := Import(t.Context(), fixture.options); err != nil {
		t.Fatalf("offline import: %v", err)
	}
	blob := fixture.request.Formulae[0].Bottles[0].Blob
	name := filepath.Join(fixture.mirror, GenerationsDirectory, "3", generationArtifactPrefix, blob.RequestPath)
	published, err := os.ReadFile(name) // #nosec G304 -- test-owned directory.
	if err != nil || !bytes.Equal(published, fixture.bottle) {
		t.Fatalf("published bottle differs from the exported bytes: %v", err)
	}
	if got := fixture.mirrorConnections.Load(); got != 0 {
		t.Fatalf("offline import opened %d connections to the mirror", got)
	}
}

func replaceImportFile(t *testing.T, name string, data []byte) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(root)
	leaf := filepath.Base(name)
	if err := root.Remove(leaf); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(leaf, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func bottleObject(directory string, fixture *importFixture) string {
	return filepath.Join(directory, "objects", "sha256", fixture.request.Formulae[0].Bottles[0].Blob.SHA256)
}

// rewriteImportManifest changes the manifest and its sidecar together, as a
// self-consistent replacement would.
func rewriteImportManifest(t *testing.T, directory, from, to string) {
	t.Helper()
	name := filepath.Join(directory, "manifest.json")
	raw, err := os.ReadFile(name) // #nosec G304 -- test-owned directory.
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), from, to, 1)
	if changed == string(raw) {
		t.Fatalf("the manifest does not hold %q", from)
	}
	replaceImportFile(t, name, []byte(changed))
	replaceImportFile(t, filepath.Join(directory, "manifest.sha256"), []byte(fixtureDigest([]byte(changed))+"\n"))
}

// AC1 and AC2: each rejection class, with the publication directory unchanged,
// hidden staging included.
func TestImportRefusesAndLeavesTheMirrorUnchanged(t *testing.T) {
	for name, candidate := range map[string]struct {
		variant importVariant
		class   ImportClass
		role    string
	}{
		"missing object": {importVariant{bundle: func(t *testing.T, directory string, fixture *importFixture) {
			if err := os.Remove(bottleObject(directory, fixture)); err != nil {
				t.Fatal(err)
			}
		}}, ImportIncomplete, roleBundle},
		"missing manifest": {importVariant{bundle: func(t *testing.T, directory string, _ *importFixture) {
			if err := os.Remove(filepath.Join(directory, "manifest.json")); err != nil {
				t.Fatal(err)
			}
		}}, ImportIncomplete, roleBundle},
		"object left out of the manifest": {importVariant{bundle: func(t *testing.T, directory string, fixture *importFixture) {
			rewriteImportManifest(t, directory, fixture.request.Formulae[0].Bottles[0].Blob.SHA256, strings.Repeat("0", 64))
		}}, ImportIncomplete, RoleBottleBlob},
		"flipped byte": {importVariant{bundle: func(t *testing.T, directory string, fixture *importFixture) {
			flipped := bytes.Clone(fixture.bottle)
			flipped[100] ^= 1
			replaceImportFile(t, bottleObject(directory, fixture), flipped)
		}}, ImportAltered, RoleBottleBlob},
		"shortened object": {importVariant{bundle: func(t *testing.T, directory string, fixture *importFixture) {
			replaceImportFile(t, bottleObject(directory, fixture), fixture.bottle[:100])
		}}, ImportAltered, RoleBottleBlob},
		"wrong length in the manifest": {importVariant{bundle: func(t *testing.T, directory string, _ *importFixture) {
			rewriteImportManifest(t, directory, `"byteLength":15000`, `"byteLength":15001`)
		}}, ImportAltered, RoleBottleBlob},
		"manifest sidecar": {importVariant{bundle: func(t *testing.T, directory string, _ *importFixture) {
			replaceImportFile(t, filepath.Join(directory, "manifest.sha256"), []byte(strings.Repeat("0", 64)+"\n"))
		}}, ImportAltered, roleManifest},
		"extra object": {importVariant{bundle: func(t *testing.T, directory string, _ *importFixture) {
			if err := os.WriteFile(filepath.Join(directory, "objects", "sha256", strings.Repeat("0", 64)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}}, ImportAltered, roleBundle},
		"extra file": {importVariant{bundle: func(t *testing.T, directory string, _ *importFixture) {
			if err := os.WriteFile(filepath.Join(directory, "key.pem"), []byte("a bundle key"), 0o600); err != nil {
				t.Fatal(err)
			}
		}}, ImportAltered, roleBundle},
		"symbolic link": {importVariant{bundle: func(t *testing.T, directory string, fixture *importFixture) {
			outside := filepath.Join(filepath.Dir(directory), "outside")
			if err := os.Rename(bottleObject(directory, fixture), outside); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, bottleObject(directory, fixture)); err != nil {
				t.Fatal(err)
			}
		}}, ImportAltered, RoleBottleBlob},
		"hard link": {importVariant{bundle: func(t *testing.T, directory string, fixture *importFixture) {
			if err := os.Link(bottleObject(directory, fixture), filepath.Join(filepath.Dir(directory), "outside")); err != nil {
				t.Fatal(err)
			}
		}}, ImportAltered, RoleBottleBlob},
		"wrong-platform cell": {importVariant{plan: func(request *exportRequest) {
			request.Cells[0] = exportCell{Architecture: "x86_64", BottleTag: importTestTag, Platform: "linux"}
		}}, ImportWrongPlatform, roleRequest},
		"another platform's bottle": {importVariant{declare: func(formulae map[string]map[string]any) {
			formulae[importTestApp]["bottle_tag"] = ":arm64_sonoma"
		}}, ImportWrongPlatform, RoleBottleBlob},
		"unsupported client": {importVariant{plan: func(request *exportRequest) { request.ClientProfile = "homebrew-9" }}, ImportUnsupportedClient, roleManifest},
		"unknown manifest schema": {importVariant{bundle: func(t *testing.T, directory string, _ *importFixture) {
			rewriteImportManifest(t, directory, "mirror-manifest:v1", "mirror-manifest:v2")
		}}, ImportUnsupportedClient, roleManifest},
		"tag-addressed manifest": {importVariant{plan: func(request *exportRequest) {
			request.Formulae[0].Bottles[0].Manifest.RequestPath = "v2/homebrew/core/" + importTestApp + "/manifests/1.8.2"
		}}, ImportUnsupportedClient, RoleOCIManifest},
		"another formula's manifest path": {importVariant{plan: func(request *exportRequest) {
			manifest := &request.Formulae[0].Bottles[0].Manifest
			manifest.RequestPath = "v2/homebrew/core/another-formula/manifests/sha256:" + manifest.SHA256
		}}, ImportUnsupportedClient, RoleOCIManifest},
		"manifest under a blob path": {importVariant{plan: func(request *exportRequest) {
			manifest := &request.Formulae[0].Bottles[0].Manifest
			manifest.RequestPath = "v2/homebrew/core/" + importTestApp + "/blobs/sha256:" + manifest.SHA256
		}}, ImportUnsupportedClient, RoleOCIManifest},
		"blob outside the OCI namespace": {importVariant{plan: func(request *exportRequest) {
			blob := &request.Formulae[0].Bottles[0].Blob
			blob.RequestPath = "archive/" + importTestApp + "/blobs/sha256:" + blob.SHA256
		}}, ImportUnsupportedClient, RoleBottleBlob},
		"upstream blob at the wrong path": {importVariant{upstreamAlias: func(request *exportRequest) (string, string) {
			blob := &request.Formulae[0].Bottles[0].Blob
			original := blob.UpstreamPath
			blob.UpstreamPath = "/archive/" + importTestApp + "/blobs/sha256:" + blob.SHA256
			return original, blob.UpstreamPath
		}}, ImportUnsupportedClient, RoleBottleBlob},
		"duplicate v2 segment under a v2 mirror": {importVariant{mirrorPrefix: "/v2/cache/"}, ImportUnsupportedClient, RoleOCIManifest},
		"another API document":                   {importVariant{plan: func(request *exportRequest) { request.APIDocuments[0].Role = "formula" }}, ImportUnsupportedClient, RoleAPIDocument},
		"no signed manifest digest": {importVariant{declare: func(formulae map[string]map[string]any) {
			delete(formulae[importTestApp], "bottle_manifest_checksum")
		}}, ImportUnsupportedClient, RoleOCIManifest},
		"OCI index": {importVariant{manifest: func(blob []byte) []byte {
			return []byte(`{"schemaVersion":2,"manifests":[{"digest":"sha256:` + fixtureDigest(blob) + `"}]}`)
		}}, ImportUnsupportedClient, RoleOCIManifest},
		"two layers": {importVariant{manifest: func(blob []byte) []byte {
			layer := fmt.Sprintf(`{"digest":"sha256:%s","size":%d}`, fixtureDigest(blob), len(blob))
			return []byte(`{"schemaVersion":2,"layers":[` + layer + "," + layer + `]}`)
		}}, ImportAltered, RoleOCIManifest},
		"layer served from elsewhere": {importVariant{manifest: func(blob []byte) []byte {
			return []byte(fmt.Sprintf(`{"schemaVersion":2,"layers":[{"digest":"sha256:%s","size":%d,"urls":["https://elsewhere.example.test/blob"]}]}`, fixtureDigest(blob), len(blob)))
		}}, ImportAltered, RoleOCIManifest},
		"layer of another length": {importVariant{manifest: func(blob []byte) []byte {
			return []byte(fmt.Sprintf(`{"schemaVersion":2,"layers":[{"digest":"sha256:%s","size":%d}]}`, fixtureDigest(blob), len(blob)+1))
		}}, ImportAltered, RoleOCIManifest},
		"signed by another key": {importVariant{signer: importTestKeys()[1]}, ImportAltered, RoleAPIDocument},
		"not signed upstream":   {importVariant{options: func(options *ImportOptions) { options.apiKey = nil }}, ImportAltered, RoleAPIDocument},
		"another algorithm":     {importVariant{header: `{"alg":"RS512","b64":false}`}, ImportAltered, RoleAPIDocument},
		"encoded payload":       {importVariant{header: `{"alg":"PS512"}`}, ImportAltered, RoleAPIDocument},
		"declared bottle digest": {importVariant{declare: func(formulae map[string]map[string]any) {
			formulae[importTestApp]["bottle_checksum"] = strings.Repeat("0", 64)
		}}, ImportAltered, RoleBottleBlob},
		"declared manifest digest": {importVariant{declare: func(formulae map[string]map[string]any) {
			formulae[importTestApp]["bottle_manifest_checksum"] = strings.Repeat("0", 64)
		}}, ImportAltered, RoleOCIManifest},
		"declared version": {importVariant{declare: func(formulae map[string]map[string]any) { formulae[importTestApp]["revision"] = 2 }}, ImportAltered, RoleAPIDocument},
		"declared licence": {importVariant{declare: func(formulae map[string]map[string]any) { formulae[importTestApp]["license"] = "ISC" }}, ImportAltered, RoleAPIDocument},
		"no licence":       {importVariant{declare: func(formulae map[string]map[string]any) { delete(formulae[importTestApp], "license") }}, ImportIncomplete, RoleAPIDocument},
		"no bottle":        {importVariant{declare: func(formulae map[string]map[string]any) { delete(formulae[importTestApp], "bottle_checksum") }}, ImportIncomplete, RoleBottleBlob},
		"unsigned formula": {importVariant{declare: func(formulae map[string]map[string]any) { delete(formulae, importTestLib) }}, ImportAltered, RoleAPIDocument},
		"missing dependency": {importVariant{declare: func(formulae map[string]map[string]any) {
			formulae[importTestApp]["stable_dependencies"] = []any{importTestLib, "sample-extra"}
		}}, ImportIncomplete, roleRequest},
		"undeclared dependency": {importVariant{declare: func(formulae map[string]map[string]any) {
			formulae[importTestApp]["stable_dependencies"] = []any{map[string]any{importTestLib: ":build"}}
		}}, ImportAltered, roleRequest},
		"formula outside the closure": {importVariant{
			declare: func(formulae map[string]map[string]any) { delete(formulae[importTestApp], "stable_dependencies") },
			plan:    func(request *exportRequest) { request.Formulae[0].RuntimeDependencies = []string{} },
		}, ImportAltered, roleRequest},
		"wrong request digest": {importVariant{options: func(options *ImportOptions) {
			options.RequestDigest = requestDigest([]byte("another request"))
		}}, ImportUnauthorised, roleRequest},
		"replayed generation": {importVariant{mirror: func(t *testing.T, directory string) {
			if err := os.Mkdir(filepath.Join(directory, "generations", "4"), 0o750); err != nil {
				t.Fatal(err)
			}
		}}, ImportUnauthorised, roleGeneration},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newImportFixture(t, candidate.variant)
			before := importTree(t, fixture.mirror)
			err := Import(context.Background(), fixture.options)
			var refusal *ImportRefusal
			if !errors.As(err, &refusal) || refusal.Class != candidate.class || refusal.Role != candidate.role {
				t.Fatalf("import = %v, want refused as %s (%s)", err, candidate.class, candidate.role)
			}
			if after := importTree(t, fixture.mirror); !maps.Equal(before, after) {
				t.Fatalf("the refusal changed the mirror:\n%v\n%v", before, after)
			}
			if strings.Contains(err.Error(), fixture.bundle) || strings.Contains(err.Error(), "https://") {
				t.Fatalf("the diagnostic names a path or a URL: %v", err)
			}
		})
	}
}

func TestImportKeepsTheOCIPathForAVersionedFormula(t *testing.T) {
	fixture := newImportFixture(t, importVariant{
		appName: "sample-app+shim@2.1", appImage: "sample-appxshim/2.1", mirrorPrefix: "/v2/cache/",
		plan: func(request *exportRequest) {
			// The fixture's artifact domain begins with /v2, so the client omits
			// the upstream path's first v2 segment when it addresses the mirror.
			for i := range request.Formulae {
				bottle := &request.Formulae[i].Bottles[0]
				bottle.Manifest.RequestPath = strings.TrimPrefix(bottle.Manifest.RequestPath, "v2/")
				bottle.Blob.RequestPath = strings.TrimPrefix(bottle.Blob.RequestPath, "v2/")
			}
		},
	})
	if err := Import(context.Background(), fixture.options); err != nil {
		t.Fatalf("import: %v", err)
	}
	want := filepath.Join(fixture.mirror, "generations", "3", "artifacts", "homebrew", "core", "sample-appxshim", "2.1", "blobs", "sha256:"+fixtureDigest(fixture.bottle))
	if got, err := os.ReadFile(want); err != nil || !bytes.Equal(got, fixture.bottle) { // #nosec G304 -- test-owned directory.
		t.Fatalf("the canonical bottle path does not contain the fixture bytes: %v", err)
	}
}

func TestImportReservedRootRefusesOnlineWriterBelowGeneration(t *testing.T) {
	mirror := t.TempDir()
	workspace := filepath.Join(mirror, importWorkspace)
	inside := filepath.Join(mirror, GenerationsDirectory, "3", "artifacts")
	for _, dir := range []string{workspace, inside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(workspace, importLockFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(inside)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(root)
	before := importTree(t, mirror)
	// An empty upstream is deliberately inert. Refusal must precede even the
	// online writer's creation of its private staging directory.
	if err := materialise(t.Context(), http.DefaultClient, root, "sample-object", "", "", 1); !errors.Is(err, errRefused) {
		t.Fatalf("online materialisation inside an offline generation = %v, want refusal", err)
	}
	if after := importTree(t, mirror); !maps.Equal(before, after) {
		t.Fatalf("online writer changed an offline generation: %v", after)
	}
}

func TestImportDoesNotPublishWhileWorkspaceIsLocked(t *testing.T) {
	fixture := newImportFixture(t, importVariant{})
	lock, err := os.Open(filepath.Join(fixture.mirror, importWorkspace, importLockFile))
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(lock)
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { // #nosec G115 -- the fixture owns a valid descriptor.
		t.Fatal(err)
	}
	before := importTree(t, fixture.mirror)
	if err := Import(t.Context(), fixture.options); !errors.Is(err, errRefused) {
		t.Fatalf("locked import = %v, want refusal", err)
	}
	if after := importTree(t, fixture.mirror); !maps.Equal(before, after) {
		t.Fatalf("locked import changed the mirror: %v", after)
	}
}

func TestImportRefusesAnAmbiguousReplayFloor(t *testing.T) {
	fixture := newImportFixture(t, importVariant{mirror: func(t *testing.T, directory string) {
		if err := os.Mkdir(filepath.Join(directory, "generations", "02"), 0o750); err != nil {
			t.Fatal(err)
		}
	}})
	before := importTree(t, fixture.mirror)
	var refusal *ImportRefusal
	if err := Import(t.Context(), fixture.options); !errors.As(err, &refusal) || refusal.Class != ImportAltered || refusal.Role != roleGeneration {
		t.Fatalf("import with a noncanonical generation = %v, want altered generation", err)
	}
	if after := importTree(t, fixture.mirror); !maps.Equal(before, after) {
		t.Fatalf("import changed a mirror with an ambiguous floor: %v", after)
	}
}

func TestImportPublishesServedDirectoryModesUnderRestrictiveUmask(t *testing.T) {
	const child = "BREWMDM_TEST_IMPORT_UMASK_CHILD"
	if os.Getenv(child) != "1" {
		bin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, "-test.run=^TestImportPublishesServedDirectoryModesUnderRestrictiveUmask$") // #nosec G204 -- re-exec only this test binary.
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated import: %v\n%s", err, output)
		}
		return
	}

	// Umask is process-wide. Only the isolated test binary changes it.
	unix.Umask(0o022)
	fixture := newImportFixture(t, importVariant{})
	before := importTree(t, fixture.mirror)
	unix.Umask(0o077)
	if err := Import(t.Context(), fixture.options); err != nil {
		t.Fatal(err)
	}
	generation := filepath.Join(fixture.mirror, "generations", "3")
	if err := filepath.WalkDir(generation, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if got := info.Mode(); got != fs.ModeDir|0o755 {
			t.Errorf("served directory %s mode = %v, want 0755", strings.TrimPrefix(name, fixture.mirror+"/"), got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	after := importTree(t, fixture.mirror)
	for name := range after {
		if name == "generations/3" || strings.HasPrefix(name, "generations/3/") {
			delete(after, name)
		}
	}
	if !maps.Equal(before, after) {
		t.Fatal("fresh import changed entries outside the new generation")
	}

	t.Run("refusal leaves no scratch", func(t *testing.T) {
		before := importTree(t, fixture.mirror)
		// Remove all owner permissions from the new scratch directory. The
		// refusal must clean it up even if the directory cannot be opened.
		unix.Umask(0o777)
		if err := Import(t.Context(), fixture.options); !errors.Is(err, errRefused) {
			t.Fatalf("import with inaccessible scratch = %v, want refusal", err)
		}
		// Read the workspace entries without opening their children, so a
		// leaked mode-000 directory is detected even by an unprivileged test.
		entries, err := os.ReadDir(filepath.Join(fixture.mirror, importWorkspace))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != importLockFile {
			t.Fatalf("workspace after refusal has entries %v, want only the lock", entries)
		}
		if !maps.Equal(before, importTree(t, fixture.mirror)) {
			t.Fatal("scratch refusal changed the mirror")
		}
	})
}

func TestImportRetryRefusesInaccessibleServedDirectories(t *testing.T) {
	for _, name := range []string{".", "api/internal"} {
		t.Run(name, func(t *testing.T) {
			fixture := newImportFixture(t, importVariant{})
			if err := Import(t.Context(), fixture.options); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(fixture.mirror, "generations", "3", name)
			if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- owner-only mode on a test directory, not a file.
				t.Fatal(err)
			}
			before := importTree(t, fixture.mirror)
			var refusal *ImportRefusal
			if err := Import(t.Context(), fixture.options); !errors.As(err, &refusal) || refusal.Class != ImportAltered || refusal.Role != roleGeneration {
				t.Errorf("retry with an owner-only served directory = %v, want altered generation", err)
			}
			if after := importTree(t, fixture.mirror); !maps.Equal(before, after) {
				t.Fatal("retry changed an existing generation or its surroundings")
			}
		})
	}
}

func TestImportRetryRequiresExactDirectoryInventory(t *testing.T) {
	fixture := newImportFixture(t, importVariant{})
	if err := Import(t.Context(), fixture.options); err != nil {
		t.Fatal(err)
	}
	// An extra empty directory must not be silently ignored during retry.
	if err := os.Mkdir(filepath.Join(fixture.mirror, "generations", "3", "unexpected"), 0o750); err != nil {
		t.Fatal(err)
	}
	before := importTree(t, fixture.mirror)
	var refusal *ImportRefusal
	if err := Import(t.Context(), fixture.options); !errors.As(err, &refusal) || refusal.Class != ImportAltered || refusal.Role != roleGeneration {
		t.Fatalf("retry with an extra directory = %v, want altered generation", err)
	}
	if after := importTree(t, fixture.mirror); !maps.Equal(before, after) {
		t.Fatalf("retry changed the generation: %v", after)
	}
}

// An ordinary rename can replace an empty directory. Call the platform
// publication wrapper itself and require both original identities to survive.
func TestImportPublishDirectoryRefusesAnExistingEmptyDestination(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(root)
	const source = "private/tree"
	const target = "served/3"
	for _, name := range []string{source, target} {
		if err := root.MkdirAll(name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const parentFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW
	from, err := root.OpenFile("private", parentFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(from)
	to, err := root.OpenFile("served", parentFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuietly(to)
	beforeSource, err := root.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	beforeTarget, err := root.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishImportDirectory(from, "tree", to, "3"); !errors.Is(err, os.ErrExist) {
		t.Errorf("publish with an empty destination = %v, want target exists", err)
	}
	for _, dir := range []struct {
		name   string
		before os.FileInfo
	}{{source, beforeSource}, {target, beforeTarget}} {
		after, err := root.Stat(dir.name)
		if err != nil || !os.SameFile(dir.before, after) {
			t.Fatalf("directory identity did not survive refusal: %s (%v)", filepath.Base(dir.name), err)
		}
	}
}

func TestImportNeverReplacesAPublishedGeneration(t *testing.T) {
	fixture := newImportFixture(t, importVariant{mirror: func(t *testing.T, directory string) {
		if err := os.MkdirAll(filepath.Join(directory, "generations", "3", "api"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "generations", "3", "api", "other"), []byte("another tree"), 0o600); err != nil {
			t.Fatal(err)
		}
	}})
	before := importTree(t, fixture.mirror)
	var refusal *ImportRefusal
	if err := Import(context.Background(), fixture.options); !errors.As(err, &refusal) || refusal.Class != ImportAltered || refusal.Role != roleGeneration {
		t.Fatalf("import over another tree = %v", err)
	}
	if after := importTree(t, fixture.mirror); !maps.Equal(before, after) {
		t.Fatalf("the published generation changed: %v", after)
	}
}

// A served copy that does not verify is named, and the same import resumes from
// the whole tree once the service is right.
func TestImportNamesAFailedReadbackAndResumes(t *testing.T) {
	fixture := newImportFixture(t, importVariant{})
	fixture.corrupt.Store(true)
	if err := Import(context.Background(), fixture.options); !errors.Is(err, ErrReadback) {
		t.Fatalf("import over a corrupt service = %v, want the readback refusal", err)
	}
	blob := filepath.Join(fixture.mirror, "generations", "3", "artifacts", fixture.request.Formulae[0].Bottles[0].Blob.RequestPath)
	if got, err := os.ReadFile(blob); err != nil || !bytes.Equal(got, fixture.bottle) { // #nosec G304 -- test-owned directory.
		t.Fatalf("the published tree is not whole: %v", err)
	}
	fixture.corrupt.Store(false)
	if err := Import(context.Background(), fixture.options); err != nil {
		t.Fatalf("resume: %v", err)
	}
}

func TestImportPinsTheUpstreamSigningKey(t *testing.T) {
	key, err := homebrewapi.PinnedKey()
	if err != nil || key.N.BitLen() != 4096 || key.E != 65537 {
		t.Fatalf("pinned key: %v", err)
	}
	// SHA-256 of the DER SubjectPublicKeyInfo in upstream's Library/Homebrew/api/homebrew-1.pem.
	const upstream = "f73fb42960f2948890dfcc9ff2b964dff5d1771269207ff766f642baabcf0cbb"
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if got := fixtureDigest(der); got != upstream {
		t.Fatalf("pinned key fingerprint = %s, want %s", got, upstream)
	}
}

func TestImportReadsDeclaredDependencies(t *testing.T) {
	for name, candidate := range map[string]struct {
		dependencies, usesFromMacOS string
		tag                         string
		required, optional          []string
	}{
		"plain and tagged":        {dependencies: `["a",{"b":":build"},{"c":[":build",":test"]},{"d":":no_linkage"},{"e":":test"},{"f":":optional"}]`, tag: "arm64_tahoe", required: []string{"a", "d"}},
		"requirements":            {dependencies: `[":linux",{":macos":":build"},{":xcode":["14.1",":build"]}]`, tag: "arm64_tahoe"},
		"provided by macOS":       {usesFromMacOS: `[["zlib"],[{"flex":":build"}]]`, tag: "arm64_tahoe", optional: []string{"zlib"}},
		"needed before a release": {usesFromMacOS: `[["curl",{":since":":sonoma"}]]`, tag: "arm64_ventura", required: []string{"curl"}, optional: []string{"curl"}},
		"provided from a release": {usesFromMacOS: `[["curl",{":since":":sonoma"}]]`, tag: "arm64_sonoma", optional: []string{"curl"}},
		"newer than this build":   {usesFromMacOS: `[["curl",{":since":":later"}]]`, tag: "arm64_tahoe", required: []string{"curl"}, optional: []string{"curl"}},
		"build bound":             {usesFromMacOS: `[[{"swift":":build",":since":":sonoma"}]]`, tag: "arm64_ventura"},
	} {
		t.Run(name, func(t *testing.T) {
			document := "{"
			if candidate.dependencies != "" {
				document += `"stable_dependencies":` + candidate.dependencies
			} else {
				document += `"stable_uses_from_macos":` + candidate.usesFromMacOS
			}
			var declared declaredFormula
			if err := json.Unmarshal([]byte(document+"}"), &declared); err != nil {
				t.Fatal(err)
			}
			required, optional, err := declaredDependencies(declared, exportCell{Architecture: "arm64", BottleTag: candidate.tag, Platform: "macos"})
			if err != nil || !maps.Equal(required, importNames(candidate.required)) || !maps.Equal(optional, importNames(candidate.optional)) {
				t.Fatalf("required %v optional %v err %v", required, optional, err)
			}
		})
	}
	for _, malformed := range []string{`[7]`, `[{"a":7}]`, `[{"a":":build","b":":build"}]`} {
		var declared declaredFormula
		if err := json.Unmarshal([]byte(`{"stable_dependencies":`+malformed+"}"), &declared); err != nil {
			t.Fatal(err)
		}
		if _, _, err := declaredDependencies(declared, exportCell{BottleTag: "arm64_tahoe"}); err == nil {
			t.Fatalf("%s accepted", malformed)
		}
	}
}

func importNames(names []string) map[string]bool {
	set := map[string]bool{}
	for _, name := range names {
		set[name] = true
	}
	return set
}
