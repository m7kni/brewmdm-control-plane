package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket/buckettest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

// The server checks both stores at start, and a refusal says which rule it
// was in the closed vocabulary the start-up telemetry carries.
func TestVerifyPackageStorageChecksBothStores(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	start := func(updates, catalogue string) error {
		t.Helper()
		node, err := newNodeRegistry(nodeFingerprintConfig(), pool, uuid.New(), discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err := node.Register(t.Context()); err != nil {
			t.Fatal(err)
		}
		endpointUpdates, err := update.NewPackageStore(updates)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = endpointUpdates.Close() })
		var hosted *hostedPackageCatalogue
		if catalogue != "" {
			store, err := pkgcatalogue.NewStore(catalogue)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			hosted = &hostedPackageCatalogue{marker: store.Marker()}
		}
		err = verifyPackageStorage(t.Context(), node, endpointUpdates, hosted)
		if err != nil {
			deregisterNode(node, discardLogger())
		}
		return err
	}

	updates, catalogue := t.TempDir(), t.TempDir()
	if err := start(updates, catalogue); err != nil {
		t.Fatalf("first node = %v", err)
	}
	if err := start(updates, catalogue); err != nil {
		t.Fatalf("second node on the same directories = %v", err)
	}
	// A deployment without MDM has no catalogue directory to check.
	if err := start(updates, ""); err != nil {
		t.Fatalf("node without a catalogue = %v", err)
	}
	for name, directories := range map[string][2]string{
		"endpoint updates": {t.TempDir(), catalogue},
		"catalogue":        {updates, t.TempDir()},
	} {
		err := start(directories[0], directories[1])
		if err == nil || err.Error() != "package storage is not shared with the running nodes" {
			t.Fatalf("node with its own %s directory = %v, want the storage refusal", name, err)
		}
		step, cause := startupClosedCause(err)
		if step != obs.StepPackageStorage || cause != obs.CausePackageStorageNotShared {
			t.Fatalf("refusal is recorded as %q %q", step, cause)
		}
		if !obs.RecordRefusal(obs.WithLogger(t.Context(), discardLogger()), obs.Refusal{Surface: obs.SurfaceStartup, Step: step, Cause: cause}) {
			t.Fatal("the refusal is outside the closed start-up vocabulary")
		}
	}
}

// A node starts without its bucket, so that check-ins and Settings keep
// working, and moves packages only once the bucket has been checked. A node on
// another bucket is refused while the first one is live.
func TestPackageStorageStartsWithoutItsBucket(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	server := buckettest.Start(t)
	start := func(bucket string, logger *slog.Logger) (*packageStorage, error) {
		t.Helper()
		node, err := newNodeRegistry(nodeFingerprintConfig(), pool, uuid.New(), discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err := node.Register(t.Context()); err != nil {
			t.Fatal(err)
		}
		// Every node has its own directories.
		updates, err := update.NewPackageStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = updates.Close() })
		catalogue, err := pkgcatalogue.NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = catalogue.Close() })
		hosted := &hostedPackageCatalogue{store: catalogue, marker: catalogue.Marker()}
		connection := server.Connection(bucket)
		storage, err := openPackageStorage(&connection)
		if err != nil {
			t.Fatal(err)
		}
		storage.retry = 10 * time.Millisecond
		storage.attach(updates, hosted, new(nodes.LocalHealth))
		return storage, storage.start(t.Context(), node, updates, hosted, logger)
	}
	content := []byte("synthetic package")
	put := func(storage *packageStorage) error {
		return storage.catalogue.Put(sha256.Sum256(content), bytes.NewReader(content), int64(len(content)))
	}

	server.Refuse(true)
	first, err := start("packages", discardLogger())
	if err != nil {
		t.Fatalf("start without the bucket = %v, want a node that serves", err)
	}
	server.Refuse(false)
	deadline := time.Now().Add(30 * time.Second)
	for !first.verified.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the bucket was never checked again")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := put(first); err != nil {
		t.Fatalf("put once the bucket is checked = %v", err)
	}
	if second, err := start("packages", discardLogger()); err != nil || !second.verified.Load() {
		t.Fatalf("second node on the bucket = %v", err)
	}
	var refusal bytes.Buffer
	other, err := start("elsewhere", slog.New(slog.NewTextHandler(&refusal, nil)))
	if err == nil || err.Error() != nodes.ErrStorageNotShared.Error() {
		t.Fatalf("node on another bucket = %v, want the storage refusal", err)
	}
	if !strings.Contains(refusal.String(), "Settings > Features > Package storage") {
		t.Fatalf("the refused node logged %q, want the setting to correct", refusal.String())
	}
	if step, cause := startupClosedCause(err); step != obs.StepPackageStorage || cause != obs.CausePackageStorageNotShared {
		t.Fatalf("refusal is recorded as %q %q", step, cause)
	}
	if err := put(other); err == nil || other.verified.Load() {
		t.Fatal("a refused node can write to its bucket")
	}
}

func TestCopyPackageDirectoriesReportsDamage(t *testing.T) {
	server, updates := buckettest.Start(t), t.TempDir()
	bucket, err := packagebucket.Open(server.Connection("packages"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("synthetic package"))
	object := filepath.Join(updates, hex.EncodeToString(digest[:]))
	directories := []packageDirectory{{nodes.EndpointUpdatePackages, updates}, {nodes.PackageCatalogue, filepath.Join(updates, "absent")}}
	for _, step := range []struct {
		content, want string
		fails         bool
	}{
		{"synthetic package", `{"store":"endpoint-update-packages","copied":1,"alreadyPresent":0,"damaged":[]}`, false},
		{"synthetic package", `{"store":"endpoint-update-packages","copied":0,"alreadyPresent":1,"damaged":[]}`, false},
		{"synthetic damaged", `{"store":"endpoint-update-packages","copied":0,"alreadyPresent":0,"damaged":["` + hex.EncodeToString(digest[:]) + `"]}`, true},
	} {
		if err := os.WriteFile(object, []byte(step.content), 0o600); err != nil {
			t.Fatal(err)
		}
		var output strings.Builder
		if err := copyPackageDirectories(bucket, directories, &output); (err != nil) != step.fails {
			t.Fatalf("copy = %v, want a failure: %t", err, step.fails)
		}
		if strings.TrimSpace(output.String()) != step.want {
			t.Fatalf("report = %s, want %s", output.String(), step.want)
		}
	}
}
