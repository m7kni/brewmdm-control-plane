package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket/buckettest"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker/markertest"
)

func TestPackageStoreRejectsUnsafeRoots(t *testing.T) {
	directory := t.TempDir()
	symlink := filepath.Join(t.TempDir(), "packages")
	if err := os.Symlink(directory, symlink); err != nil {
		t.Fatalf("make root symlink: %v", err)
	}
	if _, err := NewPackageStore("packages"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("relative root error = %v, want %v", err, ErrUnavailable)
	}
	if _, err := NewPackageStore(symlink); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("symlink root error = %v, want %v", err, ErrUnavailable)
	}
	if err := os.Chmod(directory, 0o777); err != nil { // #nosec G302 -- deliberately creates an unsafe test fixture.
		t.Fatalf("make root writable: %v", err)
	}
	if _, err := NewPackageStore(directory); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("writable root error = %v, want %v", err, ErrUnavailable)
	}
}

func TestPackageStorePublishesOnlyExactImmutableBytes(t *testing.T) {
	directory := t.TempDir()
	store, err := NewPackageStore(directory)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	contents := []byte("signed package bytes")
	expected := packageTestMaterial(contents)
	if err := store.Store(expected, bytes.NewReader(contents)); err != nil {
		t.Fatalf("store exact bytes: %v", err)
	}
	if err := store.Store(expected, bytes.NewReader(contents)); err != nil {
		t.Fatalf("store identical replay: %v", err)
	}
	download, err := store.Open(t.Context(), expected)
	if err != nil {
		t.Fatalf("open published bytes: %v", err)
	}
	got, readErr := io.ReadAll(download)
	closeErr := download.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(got, contents) {
		t.Fatalf("download = %q, read=%v close=%v", got, readErr, closeErr)
	}
	if err := store.Store(expected, bytes.NewReader(append(contents, 'x'))); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized replay error = %v, want %v", err, ErrInvalidInput)
	}
	name := filepath.Join(directory, packageTestName(expected))
	if err := os.WriteFile(name, []byte("different package data"), 0o600); err != nil {
		t.Fatalf("replace canonical package in test: %v", err)
	}
	if err := store.Store(expected, bytes.NewReader(contents)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("conflicting canonical replay error = %v, want %v", err, ErrUnavailable)
	}
}

// Two nodes can publish the same package, so a second publisher must leave the
// directory as it found it.
func TestPackageStoreReplayLeavesOnlyTheObject(t *testing.T) {
	directory := t.TempDir()
	store, err := NewPackageStore(directory)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	contents := []byte("package bytes published twice")
	expected := packageTestMaterial(contents)
	for range 2 {
		if err := store.Store(expected, bytes.NewReader(contents)); err != nil {
			t.Fatalf("store package: %v", err)
		}
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != packageTestName(expected) {
		t.Fatalf("directory holds %d entries after an identical replay, want only the object", len(entries))
	}
}

func openPackageStores(t *testing.T, directories ...string) []*PackageStore {
	t.Helper()
	stores := make([]*PackageStore, 0, len(directories))
	for _, directory := range directories {
		store, err := NewPackageStore(directory)
		if err != nil {
			t.Fatalf("new store: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		stores = append(stores, store)
	}
	return stores
}

// publishTogether stores one package through every handle at the same moment
// and reads it back whole through each.
func publishTogether(t *testing.T, stores []*PackageStore, contents []byte) {
	t.Helper()
	expected := packageTestMaterial(contents)
	begin, results := make(chan struct{}), make([]error, len(stores))
	var done sync.WaitGroup
	for index, store := range stores {
		done.Go(func() {
			<-begin
			results[index] = store.Store(expected, bytes.NewReader(contents))
		})
	}
	close(begin)
	done.Wait()
	if err := errors.Join(results...); err != nil {
		t.Fatalf("publish one package through %d handles at once: %v", len(stores), err)
	}
	for _, store := range stores {
		requirePackage(t, store, contents)
	}
}

func requirePackage(t *testing.T, store *PackageStore, contents []byte) {
	t.Helper()
	download, err := store.Open(t.Context(), packageTestMaterial(contents))
	if err != nil {
		t.Fatalf("open published bytes: %v", err)
	}
	got, readErr := io.ReadAll(download)
	if closeErr := download.Close(); readErr != nil || closeErr != nil || !bytes.Equal(got, contents) {
		t.Fatalf("download = %q, read=%v close=%v", got, readErr, closeErr)
	}
}

func TestTwoPackageStoreHandlesShareOneDirectory(t *testing.T) {
	directory := t.TempDir()
	stores := openPackageStores(t, directory, directory)
	identity := uuid.New()
	if err := stores[0].Marker().Write(identity); err != nil {
		t.Fatal(err)
	}
	received := []byte("package received by the first node")
	if err := stores[0].Store(packageTestMaterial(received), bytes.NewReader(received)); err != nil {
		t.Fatal(err)
	}
	requirePackage(t, stores[1], received)
	const rounds = 20
	want := map[string]bool{storemarker.Name: true, packageTestName(packageTestMaterial(received)): true}
	for round := range rounds {
		contents := fmt.Appendf(nil, "package %d published by both nodes", round)
		publishTogether(t, stores, contents)
		want[packageTestName(packageTestMaterial(contents))] = true
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !want[entry.Name()] {
			t.Errorf("directory holds %s, which is neither a package nor the marker", entry.Name())
		}
	}
	if len(entries) != len(want) {
		t.Errorf("directory holds %d entries, want %d", len(entries), len(want))
	}
}

func TestPackageStoreNeverServesItsMarker(t *testing.T) {
	directory := t.TempDir()
	store := openPackageStores(t, directory)[0]
	if err := store.Marker().Write(uuid.New()); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(directory, storemarker.Name)) // #nosec G304 -- a fixed name in a test directory.
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(t.Context(), packageTestMaterial(contents)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open the marker by its digest = %v, want %v", err, ErrUnavailable)
	}
}

// The directory is one NFS export mounted twice, as on two nodes.
func TestNetworkFilesystemEndpointUpdatePackages(t *testing.T) {
	first, second := markertest.NetworkStores(t, "endpoint-update-packages")
	stores := openPackageStores(t, first, second)
	identity := uuid.New()
	if err := stores[0].Marker().Write(identity); err != nil {
		t.Fatalf("write the marker: %v", err)
	}
	if got, found, err := stores[1].Marker().Read(); err != nil || !found || got != identity {
		t.Fatalf("marker through the other mount = %s, %v, %v; want %s", got, found, err, identity)
	}
	// The second mount looks before the package exists, then must see it at
	// once: an ordinary client cache would keep the miss.
	received := []byte("package received by the first node")
	if _, err := stores[1].Open(t.Context(), packageTestMaterial(received)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open before publishing = %v, want %v", err, ErrUnavailable)
	}
	if err := stores[0].Store(packageTestMaterial(received), bytes.NewReader(received)); err != nil {
		t.Fatalf("publish: %v", err)
	}
	requirePackage(t, stores[1], received)
	for round := range 20 {
		publishTogether(t, stores, fmt.Appendf(nil, "package %d published by both nodes", round))
	}
}

func TestPackageStoreRejectsSymlinkedCanonicalName(t *testing.T) {
	directory := t.TempDir()
	store, err := NewPackageStore(directory)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	expected := packageTestMaterial([]byte("package bytes"))
	if err := os.Symlink("elsewhere", filepath.Join(directory, packageTestName(expected))); err != nil {
		t.Fatalf("make package symlink: %v", err)
	}
	if _, err := store.Open(t.Context(), expected); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("symlink package error = %v, want %v", err, ErrUnavailable)
	}
}

func TestOpenedPackageMatchesRejectsStatError(t *testing.T) {
	if openedPackageMatches(nil, nil, errors.New("synthetic stat failure"), 1) {
		t.Fatal("failed stat matched")
	}
	if openedPackageMatches(nil, nil, nil, 1) {
		t.Fatal("nil metadata matched")
	}
}

type failingPackageWriter struct{}

func (failingPackageWriter) Write([]byte) (int, error) {
	return 0, errors.New("synthetic write failure")
}

type shortPackageWriter struct{}

func (shortPackageWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestCopyPackageReportsDestinationFailureAsUnavailable(t *testing.T) {
	contents := []byte("package bytes")
	for _, destination := range []io.Writer{failingPackageWriter{}, shortPackageWriter{}} {
		if err := copyPackage(destination, bytes.NewReader(contents), packageTestMaterial(contents)); !errors.Is(err, ErrUnavailable) {
			t.Errorf("destination failure = %v, want unavailable", err)
		}
	}
}

func TestCopyPackageReportsInvalidSource(t *testing.T) {
	contents := []byte("package bytes")
	expected := packageTestMaterial(contents)
	for _, source := range [][]byte{contents[:len(contents)-1], append(bytes.Clone(contents), 'x'), []byte("Package bytes")} {
		if err := copyPackage(io.Discard, bytes.NewReader(source), expected); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("invalid source error = %v, want invalid input", err)
		}
	}
}

func packageTestMaterial(contents []byte) packageMaterial {
	digest := sha256.Sum256(contents)
	return packageMaterial{digest: digest, size: uint64(len(contents))}
}

func packageTestName(material packageMaterial) string {
	return fmt.Sprintf("%x", material.digest)
}

func TestLocalDuplicateDoesNotClearWriteWarning(t *testing.T) {
	store := openPackageStores(t, t.TempDir())[0]
	var writes packagebucket.WriteHealth
	store.WatchWrites(&writes)
	upload := func(payload string) error {
		return store.Store(packageTestMaterial([]byte(payload)), bytes.NewReader([]byte(payload)))
	}
	if err := upload("first local package"); err != nil {
		t.Fatal(err)
	}
	writes.Observe(packagebucket.ErrNoRoom)
	if err := upload("first local package"); err != nil || !errors.Is(writes.Fault(), packagebucket.ErrNoRoom) {
		t.Fatalf("duplicate: %v, warning %v", err, writes.Fault())
	}
	if err := upload("second local package"); err != nil || writes.Fault() != nil {
		t.Fatalf("new package: %v, warning %v", err, writes.Fault())
	}
}

// Two nodes with a bucket have no directory in common.
func TestTwoPackageStoresShareOnlyABucket(t *testing.T) {
	server := buckettest.Start(t)
	first, second := openPackageStores(t, t.TempDir())[0], openPackageStores(t, t.TempDir())[0]
	for _, store := range []*PackageStore{first, second} {
		bucket, err := packagebucket.Open(server.Connection("packages"))
		if err != nil {
			t.Fatal(err)
		}
		objects := bucket.Store("endpoint-update-packages")
		objects.Confirm()
		store.UseBucket(objects)
	}
	contents := []byte("synthetic package bytes")
	expected := packageTestMaterial(contents)
	if err := first.Store(expected, bytes.NewReader(contents)); err != nil {
		t.Fatal(err)
	}
	requirePackage(t, second, contents)
	if err := second.Store(expected, bytes.NewReader(contents)); err != nil || server.Stored() != 1 {
		t.Fatalf("second publisher = %v after %d writes, want the first object kept", err, server.Stored())
	}
	server.Refuse(true)
	requirePackage(t, second, contents)
	other := []byte("another synthetic package")
	if err := second.Store(packageTestMaterial(other), bytes.NewReader(other)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("store without the bucket = %v", err)
	}
	if _, err := second.Open(t.Context(), packageTestMaterial(other)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("open a package the bucket never took = %v", err)
	}
	server.Refuse(false)
	var writes packagebucket.WriteHealth
	second.WatchWrites(&writes)
	server.ReadOnly(true)
	if err := second.Store(packageTestMaterial(other), bytes.NewReader(other)); !errors.Is(err, packagebucket.ErrNotWritable) || !errors.Is(writes.Fault(), packagebucket.ErrNotWritable) {
		t.Fatalf("read-only upload: %v, warning %v", err, writes.Fault())
	}
	if err := second.Store(expected, bytes.NewReader(contents)); err != nil || server.Stored() != 1 || !errors.Is(writes.Fault(), packagebucket.ErrNotWritable) {
		t.Fatalf("duplicate: %v, stores %d, warning %v", err, server.Stored(), writes.Fault())
	}
	server.ReadOnly(false)
	if err := second.Store(packageTestMaterial(other), bytes.NewReader(other)); err != nil || server.Stored() != 2 || writes.Fault() != nil {
		t.Fatalf("republish: %v, stores %d, warning %v", err, server.Stored(), writes.Fault())
	}
}

// A request whose client has gone does not wait for the bucket, and the one
// that stays still gets the package.
func TestCancelledRequestStopsWaitingForTheBucket(t *testing.T) {
	server := buckettest.Start(t)
	bucket, err := packagebucket.Open(server.Connection("packages"))
	if err != nil {
		t.Fatal(err)
	}
	objects := bucket.Store("endpoint-update-packages")
	objects.Confirm()
	stores := openPackageStores(t, t.TempDir(), t.TempDir())
	for _, store := range stores {
		store.UseBucket(objects)
	}
	contents := []byte("synthetic package bytes")
	expected := packageTestMaterial(contents)
	if err := stores[0].Store(expected, bytes.NewReader(contents)); err != nil {
		t.Fatal(err)
	}
	asked, release := server.Hold(t)
	stayed := make(chan error, 1)
	go func() {
		file, err := stores[1].Open(t.Context(), expected)
		if err == nil {
			err = file.Close()
		}
		stayed <- err
	}()
	<-asked
	leaving, leave := context.WithCancel(t.Context())
	left := make(chan error, 1)
	go func() {
		defer close(left)
		_, err := stores[1].Open(leaving, expected)
		left <- err
	}()
	leave()
	select {
	case err := <-left:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("cancelled request = %v, want ErrUnavailable", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("a cancelled request was still waiting for the bucket")
	}
	release()
	if err := <-stayed; err != nil {
		t.Errorf("the request that stayed = %v, want the package", err)
	}
	for range left { // One that would not leave ends with the transfer.
	}
	requirePackage(t, stores[1], contents)
}

// A fetch can outlive the requests that asked for it and meet a store that the
// stopping server has closed.
func TestStoreClosesDuringAFetch(t *testing.T) {
	server := buckettest.Start(t)
	bucket, err := packagebucket.Open(server.Connection("packages"))
	if err != nil {
		t.Fatal(err)
	}
	objects := bucket.Store("endpoint-update-packages")
	objects.Confirm()
	stores := openPackageStores(t, t.TempDir(), t.TempDir())
	for _, store := range stores {
		store.UseBucket(objects)
	}
	contents := []byte("synthetic package bytes")
	expected := packageTestMaterial(contents)
	if err := stores[0].Store(expected, bytes.NewReader(contents)); err != nil {
		t.Fatal(err)
	}
	asked, release := server.Hold(t)
	leaving, leave := context.WithCancel(t.Context())
	go func() {
		<-asked
		leave()
	}()
	if _, err := stores[1].Open(leaving, expected); err == nil {
		t.Fatal("a cancelled request got the package")
	}
	if err := stores[1].Close(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = objects.Alone(t.Context(), expected.digest, func() error { return nil })
	}()
	release()
	<-ended // Whether that call joined the fetch or came after, the fetch is over.
}
