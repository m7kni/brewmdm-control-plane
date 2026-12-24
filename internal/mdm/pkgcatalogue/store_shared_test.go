package pkgcatalogue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket/buckettest"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker/markertest"
)

func openStores(t *testing.T, directories ...string) []*Store {
	t.Helper()
	stores := make([]*Store, 0, len(directories))
	for _, directory := range directories {
		store, err := NewStore(directory)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		stores = append(stores, store)
	}
	return stores
}

func storePayload(store *Store, payload string) error {
	q, err := store.receive(strings.NewReader(payload), 1024)
	if err != nil {
		return err
	}
	return q.publish()
}

func requirePayload(t *testing.T, store *Store, payload string) {
	t.Helper()
	file, err := store.open(t.Context(), sha256.Sum256([]byte(payload)), int64(len(payload)))
	if err != nil {
		t.Fatalf("open published bytes: %v", err)
	}
	got, readErr := io.ReadAll(file)
	if closeErr := file.Close(); readErr != nil || closeErr != nil || string(got) != payload {
		t.Fatalf("stored bytes = %q, read=%v close=%v; want %q", got, readErr, closeErr, payload)
	}
}

// publishTogether stores one package through every handle at the same moment
// and reads it back whole through each.
func publishTogether(t *testing.T, stores []*Store, payload string) {
	t.Helper()
	begin, results := make(chan struct{}), make([]error, len(stores))
	var done sync.WaitGroup
	for index, store := range stores {
		done.Go(func() {
			<-begin
			results[index] = storePayload(store, payload)
		})
	}
	close(begin)
	done.Wait()
	if err := errors.Join(results...); err != nil {
		t.Fatalf("publish one package through %d handles at once: %v", len(stores), err)
	}
	for _, store := range stores {
		requirePayload(t, store, payload)
	}
}

func objectName(payload string) string {
	digest := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(digest[:])
}

func TestTwoStoreHandlesShareOneDirectory(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	stores := openStores(t, directory, directory)
	if err := stores[0].Marker().Write(uuid.New()); err != nil {
		t.Fatal(err)
	}
	const received = "package received by the first node"
	if err := storePayload(stores[0], received); err != nil {
		t.Fatal(err)
	}
	requirePayload(t, stores[1], received)
	want := map[string]bool{storemarker.Name: true, objectName(received): true}
	for round := range 20 {
		payload := fmt.Sprintf("package %d published by both nodes", round)
		publishTogether(t, stores, payload)
		want[objectName(payload)] = true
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

// The marker has the mode a package has, so only its name keeps it apart.
func TestStoreNeverServesItsMarker(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	store := openStores(t, directory)[0]
	if err := store.Marker().Write(uuid.New()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(directory, storemarker.Name)) // #nosec G304 -- a fixed name in a test directory.
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.open(t.Context(), sha256.Sum256(raw), int64(len(raw))); !errors.Is(err, ErrObjectUnavailable) {
		t.Fatalf("open the marker by its digest = %v, want ErrObjectUnavailable", err)
	}
}

// The directory is one NFS export mounted twice, as on two nodes.
func TestNetworkFilesystemPackageCatalogue(t *testing.T) {
	first, second := markertest.NetworkStores(t, "package-catalogue")
	stores := openStores(t, first, second)
	identity := uuid.New()
	if err := stores[0].Marker().Write(identity); err != nil {
		t.Fatalf("write the marker: %v", err)
	}
	if got, found, err := stores[1].Marker().Read(); err != nil || !found || got != identity {
		t.Fatalf("marker through the other mount = %s, %v, %v; want %s", got, found, err, identity)
	}
	// The second mount looks before the package exists, then must see it at
	// once: an ordinary client cache would keep the miss.
	const received = "package received by the first node"
	if _, err := stores[1].open(t.Context(), sha256.Sum256([]byte(received)), int64(len(received))); !errors.Is(err, ErrObjectUnavailable) {
		t.Fatalf("open before publishing = %v, want ErrObjectUnavailable", err)
	}
	if err := storePayload(stores[0], received); err != nil {
		t.Fatalf("publish: %v", err)
	}
	requirePayload(t, stores[1], received)
	for round := range 20 {
		publishTogether(t, stores, fmt.Sprintf("package %d published by both nodes", round))
	}
}

func TestLocalDuplicateDoesNotClearWriteWarning(t *testing.T) {
	store := openStores(t, t.TempDir())[0]
	var writes packagebucket.WriteHealth
	store.WatchWrites(&writes)
	upload := func(payload string) error { return storePayload(store, payload) }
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
func TestTwoStoresShareOnlyABucket(t *testing.T) {
	server := buckettest.Start(t)
	node := func() (*Store, string) {
		directory := t.TempDir()
		store := openStores(t, directory)[0]
		bucket, err := packagebucket.Open(server.Connection("packages"))
		if err != nil {
			t.Fatal(err)
		}
		objects := bucket.Store("package-catalogue")
		objects.Confirm()
		store.UseBucket(objects)
		return store, directory
	}
	first, _ := node()
	second, directory := node()
	const payload = "inert package bytes"
	if err := storePayload(first, payload); err != nil {
		t.Fatal(err)
	}
	reads := server.Read()
	var waiting sync.WaitGroup
	for range 8 {
		waiting.Go(func() {
			file, err := second.open(t.Context(), sha256.Sum256([]byte(payload)), int64(len(payload)))
			if err != nil {
				t.Errorf("open through the other node: %v", err)
				return
			}
			_ = file.Close()
		})
	}
	waiting.Wait()
	requirePayload(t, second, payload)
	if fetched := server.Read() - reads; fetched != 1 {
		t.Fatalf("eight requests fetched the package %d times, want once", fetched)
	}
	if err := storePayload(second, payload); err != nil || server.Stored() != 1 {
		t.Fatalf("second publisher = %v after %d writes, want the first object kept", err, server.Stored())
	}

	// The bucket repairs a node's damaged copy.
	object := filepath.Join(directory, objectName(payload))
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(object, []byte("damaged package byt"), packageObjectMode); err != nil {
		t.Fatal(err)
	}
	requirePayload(t, second, payload)

	// With neither copy intact the package is refused, and an upload that
	// cannot reach the bucket publishes nothing.
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	var writes packagebucket.WriteHealth
	second.WatchWrites(&writes)
	server.Refuse(true)
	if _, err := second.open(t.Context(), sha256.Sum256([]byte(payload)), int64(len(payload))); !errors.Is(err, ErrObjectUnavailable) {
		t.Fatalf("open without the bucket = %v", err)
	}
	if err := storePayload(second, "another package"); !errors.Is(err, ErrAdmissionUnavailable) || !strings.Contains(err.Error(), "cannot be written") {
		t.Fatalf("publish without the bucket = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(directory, objectName("another package"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a package the bucket never took is on the node: %v", err)
	}
	if !errors.Is(writes.Fault(), packagebucket.ErrNotWritable) {
		t.Fatalf("missing bucket warning: %v", writes.Fault())
	}
	server.Refuse(false)
	if err := storePayload(second, "another package"); err != nil || writes.Fault() != nil {
		t.Fatalf("republish: %v, warning %v", err, writes.Fault())
	}
	server.ReadOnly(true)
	if err := storePayload(second, "third package"); !errors.Is(err, packagebucket.ErrNotWritable) || !errors.Is(writes.Fault(), packagebucket.ErrNotWritable) {
		t.Fatalf("read-only upload: %v, warning %v", err, writes.Fault())
	}
	// The local copy was removed. Rebuilding it cannot prove a bucket write.
	if err := storePayload(second, payload); err != nil || server.Stored() != 2 || !errors.Is(writes.Fault(), packagebucket.ErrNotWritable) {
		t.Fatalf("duplicate: %v, stores %d, warning %v", err, server.Stored(), writes.Fault())
	}
	server.ReadOnly(false)
	if err := storePayload(second, "third package"); err != nil || server.Stored() != 3 || writes.Fault() != nil {
		t.Fatalf("republish: %v, warning %v", err, writes.Fault())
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
	objects := bucket.Store("package-catalogue")
	objects.Confirm()
	stores := openStores(t, t.TempDir(), t.TempDir())
	for _, store := range stores {
		store.UseBucket(objects)
	}
	const payload = "inert package bytes"
	if err := storePayload(stores[0], payload); err != nil {
		t.Fatal(err)
	}
	asked, release := server.Hold(t)
	stayed := make(chan error, 1)
	go func() {
		file, err := stores[1].open(t.Context(), sha256.Sum256([]byte(payload)), int64(len(payload)))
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
		_, err := stores[1].open(leaving, sha256.Sum256([]byte(payload)), int64(len(payload)))
		left <- err
	}()
	leave()
	select {
	case err := <-left:
		if !errors.Is(err, ErrObjectUnavailable) {
			t.Fatalf("cancelled request = %v, want ErrObjectUnavailable", err)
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
	requirePayload(t, stores[1], payload)
}

// A fetch can outlive the requests that asked for it and meet a store that the
// stopping server has closed.
func TestStoreClosesDuringAFetch(t *testing.T) {
	server := buckettest.Start(t)
	bucket, err := packagebucket.Open(server.Connection("packages"))
	if err != nil {
		t.Fatal(err)
	}
	objects := bucket.Store("package-catalogue")
	objects.Confirm()
	stores := openStores(t, t.TempDir(), t.TempDir())
	for _, store := range stores {
		store.UseBucket(objects)
	}
	const payload = "inert package bytes"
	if err := storePayload(stores[0], payload); err != nil {
		t.Fatal(err)
	}
	asked, release := server.Hold(t)
	leaving, leave := context.WithCancel(t.Context())
	go func() {
		<-asked
		leave()
	}()
	if _, err := stores[1].open(leaving, sha256.Sum256([]byte(payload)), int64(len(payload))); err == nil {
		t.Fatal("a cancelled request got the package")
	}
	if err := stores[1].Close(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = objects.Alone(t.Context(), sha256.Sum256([]byte(payload)), func() error { return nil })
	}()
	release()
	<-ended // Whether that call joined the fetch or came after, the fetch is over.
}
