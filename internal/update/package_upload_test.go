package update

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket/buckettest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// uploads is a release that waits for its three packages, on a service with a
// bucket and a pool of two connections.
type uploads struct {
	harness  *testdb.Harness
	bucket   *buckettest.Server
	pool     *pgxpool.Pool
	service  *PackageService
	owner    auth.Session
	contents [][]byte
	ids      []string
}

func newUploads(t *testing.T) uploads {
	t.Helper()
	harness, server := startEndpointUpdateServiceSchema(t), buckettest.Start(t)
	up := uploads{harness: harness, bucket: server, owner: seedUpdateHumanSession(t.Context(), t, harness, authz.Owner),
		contents: [][]byte{[]byte("canary package"), []byte("early package"), []byte("broad package")}}
	manifests := packageManifestsWithContents(t, "7.0.0", up.contents[0], up.contents[1], up.contents[2])
	if _, err := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback).CreateRelease(t.Context(), up.owner, VariantTest, manifests); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []SignedManifest{manifests.Canary, manifests.Early, manifests.Broad} {
		up.ids = append(up.ids, packageManifest(t, raw).ManifestID)
	}
	bucket, err := packagebucket.Open(server.Connection("packages"))
	if err != nil {
		t.Fatal(err)
	}
	objects := bucket.Store("endpoint-update-packages")
	objects.Confirm()
	store := openPackageStores(t, t.TempDir())[0]
	store.UseBucket(objects)
	config := harness.ApplicationPool().Config()
	config.MaxConns = 2
	if up.pool, err = pgxpool.NewWithConfig(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(up.pool.Close)
	up.service = NewPackageService(up.pool, store)
	return up
}

func (up uploads) stored(t *testing.T) (rows int) {
	t.Helper()
	if err := up.harness.MigrationPool().QueryRow(t.Context(), "SELECT count(*) FROM endpoint_update_packages").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

// An upload lasts as long as its sender and the bucket take. Other queries do
// not wait for it.
func TestStalledPackageUploadsLeaveThePoolFree(t *testing.T) {
	t.Parallel()
	up := newUploads(t)
	asked, release := up.bucket.Hold(t)
	results := make(chan error, len(up.ids))
	for index, id := range up.ids {
		go func() {
			results <- up.service.StorePackage(t.Context(), up.owner, id, bytes.NewReader(up.contents[index]))
		}()
	}
	// Without a free connection only some of the uploads reach the bucket.
	waited := time.After(5 * time.Second)
	for reached := 0; reached < len(up.ids); {
		select {
		case <-asked:
			reached++
			continue
		case <-waited:
			t.Errorf("%d of %d uploads reached the bucket", reached, len(up.ids))
		}
		break
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var one int
	if err := up.pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		t.Errorf("a query beside %d stalled uploads got no connection from a pool of 2: %v", len(up.ids), err)
	}
	release()
	for range up.ids {
		if err := <-results; err != nil {
			t.Errorf("upload after the stall = %v", err)
		}
	}
	if rows := up.stored(t); rows != len(up.ids) {
		t.Errorf("stored packages = %d, want %d", rows, len(up.ids))
	}
}

// A person whose session ends during the upload publishes nothing.
func TestSessionLostDuringThePackageUploadIsRefused(t *testing.T) {
	t.Parallel()
	up := newUploads(t)
	asked, release := up.bucket.Hold(t)
	result := make(chan error, 1)
	go func() {
		result <- up.service.StorePackage(t.Context(), up.owner, up.ids[0], bytes.NewReader(up.contents[0]))
	}()
	<-asked
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := up.harness.MigrationPool().Exec(ctx, "UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1", up.owner.ID); err != nil {
		t.Errorf("ending the session waited for the package upload: %v", err)
	}
	release()
	if err := <-result; !errors.Is(err, ErrForbidden) {
		t.Errorf("upload after the session ended = %v, want %v", err, ErrForbidden)
	}
	if rows := up.stored(t); rows != 0 {
		t.Errorf("stored packages = %d, want none", rows)
	}
}
