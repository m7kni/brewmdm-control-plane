package nodes_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

// packageStores are the two real stores, each opened as the server opens it.
var packageStores = map[nodes.SharedStore]func(t *testing.T, directory string) storemarker.Marker{
	nodes.EndpointUpdatePackages: func(t *testing.T, directory string) storemarker.Marker {
		t.Helper()
		store, err := update.NewPackageStore(directory)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store.Marker()
	},
	nodes.PackageCatalogue: func(t *testing.T, directory string) storemarker.Marker {
		t.Helper()
		store, err := pkgcatalogue.NewStore(directory)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store.Marker()
	},
}

func recordedStore(ctx context.Context, t *testing.T, pool *pgxpool.Pool, shared nodes.SharedStore) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := pool.QueryRow(ctx, `SELECT store_id FROM control_plane_shared_stores WHERE store = $1`, string(shared)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func requireMarker(t *testing.T, directory string, want uuid.UUID) {
	t.Helper()
	path := filepath.Join(directory, ".brewmdm-store-id")
	raw, err := os.ReadFile(path) // #nosec G304 -- a fixed name in a test directory.
	if err != nil || string(raw) != want.String()+"\n" {
		t.Fatalf("marker = %q, %v; want %s", raw, err, want)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode() != 0o400 {
		t.Fatalf("marker file = %v, %v; want mode 0400", info, err)
	}
}

func TestPackageStoreIdentityAtStart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for shared, open := range packageStores {
		t.Run(string(shared), func(t *testing.T) {
			harness, digest := registryHarness(t)
			pool := harness.ApplicationPool()

			// No row: the first node marks its empty directory and records it.
			directory := t.TempDir()
			first := startNode(ctx, t, pool, nodeIdentity(digest))
			if err := first.VerifySharedStore(ctx, shared, open(t, directory)); err != nil {
				t.Fatalf("first node on an empty directory = %v", err)
			}
			recorded := recordedStore(ctx, t, pool, shared)
			if recorded == uuid.Nil {
				t.Fatal("the first node recorded no identity")
			}
			requireMarker(t, directory, recorded)

			// Row and marker match: a second node on the same directory starts.
			second := startNode(ctx, t, pool, nodeIdentity(digest))
			if err := second.VerifySharedStore(ctx, shared, open(t, directory)); err != nil {
				t.Fatalf("second node on the same directory = %v", err)
			}
			requireMarker(t, directory, recorded)

			// Marker absent or different while another node is live: refused, and
			// the directory is left as it was.
			empty, foreign := t.TempDir(), t.TempDir()
			foreignID := uuid.New()
			if err := open(t, foreign).Write(foreignID); err != nil {
				t.Fatal(err)
			}
			for name, wrong := range map[string]string{"absent": empty, "different": foreign} {
				third := startNode(ctx, t, pool, nodeIdentity(digest))
				err := third.VerifySharedStore(ctx, shared, open(t, wrong))
				if !errors.Is(err, nodes.ErrStorageNotShared) || err.Error() != "package storage is not shared with the running nodes" {
					t.Fatalf("node on a directory with its marker %s = %v, want ErrStorageNotShared", name, err)
				}
				if err := third.Deregister(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if entries, err := os.ReadDir(empty); err != nil || len(entries) != 0 {
				t.Fatalf("a refused node left %v, %v in the empty directory", entries, err)
			}
			requireMarker(t, foreign, foreignID)

			// Marker absent or different on the only live node: adopted, with a
			// warning. One earlier node stopped cleanly and the other was lost
			// more than 30 seconds ago.
			if err := first.Deregister(ctx); err != nil {
				t.Fatal(err)
			}
			lastSeen(ctx, t, pool, second.NodeID(), "31 seconds")
			for name, wrong := range map[string]string{"absent": empty, "different": foreign} {
				var logs bytes.Buffer
				only, err := nodes.NewRegistry(pool, nodeIdentity(digest), slog.New(slog.NewTextHandler(&logs, nil)))
				if err != nil {
					t.Fatal(err)
				}
				if err := only.Register(ctx); err != nil {
					t.Fatal(err)
				}
				if err := only.VerifySharedStore(ctx, shared, open(t, wrong)); err != nil {
					t.Fatalf("only live node on a directory with its marker %s = %v", name, err)
				}
				adopted := recordedStore(ctx, t, pool, shared)
				if adopted == recorded || adopted == foreignID {
					t.Fatalf("adoption with the marker %s recorded %s, want a fresh identity", name, adopted)
				}
				requireMarker(t, wrong, adopted)
				recorded = adopted
				if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "store="+string(shared)) {
					t.Fatalf("adoption logged %q, want a warning that names the store", logs.String())
				}
				if err := only.Deregister(ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// The directory a deployment moved away from keeps its marker. A node that is
// started on it again must not pass for one that shares the new directory.
func TestOldDirectoryIsRefusedAfterAdoption(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for shared, open := range packageStores {
		t.Run(string(shared), func(t *testing.T) {
			harness, digest := registryHarness(t)
			pool := harness.ApplicationPool()
			before, after := t.TempDir(), t.TempDir()

			original := startNode(ctx, t, pool, nodeIdentity(digest))
			if err := original.VerifySharedStore(ctx, shared, open(t, before)); err != nil {
				t.Fatal(err)
			}
			if err := original.Deregister(ctx); err != nil {
				t.Fatal(err)
			}
			first := recordedStore(ctx, t, pool, shared)
			replacement := startNode(ctx, t, pool, nodeIdentity(digest))
			if err := replacement.VerifySharedStore(ctx, shared, open(t, after)); err != nil {
				t.Fatalf("only live node on a new directory = %v", err)
			}

			restarted := startNode(ctx, t, pool, nodeIdentity(digest))
			if err := restarted.VerifySharedStore(ctx, shared, open(t, before)); !errors.Is(err, nodes.ErrStorageNotShared) {
				t.Fatalf("restart on the old directory while the new node is live = %v, want ErrStorageNotShared", err)
			}
			requireMarker(t, before, first)

			// The control: a second node on the new directory starts.
			if err := startNode(ctx, t, pool, nodeIdentity(digest)).VerifySharedStore(ctx, shared, open(t, after)); err != nil {
				t.Fatalf("second node on the new directory = %v", err)
			}
		})
	}
}

type unwritableMarker struct{ err error }

func (unwritableMarker) Read() (uuid.UUID, bool, error) { return uuid.Nil, false, nil }
func (marker unwritableMarker) Write(uuid.UUID) error   { return marker.err }

// An adoption that cannot mark its directory must not disown the recorded one.
func TestFailedAdoptionKeepsTheRecordedDirectory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	marker := packageStores[nodes.PackageCatalogue](t, t.TempDir())
	node := startNode(ctx, t, pool, nodeIdentity(digest))
	if err := node.VerifySharedStore(ctx, nodes.PackageCatalogue, marker); err != nil {
		t.Fatal(err)
	}
	recorded := recordedStore(ctx, t, pool, nodes.PackageCatalogue)
	failure := errors.New("synthetic write failure")
	if err := node.VerifySharedStore(ctx, nodes.PackageCatalogue, unwritableMarker{failure}); !errors.Is(err, failure) {
		t.Fatalf("adoption of an unwritable directory = %v, want the write failure", err)
	}
	if after := recordedStore(ctx, t, pool, nodes.PackageCatalogue); after != recorded {
		t.Fatalf("a failed adoption changed the recorded identity from %s to %s", recorded, after)
	}
	if err := node.VerifySharedStore(ctx, nodes.PackageCatalogue, marker); err != nil {
		t.Fatalf("the recorded directory after a failed adoption = %v", err)
	}
}

func TestAMarkedDirectoryKeepsItsIdentityWithANewDatabase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	directory, existing := t.TempDir(), uuid.New()
	marker := packageStores[nodes.PackageCatalogue](t, directory)
	if err := marker.Write(existing); err != nil {
		t.Fatal(err)
	}
	if err := startNode(ctx, t, pool, nodeIdentity(digest)).VerifySharedStore(ctx, nodes.PackageCatalogue, marker); err != nil {
		t.Fatal(err)
	}
	if recorded := recordedStore(ctx, t, pool, nodes.PackageCatalogue); recorded != existing {
		t.Fatalf("recorded identity = %s, want the directory's own %s", recorded, existing)
	}
}

// Both nodes take every step a start takes, at the same moment. Whichever
// order the steps fall in, two directories never both reach serving.
func TestTwoNodesStartedTogetherOnTwoDirectoriesDoNotBothServe(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	open := packageStores[nodes.EndpointUpdatePackages]

	start := func(t *testing.T, directories [2]string) int {
		t.Helper()
		var (
			ready, done sync.WaitGroup
			begin       = make(chan struct{})
			registries  [2]*nodes.Registry
			results     [2]error
		)
		for index, directory := range directories {
			marker := open(t, directory)
			registry, err := nodes.NewRegistry(pool, nodeIdentity(digest), slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			registries[index] = registry
			ready.Add(1)
			done.Go(func() {
				ready.Done()
				<-begin
				if results[index] = registry.Register(ctx); results[index] != nil {
					return
				}
				if results[index] = registry.VerifySharedStore(ctx, nodes.EndpointUpdatePackages, marker); results[index] != nil {
					return
				}
				results[index] = registry.MarkServing(ctx)
			})
		}
		ready.Wait()
		close(begin)
		done.Wait()
		serving := 0
		for index, err := range results {
			if err == nil {
				serving++
			} else if !errors.Is(err, nodes.ErrStorageNotShared) {
				t.Fatalf("node %d failed to start: %v", index, err)
			}
			if err := registries[index].Deregister(ctx); err != nil {
				t.Fatal(err)
			}
		}
		return serving
	}

	for round := range 10 {
		// With no row, the node that records its directory serves.
		if _, err := harness.AdminPool().Exec(ctx, `DELETE FROM control_plane_shared_stores`); err != nil {
			t.Fatal(err)
		}
		if serving := start(t, [2]string{t.TempDir(), t.TempDir()}); serving != 1 {
			t.Fatalf("round %d with no row: %d nodes serve from two directories, want 1", round, serving)
		}
		// With the row in place both directories are wrong. One node may adopt
		// if it checks before the other registers; otherwise both refuse.
		if serving := start(t, [2]string{t.TempDir(), t.TempDir()}); serving > 1 {
			t.Fatalf("round %d with a row: %d nodes serve from two directories, want at most 1", round, serving)
		}
		// The same start on one directory is the control: both serve.
		shared := t.TempDir()
		if _, err := harness.AdminPool().Exec(ctx, `DELETE FROM control_plane_shared_stores`); err != nil {
			t.Fatal(err)
		}
		if serving := start(t, [2]string{shared, shared}); serving != 2 {
			t.Fatalf("round %d on one directory: %d nodes serve, want 2", round, serving)
		}
	}
}

func TestStorageCheckNeedsThisNodesRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	unregistered, err := nodes.NewRegistry(pool, nodeIdentity(digest), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	marker := packageStores[nodes.PackageCatalogue](t, t.TempDir())
	if err := unregistered.VerifySharedStore(ctx, nodes.PackageCatalogue, marker); !errors.Is(err, nodes.ErrUnavailable) {
		t.Fatalf("check by a node with no row = %v, want ErrUnavailable", err)
	}
	if recorded := recordedStore(ctx, t, pool, nodes.PackageCatalogue); recorded != uuid.Nil {
		t.Fatalf("a failed check recorded %s", recorded)
	}
	if err := unregistered.VerifySharedStore(ctx, "other", marker); !errors.Is(err, nodes.ErrUnavailable) {
		t.Fatalf("check of an unknown store = %v, want ErrUnavailable", err)
	}
}

// A storage outage must not take every node out of the load balancer, which
// would stop device check-ins as well as downloads.
func TestReadinessDoesNotDependOnPackageStorage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	directory := filepath.Join(t.TempDir(), "packages")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := packageStores[nodes.EndpointUpdatePackages](t, directory)
	node := startNode(ctx, t, pool, nodeIdentity(digest))
	if err := node.VerifySharedStore(ctx, nodes.EndpointUpdatePackages, marker); err != nil {
		t.Fatal(err)
	}
	if err := node.MarkServing(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(directory); err != nil {
		t.Fatal(err)
	}
	if err := marker.Write(uuid.New()); err == nil {
		t.Fatal("the storage outage did not happen: the directory still takes a file")
	}
	if err := node.Ready(ctx); err != nil {
		t.Fatalf("Ready() during a storage outage = %v, want ready", err)
	}
}
