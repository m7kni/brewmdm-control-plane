package nodes

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SharedStore names a package store every node must share: one directory, or one
// place in a bucket.
type SharedStore string

const (
	EndpointUpdatePackages SharedStore = "endpoint-update-packages"
	PackageCatalogue       SharedStore = "package-catalogue"
)

// ErrStorageNotShared means this node's storage is not the storage the running
// nodes use.
var ErrStorageNotShared = errors.New("package storage is not shared with the running nodes")

// StoreMarker is the identity a store's directory or bucket carries. An absent
// marker is not an error.
type StoreMarker interface {
	Read() (uuid.UUID, bool, error)
	Write(uuid.UUID) error
}

// VerifySharedStore checks, once at start, that the directory behind marker is
// the one this deployment uses for shared. The first node records the
// directory's identity. A node on any other directory is refused while another
// node is live. The only live node adopts the directory it was given, which
// covers a restore onto new storage and a move to a shared mount. Adoption
// gives the directory a new identity, so a node restarted on the directory the
// deployment left is refused too. A copy that includes the marker file has the
// same identity as its original and cannot be told apart.
//
// Call it after Register and before MarkServing. Each check holds the store's
// row until it commits and requires this node's own row to be live by then, so
// of two nodes that start together on different directories, the one that
// checks second sees the first and is refused.
//
// Nothing repeats the check later. Readiness does not depend on the directory:
// if it did, a storage outage would take every node out of the load balancer
// and stop device check-ins as well as downloads.
func (registry *Registry) VerifySharedStore(ctx context.Context, shared SharedStore, marker StoreMarker) error {
	if marker == nil || (shared != EndpointUpdatePackages && shared != PackageCatalogue) {
		return ErrUnavailable
	}
	adopted := false
	err := store.WithTx(ctx, registry.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		expected, found, err := lockSharedStore(ctx, tx, shared)
		if err != nil {
			return err
		}
		if !found {
			recorded, err := recordSharedStore(ctx, tx, shared, marker)
			if err != nil {
				return err
			}
			if recorded {
				return registry.confirmLive(ctx, tx)
			}
			// Another node recorded its directory first.
			if expected, found, err = lockSharedStore(ctx, tx, shared); err != nil {
				return err
			}
			if !found {
				return ErrUnavailable
			}
		}
		current, marked, err := marker.Read()
		if err != nil {
			return err
		}
		if !marked || current != expected {
			var otherLive bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
    SELECT 1 FROM control_plane_nodes
     WHERE node_id <> $1 AND last_seen_at > clock_timestamp() - interval '30 seconds')`,
				registry.identity.NodeID).Scan(&otherLive); err != nil {
				return fmt.Errorf("read other live control plane nodes: %w", err)
			}
			if otherLive {
				return store.ExpectedRollback(ErrStorageNotShared)
			}
			if err := replaceSharedStore(ctx, tx, shared, marker); err != nil {
				return err
			}
			adopted = true
		}
		return registry.confirmLive(ctx, tx)
	})
	if err != nil {
		return err
	}
	if adopted {
		registry.logger.WarnContext(ctx, "package storage was not the recorded one; the only live control plane node adopted it, so packages stored before may be missing", "store", string(shared))
	}
	return nil
}

func lockSharedStore(ctx context.Context, tx pgx.Tx, shared SharedStore) (uuid.UUID, bool, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT store_id FROM control_plane_shared_stores WHERE store = $1 FOR UPDATE`, string(shared)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("read shared package store: %w", err)
	}
	return id, true, nil
}

// recordSharedStore inserts the store's row with the identity its directory
// already carries, or a new one. The insert comes before the marker is
// written: a second node waits on it, so only one of them writes. It reports
// false when another node's row won.
func recordSharedStore(ctx context.Context, tx pgx.Tx, shared SharedStore, marker StoreMarker) (bool, error) {
	id, marked, err := marker.Read()
	if err != nil {
		return false, err
	}
	if !marked {
		if id, err = uuid.NewRandom(); err != nil {
			return false, ErrUnavailable
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO control_plane_shared_stores (store, store_id, created_at)
VALUES ($1, $2, now()) ON CONFLICT (store) DO NOTHING`, string(shared), id)
	if err != nil {
		return false, fmt.Errorf("record shared package store: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if !marked {
		if err := marker.Write(id); err != nil {
			return false, err
		}
	}
	return true, nil
}

// replaceSharedStore gives the directory a new identity and records it in the
// row the caller has locked. If the commit then fails, the row keeps the old
// identity and the next start adopts the directory again.
func replaceSharedStore(ctx context.Context, tx pgx.Tx, shared SharedStore, marker StoreMarker) error {
	id, err := uuid.NewRandom()
	if err != nil {
		return ErrUnavailable
	}
	tag, err := tx.Exec(ctx, `UPDATE control_plane_shared_stores SET store_id = $2 WHERE store = $1`, string(shared), id)
	if err != nil {
		return fmt.Errorf("replace shared package store: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return marker.Write(id)
}

// confirmLive refreshes this node's last-seen time with the check's own
// commit, so the next node to check cannot miss it.
func (registry *Registry) confirmLive(ctx context.Context, tx pgx.Tx) error {
	tag, err := tx.Exec(ctx, `UPDATE control_plane_nodes SET last_seen_at = clock_timestamp() WHERE node_id = $1`, registry.identity.NodeID)
	if err != nil {
		return fmt.Errorf("refresh control plane node: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return nil
}
