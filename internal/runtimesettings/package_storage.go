package runtimesettings

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const packageStorageKey = "packages.storage"

var packageStorageRecord = uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm/package-storage")).String()

// ErrBucketRefused means the bucket failed its test, so nothing was saved.
var ErrBucketRefused = errors.New("package bucket did not pass its test")

// PackageStorage is where the deployment keeps package bytes: the start-up
// directories, or an S3-compatible bucket. A node reads it once, when it starts.
type PackageStorage struct {
	pool           *pgxpool.Pool
	cipher         endpointsecret.Cipher
	probe          func(context.Context, packagebucket.Connection) error
	activeRevision int64
}

// PackageStorageView is the saved choice. It never carries the secret key.
type PackageStorageView struct {
	Revision       int64  `json:"revision"`
	RestartPending bool   `json:"restartPending"`
	Location       string `json:"location"`
	Endpoint       string `json:"endpoint"`
	Region         string `json:"region"`
	Bucket         string `json:"bucket"`
	Prefix         string `json:"prefix"`
	AccessKeyID    string `json:"accessKeyId"`
}

// LoadPackageStorage returns the saved bucket, or nil for the directories.
func LoadPackageStorage(ctx context.Context, pool *pgxpool.Pool, cipher endpointsecret.Cipher) (*PackageStorage, *packagebucket.Connection, error) {
	storage := &PackageStorage{pool: pool, cipher: cipher, probe: probeBucket}
	revision, connection, err := storage.saved(ctx)
	if err != nil {
		return nil, nil, err
	}
	storage.activeRevision = revision
	return storage, connection, nil
}

func probeBucket(ctx context.Context, connection packagebucket.Connection) error {
	bucket, err := packagebucket.Open(connection)
	if err != nil {
		return err
	}
	return bucket.Probe(ctx)
}

func (storage *PackageStorage) saved(ctx context.Context) (int64, *packagebucket.Connection, error) {
	revision, _, connection, err := readConnection[packagebucket.Connection](ctx, storage.pool, storage.cipher, packageStorageKey, packageStorageRecord)
	return revision, connection, err
}

func (storage *PackageStorage) view(revision int64, connection *packagebucket.Connection) PackageStorageView {
	view := PackageStorageView{Revision: revision, RestartPending: revision != storage.activeRevision, Location: "directory"}
	if connection != nil {
		view.Location = "bucket"
		view.Endpoint, view.Region, view.Bucket = connection.Endpoint, connection.Region, connection.Bucket
		view.Prefix, view.AccessKeyID = connection.Prefix, connection.AccessKeyID
	}
	return view
}

// Read returns the saved choice to a person or an agent credential.
func (storage *PackageStorage) Read(ctx context.Context, session auth.Session) (PackageStorageView, error) {
	if err := store.WithTx(ctx, storage.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, ReadCapability)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		return nil
	}); err != nil {
		if errors.Is(err, ErrForbidden) {
			return PackageStorageView{}, ErrForbidden
		}
		return PackageStorageView{}, ErrUnavailable
	}
	revision, connection, err := storage.saved(ctx)
	if err != nil {
		return PackageStorageView{}, err
	}
	return storage.view(revision, connection), nil
}

// Save chooses a bucket, or the directories when connection is nil. Every node
// opens its storage from this row at its next start, so a bucket is saved only
// after a write, a read and a delete in it have worked.
func (storage *PackageStorage) Save(ctx context.Context, session auth.Session, expected int64, connection *packagebucket.Connection) (PackageStorageView, error) {
	if expected < 0 || connection != nil && !connection.Valid() {
		return PackageStorageView{}, ErrInvalidValue
	}
	if connection != nil {
		// The caller's authority comes before the outbound request, and no
		// transaction spans it. The save checks the authority again.
		if err := store.WithTx(ctx, storage.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			err := authorizeConnectionWrite(ctx, tx, session)
			if errors.Is(err, ErrForbidden) {
				return store.ExpectedRollback(err)
			}
			return err
		}); err != nil {
			if errors.Is(err, ErrForbidden) {
				return PackageStorageView{}, ErrForbidden
			}
			return PackageStorageView{}, ErrUnavailable
		}
		if err := storage.probe(ctx, *connection); err != nil {
			// The reason is at most the server's own error code.
			obs.Logger(ctx).WarnContext(ctx, "the package bucket did not pass its test, so it was not saved", "reason", err.Error())
			return PackageStorageView{}, ErrBucketRefused
		}
	}
	revision, err := saveConnection(ctx, storage.pool, storage.cipher, session, packageStorageKey, packageStorageRecord, expected, connection)
	if err != nil {
		return PackageStorageView{}, err
	}
	return storage.view(revision, connection), nil
}
