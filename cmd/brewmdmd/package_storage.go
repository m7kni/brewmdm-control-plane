package main

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

const (
	// packageStorageTimeout bounds the database side of the check, including
	// the wait for another node that is checking the same store.
	packageStorageTimeout = 30 * time.Second
	// packageStorageRetry is how often a node that could not reach its bucket
	// at start checks again.
	packageStorageRetry = 30 * time.Second
)

// packageStorage is this node's half of the shared package storage: the bucket
// from Settings, or none where the packages stay in the directories.
type packageStorage struct {
	updates, catalogue *packagebucket.Store
	verified           atomic.Bool
	retry              time.Duration
}

func openPackageStorage(connection *packagebucket.Connection) (*packageStorage, error) {
	storage := &packageStorage{retry: packageStorageRetry}
	if connection == nil {
		return storage, nil
	}
	bucket, err := packagebucket.Open(*connection)
	if err != nil {
		return nil, errors.New("the saved package bucket is invalid")
	}
	storage.updates = bucket.Store(string(nodes.EndpointUpdatePackages))
	storage.catalogue = bucket.Store(string(nodes.PackageCatalogue))
	return storage, nil
}

// attach puts the bucket behind both stores. The directories become this node's
// own checked copies.
func (storage *packageStorage) attach(endpointUpdates *update.PackageStore, catalogue *hostedPackageCatalogue, health *nodes.LocalHealth) {
	if endpointUpdates != nil {
		endpointUpdates.WatchWrites(&health.Updates)
	}
	if catalogue != nil && catalogue.store != nil {
		catalogue.store.WatchWrites(&health.Catalogue)
	}
	if storage.updates == nil {
		return
	}
	endpointUpdates.UseBucket(storage.updates)
	if catalogue != nil {
		catalogue.store.UseBucket(storage.catalogue)
		catalogue.marker = catalogue.store.Identity()
	}
}

// start checks the storage once before the node serves. A node on other storage
// than the running nodes' is refused. A bucket that cannot be reached is not a
// refusal: devices must still check in, and an administrator must still reach
// Settings to correct the connection. No package moves until a later check
// passes, and the System page says so.
func (storage *packageStorage) start(ctx context.Context, node *nodes.Registry, endpointUpdates *update.PackageStore, catalogue *hostedPackageCatalogue, logger *slog.Logger) error {
	check := func() error {
		err := verifyPackageStorage(ctx, node, endpointUpdates, catalogue)
		if err == nil {
			storage.confirm()
		}
		return err
	}
	err := check()
	if errors.Is(err, nodes.ErrStorageNotShared) {
		remedy := "mount the directories the running nodes share, or stop those nodes before you move the packages"
		if storage.updates != nil {
			remedy = "correct Settings > Features > Package storage, or stop those nodes before you move the packages"
		}
		logger.ErrorContext(ctx, "this node's package storage is not the running nodes' storage, so it does not start; "+remedy)
	}
	if err == nil || !errors.Is(err, packagebucket.ErrUnavailable) {
		return err
	}
	logger.WarnContext(ctx, "the package bucket could not be reached, so package uploads and downloads wait for it", "reason", bucketReason(err))
	go func() {
		ticker := time.NewTicker(storage.retry)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			err := check()
			if err == nil {
				logger.InfoContext(ctx, "the package bucket was checked and is in use")
				return
			}
			if errors.Is(err, nodes.ErrStorageNotShared) {
				logger.ErrorContext(ctx, "the package bucket is not the running nodes' bucket, so this node moves no packages; correct Settings > Features > Package storage and restart it")
			}
		}
	}()
	return nil
}

func (storage *packageStorage) confirm() {
	if storage.updates != nil {
		storage.updates.Confirm()
		storage.catalogue.Confirm()
	}
	storage.verified.Store(true)
}

// bucketReason is the bucket server's error code, or says that it gave none.
func bucketReason(err error) string {
	var refused *packagebucket.RefusedError
	if errors.As(err, &refused) {
		return refused.Code
	}
	return "no usable answer"
}

// verifyPackageStorage refuses a node whose package storage is not the storage
// the running nodes use (#4367, #4371). Without it the node would start, pass
// every health check and miss the packages stored through the others. The
// catalogue has a store only where MDM is configured.
func verifyPackageStorage(ctx context.Context, node *nodes.Registry, endpointUpdates *update.PackageStore, catalogue *hostedPackageCatalogue) error {
	ctx, cancel := context.WithTimeout(ctx, packageStorageTimeout)
	defer cancel()
	err := node.VerifySharedStore(ctx, nodes.EndpointUpdatePackages, endpointUpdates.Identity())
	if err == nil && catalogue != nil {
		err = node.VerifySharedStore(ctx, nodes.PackageCatalogue, catalogue.marker)
	}
	if errors.Is(err, nodes.ErrStorageNotShared) {
		return closedStartupFailure(obs.StepPackageStorage, obs.CausePackageStorageNotShared, nodes.ErrStorageNotShared.Error(), err)
	}
	if err != nil {
		return closedStartupFailure(obs.StepPackageStorage, obs.CausePackageStorageUnavailable, "package storage could not be checked", err)
	}
	return nil
}
