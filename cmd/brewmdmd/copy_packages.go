package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

const copyPackagesCommand = "copy-packages-to-bucket"

type copiedPackages struct {
	Store string `json:"store"`
	packagebucket.CopyResult
}

// runCopyPackages copies this node's package directories to the bucket saved in
// Settings and checks every digest there (#4371). It reads the database only
// for the setting, and is safe beside serving nodes and to run again.
func runCopyPackages(ctx context.Context, stdout io.Writer) error {
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		return err
	}
	ctx, stopTelemetry, err := startDatabaseCommandTelemetry(ctx, process)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	pool, closePool, err := openPool(ctx, process.DatabaseURL, obs.DatabaseApplication)
	if err != nil {
		return err
	}
	defer closePool()
	if err := pool.Ping(ctx); err != nil {
		return errors.New("application database is unavailable")
	}
	if err := verifyDatabaseRole(ctx, pool, "brewmdm_app"); err != nil {
		return errors.New("application database authority is invalid")
	}
	mail, err := commandMailQuotaKey()
	if err != nil {
		return err
	}
	if err := preflightInstanceKeys(ctx, pool, process, mail, false); err != nil {
		return err
	}
	custody, _, err := storedInstanceCrypto(ctx, process, pool)
	if err != nil {
		return errors.New("the instance key is unavailable")
	}
	cipher, err := endpointsecret.NewCustodyCipher(custody)
	if err != nil {
		return err
	}
	_, connection, err := runtimesettings.LoadPackageStorage(ctx, pool, cipher)
	if err != nil {
		return errors.New("the package storage setting could not be read")
	}
	if connection == nil {
		return errors.New("save a package bucket in Settings before copying packages to it")
	}
	bucket, err := packagebucket.Open(*connection)
	if err != nil {
		return err
	}
	return copyPackageDirectories(bucket, []packageDirectory{
		{nodes.EndpointUpdatePackages, process.EndpointUpdatePackageRoot},
		{nodes.PackageCatalogue, packageCatalogueDirectory},
	}, stdout)
}

type packageDirectory struct {
	store nodes.SharedStore
	path  string
}

func copyPackageDirectories(bucket *packagebucket.Bucket, directories []packageDirectory, stdout io.Writer) error {
	damaged := false
	for _, directory := range directories {
		store := bucket.Store(string(directory.store))
		// The saved setting names this bucket, and a copy only ever adds bytes
		// that match their name.
		store.Confirm()
		result, err := store.CopyDirectory(directory.path)
		if errors.Is(err, os.ErrNotExist) {
			continue // A deployment without MDM may have no catalogue directory.
		}
		if err != nil {
			return errors.Join(errors.New("the copy stopped; run it again to continue"), err)
		}
		if err := json.NewEncoder(stdout).Encode(copiedPackages{Store: string(directory.store), CopyResult: result}); err != nil {
			return err
		}
		damaged = damaged || len(result.Damaged) > 0
	}
	if damaged {
		return errors.New("some package files do not match their name and were not copied")
	}
	return nil
}
