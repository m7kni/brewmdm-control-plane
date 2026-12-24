// Package shard05_test runs fingerprint shard 5 of fingerprinttest.Shards in
// its own test binary and PostgreSQL container.
package shard05_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestMigrationFingerprintsPreserveStructureAndCustody(t *testing.T) {
	fingerprinttest.RunShard(t, 5)
}
