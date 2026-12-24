package externaldevicemetadatadb

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// TestMain stops this binary's shared PostgreSQL container when its tests end.
func TestMain(m *testing.M) { testdb.Main(m) }
