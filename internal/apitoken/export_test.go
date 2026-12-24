package apitoken

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// SetMinterResolverForTest stands in for a minter whose live capabilities
// changed while the token row stayed live. The resolver is restored on cleanup;
// tests that use it must not run in parallel.
func SetMinterResolverForTest(t testing.TB, resolver func(context.Context, pgx.Tx, uuid.UUID, auth.LockMode) (auth.Principal, error)) {
	t.Helper()
	previous := resolveMinterPrincipal
	resolveMinterPrincipal = resolver
	t.Cleanup(func() { resolveMinterPrincipal = previous })
}
