package testdb

import (
	"context"
	"io"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
)

// RestoredCopy uses pg_dump and pg_restore inside the harness container. The
// new database shares the fixture roles but not storage with the source.
func (harness *Harness) RestoredCopy(t testing.TB) *Harness {
	t.Helper()
	takeHarnessSlot(t)
	shared := startCluster(t)
	container := liveContainer.Load()
	if container == nil {
		t.Fatal("testdb: no fixture PostgreSQL container to dump from")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	templates.Lock()
	maintenance, err := maintenancePool(ctx, shared)
	templates.Unlock()
	if err != nil {
		latchClusterFault(t, err)
	}
	source := harness.admin.Config().ConnConfig.Database
	restored := "brewmdm_r_" + strconv.FormatUint(cloneCounter.Add(1), 10)
	quoted := pgx.Identifier{restored}.Sanitize()
	// #nosec G202 -- fixed prefix with numeric suffix, quoted as an identifier.
	if _, err := maintenance.Exec(ctx, "CREATE DATABASE "+quoted+" TEMPLATE template0"); err != nil {
		t.Fatalf("create restore fixture: %v", err)
	}
	archive := "/tmp/" + restored + ".dump"
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if code, _, err := container.Exec(cleanup, []string{"rm", "-f", archive}, tcexec.Multiplexed()); err != nil || code != 0 {
			t.Error("remove fixture dump")
		}
		// #nosec G202 -- identifier is the quoted fixture database name.
		if _, err := maintenance.Exec(cleanup, "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Errorf("drop restore fixture: %v", err)
		}
	})
	// The container local socket authenticates its own fixture administrator.
	for _, command := range [][]string{
		{"pg_dump", "--username=postgres", "--format=custom", "--file=" + archive, source},
		{"pg_restore", "--username=postgres", "--exit-on-error", "--dbname=" + restored, archive},
	} {
		code, output, err := container.Exec(ctx, command, tcexec.Multiplexed())
		if err != nil || code != 0 {
			t.Fatalf("fixture %s failed (exit %d)", command[0], code)
		}
		if _, err := io.Copy(io.Discard, output); err != nil {
			t.Fatalf("read fixture %s result: %v", command[0], err)
		}
	}
	for _, role := range []string{migrationRole, applicationRole, deliveryRole, assetRole, receiptRole} {
		// #nosec G202 -- fixture roles and the quoted fixture database only.
		if _, err := maintenance.Exec(ctx, "GRANT CONNECT ON DATABASE "+quoted+" TO "+role); err != nil {
			t.Fatalf("grant fixture role access: %v", err)
		}
	}
	return &Harness{
		admin:       openClonePool(ctx, t, shared.adminURL, restored, "", ""),
		migration:   openClonePool(ctx, t, shared.adminURL, restored, migrationRole, shared.migrationPassword),
		application: openClonePool(ctx, t, shared.adminURL, restored, applicationRole, shared.applicationPassword),
		delivery:    openClonePool(ctx, t, shared.adminURL, restored, deliveryRole, shared.deliveryPassword),
		asset:       openClonePool(ctx, t, shared.adminURL, restored, assetRole, shared.assetPassword),
		receipt:     openClonePool(ctx, t, shared.adminURL, restored, receiptRole, shared.receiptPassword),
	}
}
