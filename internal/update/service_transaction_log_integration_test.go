package update

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// A refused rollout is the service doing its job. Only a database fault may
// reach the log as a failed transaction.
func TestServiceCreateReleaseLogsDatabaseFailuresButNotRefusals(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	owner := seedUpdateHumanSession(context.Background(), t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	var logs bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, nil)))
	const failed = `"event.kind":"store.transaction.failed"`

	if _, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "7.0.0")); err != nil {
		t.Fatalf("create release: %v", err)
	}
	if _, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "7.1.0")); !errors.Is(err, ErrConflict) {
		t.Fatalf("second rollout = %v, want %v", err, ErrConflict)
	}
	if strings.Contains(logs.String(), failed) {
		t.Fatalf("refused second rollout logged a transaction failure: %s", logs.String())
	}

	if _, err := harness.MigrationPool().Exec(context.Background(), `ALTER TABLE endpoint_update_releases RENAME TO endpoint_update_releases_absent`); err != nil {
		t.Fatalf("break the release table: %v", err)
	}
	if _, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "7.2.0")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("release over a missing table = %v, want %v", err, ErrUnavailable)
	}
	if strings.Count(logs.String(), failed) != 1 || !strings.Contains(logs.String(), `"level":"ERROR"`) {
		t.Fatalf("database failure was not logged once at error level: %s", logs.String())
	}
}
