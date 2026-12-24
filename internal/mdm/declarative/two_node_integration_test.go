package declarative

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Both maintenance passes that rewrite a device's declarations end in one
// DeclarativeManagement command, whichever node runs them.
func TestTwoNodesQueueOneDeclarationSync(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	if err := serveStatus(ctx, t, engine, id, agentPackageCapabilityReport); err != nil {
		t.Fatal(err)
	}
	// A package declaration saved before the payload stated its install
	// behaviour, which is what the first pass revises.
	delivery, revision := uuid.New(), uuid.New()
	saveAgentPackage(ctx, t, h, engine, id, delivery)
	identifier := agentPackagePrefix + delivery.String()
	exec := func(pool *pgxpool.Pool, sql string, args ...any) {
		t.Helper()
		if tag, err := pool.Exec(ctx, sql, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("seed: rows=%d err=%v", tag.RowsAffected(), err)
		}
	}
	exec(h.MigrationPool(), `INSERT INTO mdm_declaration_revisions (id, declaration_id, payload, payload_digest, server_token) SELECT $1, id, '{"ManifestURL":"https://example.invalid/legacy"}'::jsonb, decode(repeat('00', 32), 'hex'), $3::text FROM mdm_declarations WHERE identifier=$2`, revision, identifier, revision.String())
	exec(h.MigrationPool(), `UPDATE mdm_declarations SET current_revision_id=$1 WHERE identifier=$2`, revision, identifier)
	exec(h.ApplicationPool(), `INSERT INTO mdm_agent_package_deliveries(id,enrolment_id,authentication_generation,route,declaration_id,manifest_url,manifest,package_url,package_sha256,package_size,chunk_sha256s,bundle_identifier,expected_version,requested_at)
SELECT $1,e.id,device.authentication_generation,'declaration',d.id,'https://example.invalid/legacy','fixture'::bytea,'https://example.invalid/fixture.pkg',sha256('fixture'::bytea),7,'[]'::jsonb,d.identifier,'1',clock_timestamp()
FROM mdm_declarations d CROSS JOIN mdm_enrolments e JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id
WHERE d.identifier=$2 AND e.id=$3`, delivery, identifier, id)
	syncs := func() (count int) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE queue.enrolment_id=$1 AND command.request_type='DeclarativeManagement' AND queue.state='queued'`, id).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}

	revised := testdb.RaceTwoNodes(ctx, t, h, h.ApplicationPool(), "mdm_declaration_revisions", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		return NewPostgresEngine(pool, false).ReconcileAgentPackageInstallBehavior(ctx)
	})
	if got := syncs(); revised[0]+revised[1] != 1 || got != 1 {
		t.Fatalf("revised by each node = %v, queued syncs = %d, want one in all", revised, got)
	}

	exec(h.ApplicationPool(), `UPDATE mdm_declaration_status_ingest SET manifest_recompute_failed_at=clock_timestamp() WHERE enrolment_id=$1`, id)
	testdb.RaceTwoNodes(ctx, t, h, h.ApplicationPool(), "mdm_declaration_status_ingest", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		return NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true).ReconcileStatusSubscriptionsCount(ctx)
	})
	var settled bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT manifest_recompute_failed_at IS NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&settled); err != nil {
		t.Fatal(err)
	}
	if got := syncs(); !settled || got != 1 {
		t.Fatalf("recompute settled=%t, queued syncs = %d, want one", settled, got)
	}
}
