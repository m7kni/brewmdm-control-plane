package fleetconfig

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Reconstruct this exact immutable predecessor, never the moving latest
// catalogue. The provisional custody is chained after the IOS lane's 044.
func TestFleetConfigurationRevisionMigration045(t *testing.T) {
	ctx := context.Background()
	h := testdb.Start(t)
	migration, err := os.ReadFile("../../db/migrations/045_brewfile_configuration_revision.sql")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(migration), "\n")
	from := strings.TrimPrefix(lines[1], "-- from-digest: ")
	to := strings.TrimPrefix(lines[2], "-- to-digest: ")
	compressed, err := os.ReadFile("../../db/migrations/snapshots/" + from + ".sql.gz") // #nosec G304 G703 -- from is the checked-in migration header digest.
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	prior, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if reader.Close() != nil {
		t.Fatal("snapshot close")
	}
	old := schema.Source{SQL: prior, Digest: sha256.Sum256(prior)}
	if old.HexDigest() != from {
		t.Fatal("predecessor custody")
	}
	if err = schema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	var absent bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='brewfiles' AND column_name='configuration_revision')`).Scan(&absent); err != nil || !absent {
		t.Fatal("predecessor contains future revision")
	}
	user, id := uuid.New(), uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at) VALUES($1,'Extant',$2,$3,$4,now(),now())`, id, []byte("brew \"git\"\n"), make([]byte, 32), user); err != nil {
		t.Fatal(err)
	}
	fragment, err := os.ReadFile("../../db/schema/000000001008_brewfile_configuration_revision.sql")
	if err != nil {
		t.Fatal(err)
	}
	final := append(append(append([]byte{}, prior...), []byte("-- brewmdm-schema-fragment: 000000001008_brewfile_configuration_revision.sql\n")...), fragment...)
	next := schema.Source{SQL: final, Digest: sha256.Sum256(final)}
	if next.HexDigest() != to {
		t.Fatal("successor custody")
	}
	// 044 is a separate unpublished lane, deliberately not copied into this
	// candidate. Qualify the exact 045 SQL transaction here; root qualifies the
	// complete immutable ledger chain after composing that predecessor.
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, string(migration)); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	revision := func() int64 {
		var r int64
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT configuration_revision FROM brewfiles WHERE id=$1`, id).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if revision() != 1 {
		t.Fatal("extant baseline is not one")
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE brewfiles SET name='Renamed' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if got := revision(); got != 2 {
		t.Fatalf("author change revision=%d; want 2", got)
	}
	for _, sql := range []string{`UPDATE brewfiles SET authoritative=true WHERE id=$1`, `UPDATE brewfiles SET source=source||convert_to('# author comment','UTF8') WHERE id=$1`, `UPDATE brewfiles SET target_device_id=$2 WHERE id=$1`} {
		before := revision()
		if strings.Contains(sql, "$2") {
			// A device target may be unexportable, but is still author configuration.
			endpoint := uuid.New()
			if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at) VALUES($1,'Device','test','active',$2,now())`, endpoint, user); err != nil {
				t.Fatal(err)
			}
			_, err = h.ApplicationPool().Exec(ctx, sql, id, endpoint)
		} else {
			_, err = h.ApplicationPool().Exec(ctx, sql, id)
		}
		if err != nil {
			t.Fatal(err)
		}
		if revision() != before+1 {
			t.Fatal("author change did not increment exactly once")
		}
	}
	before := revision()
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE brewfiles SET updated_at=clock_timestamp(),compiled_policy_revision=NULL,source_digest=decode(repeat('01',32),'hex') WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if revision() != before {
		t.Fatal("non-author provenance advanced revision")
	}
	// Even the migration role cannot manually forge or wrap the counter.
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE brewfiles SET configuration_revision=0 WHERE id=$1`, id); err == nil {
		t.Fatal("forged revision accepted")
	}
}
