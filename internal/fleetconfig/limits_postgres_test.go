package fleetconfig

import (
	"context"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestFleetSnapshotRowAuthorityPropagation(t *testing.T) {
	bound, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("snapshot rows per kind authority=%d", bound.SnapshotRowsPerKind)
	files := fstest.MapFS{}
	names, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasSuffix(name.Name(), ".sql") {
			raw, e := os.ReadFile("../../db/schema/" + name.Name())
			if e != nil {
				t.Fatal(e)
			}
			files[name.Name()] = &fstest.MapFile{Data: raw}
		}
	}
	source, err := schema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	// The minute bounds the reads, not the start of the database on a busy machine.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	user := uuid.New()
	if _, err = h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	seed, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = seed.Rollback(ctx) }()
	if _, err = seed.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) SELECT gen_random_uuid(),'Authority-'||i::text,1,$1,now(),now() FROM generate_series(1,$2::integer) i`, user, int64(bound.SnapshotRowsPerKind)+1); err != nil { // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		t.Fatal(err)
	}
	if _, err = seed.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,name,decode(repeat('00',32),'hex'),$1,now() FROM device_groups WHERE created_by_user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if err = seed.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var timestamp time.Time
	if err = tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&timestamp); err != nil {
		t.Fatal(err)
	}
	snapshot, err := (PostgresLoader{}).Load(ctx, transactionQueryer{tx: tx, timestamp: timestamp}, Scope{Mode: "partial", Kinds: []string{"StaticGroup"}}, Limits{MaximumTargets: 100})
	if err == nil {
		t.Fatal("real PostgreSQL loader ignored snapshot row authority")
	}
	requireCode(t, err, "unavailable")
	if snapshot != nil {
		t.Fatal("over-bound metadata returned a snapshot")
	}
}
