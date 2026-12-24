package adesync

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestADEScheduleMigration120Preserves119(t *testing.T) {
	t.Parallel()
	const priorDigest = "927af747b8dc08abac833c3b169364bfb632ebee3ebfc871a5a25356af5b5358"
	raw, err := os.ReadFile("../../../db/migrations/snapshots/" + priorDigest + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = reader.Close(); err != nil {
		t.Fatal(err)
	}
	prior := appschema.Source{SQL: priorSQL, Digest: sha256.Sum256(priorSQL)}
	if prior.HexDigest() != priorDigest {
		t.Fatal("120 predecessor differs from immutable119")
	}
	files := fstest.MapFS{}
	for _, part := range strings.Split(string(priorSQL), "-- brewmdm-schema-fragment: ")[1:] {
		name, body, ok := strings.Cut(part, "\n")
		if !ok {
			t.Fatal("invalid predecessor fragment")
		}
		files[name] = &fstest.MapFile{Data: []byte(body)}
	}
	fragment, err := os.ReadFile("../../../db/schema/000000001105_mdm_ade_sync_schedule.sql")
	if err != nil {
		t.Fatal(err)
	}
	files["000000001105_mdm_ade_sync_schedule.sql"] = &fstest.MapFile{Data: fragment}
	target, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	steps, priorSteps := fstest.MapFS{}, fstest.MapFS{}
	paths, err := filepath.Glob("../../../db/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		if name[:3] > "120" {
			continue
		}
		raw, err := os.ReadFile(path) // #nosec G304 -- fixed repository migration glob.
		if err != nil {
			t.Fatal(err)
		}
		steps[name] = &fstest.MapFile{Data: raw}
		if name[:3] < "120" {
			priorSteps[name] = steps[name]
		}
	}
	prior, err = appschema.WithMigrations(prior, priorSteps)
	if err != nil {
		t.Fatal(err)
	}
	target, err = appschema.WithMigrations(target, steps)
	if err != nil {
		t.Fatal(err)
	}
	step := target.Steps[len(target.Steps)-1]
	if step.ID != "120" || step.FromDigest != priorDigest || step.ToDigest != target.HexDigest() {
		t.Fatal("120 ledger is not bound to its exact fragment and119 predecessor")
	}
	h := testdb.StartEmpty(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err = appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_ade_sync_state(server_id,credential_version,cursor_value,cursor_observed_at) VALUES('retained-server','v1','retained-cursor',clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	if err = appschema.Apply(ctx, h.MigrationPool(), target); err != nil {
		t.Fatal(err)
	}
	var cursor string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id='retained-server'`).Scan(&cursor); err != nil || cursor != "retained-cursor" {
		t.Fatal("migration changed the retained ADE checkpoint", err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_ade_scheduled_syncs(id,server_id,started_at) VALUES(gen_random_uuid(),'retained-server',clock_timestamp())`); err != nil {
		t.Fatal("normal application role cannot record scheduled runs", err)
	}
	t.Run("forward-migration-outcome-pairs", func(t *testing.T) { assertADEScheduleOutcomePairs(t, h.ApplicationPool()) })
	t.Run("fresh-schema-outcome-pairs", func(t *testing.T) {
		_, fresh := database(t)
		assertADEScheduleOutcomePairs(t, fresh.pool)
	})
}

func assertADEScheduleOutcomePairs(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var role string
	if err := pool.QueryRow(ctx, `SELECT current_user`).Scan(&role); err != nil || role != "brewmdm_app" {
		t.Fatalf("outcome-pair proof did not use application role: role=%q err=%v", role, err)
	}
	for _, pair := range []struct {
		name      string
		completed bool
		succeeded any
		valid     bool
	}{
		{"unfinished", false, nil, true},
		{"completed-success", true, true, true},
		{"completed-failure", true, false, true},
		{"missing-completion-success", false, true, false},
		{"missing-completion-failure", false, false, false},
	} {
		t.Run(pair.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, `INSERT INTO mdm_ade_scheduled_syncs(id,server_id,started_at,completed_at,succeeded)
SELECT gen_random_uuid(),'outcome-pair-fixture',at,CASE WHEN $1 THEN at END,$2::boolean
FROM (SELECT clock_timestamp() AS at) now`, pair.completed, pair.succeeded)
			if pair.valid {
				if err != nil {
					t.Fatalf("valid outcome pair refused: %v", err)
				}
				return
			}
			var constraint *pgconn.PgError
			if !errors.As(err, &constraint) || constraint.Code != "23514" {
				t.Fatalf("invalid outcome pair was not CHECK-refused by application role: %v", err)
			}
		})
	}
}
