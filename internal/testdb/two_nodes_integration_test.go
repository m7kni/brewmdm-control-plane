package testdb_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Every two-node test in the repository rests on RaceTwoNodes catching a step
// that reads, decides and then writes without a lock or a constraint. Run one:
// both nodes must act. The same step over a unique key must act once.
func TestRaceTwoNodesTellsAnUnsafeStepFromASafeOne(t *testing.T) {
	harness := testdb.Start(t)
	ctx := t.Context()
	pool := harness.AdminPool()
	for _, statement := range []string{
		`CREATE TABLE two_node_effects(target text NOT NULL)`,
		`CREATE TABLE two_node_claims(target text PRIMARY KEY)`,
	} {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	race := func(table, insert string) (acted [2]bool, rows int) {
		t.Helper()
		acted = testdb.RaceTwoNodes(ctx, t, harness, pool, table, func(ctx context.Context, _ int, pool *pgxpool.Pool) (bool, error) {
			var present bool
			if err := pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM "+table+")").Scan(&present); err != nil || present {
				return false, err
			}
			tag, err := pool.Exec(ctx, insert)
			return tag.RowsAffected() == 1, err
		})
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return acted, rows
	}
	if acted, rows := race("two_node_effects", `INSERT INTO two_node_effects VALUES('device')`); acted != [2]bool{true, true} || rows != 2 {
		t.Fatalf("unsafe step acted=%v rows=%d, want both nodes to act", acted, rows)
	}
	if acted, rows := race("two_node_claims", `INSERT INTO two_node_claims VALUES('device') ON CONFLICT DO NOTHING`); acted[0] == acted[1] || rows != 1 {
		t.Fatalf("safe step acted=%v rows=%d, want one node to act", acted, rows)
	}
}
