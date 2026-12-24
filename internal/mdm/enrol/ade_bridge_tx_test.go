package enrol

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestADEEnrolFixtureBridgeQueryRollbackObservers(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	for _, tc := range []struct {
		name string
		mode pgx.QueryExecMode
	}{
		{"query", pgx.QueryExecModeSimpleProtocol},
		{"rows", pgx.QueryExecModeExec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			bridge := &adeBridgeTx{Tx: tx}
			// The same server rollback arrives on different sides of Query.
			// DO emits no RowDescription in the simple protocol.
			rows, err := bridge.Query(ctx, `DO $$ BEGIN RAISE EXCEPTION 'fixture rollback' USING ERRCODE='40001'; END; $$`, tc.mode)
			if rows != nil {
				defer rows.Close()
			}
			if (tc.name == "query") != (err != nil) {
				t.Fatalf("rollback reached the wrong Query result: %v", err)
			}
			if err == nil {
				if rows.Next() {
					t.Fatal("rollback statement returned a row")
				}
				err = rows.Err()
			}
			var serverError *pgconn.PgError
			if !errors.As(err, &serverError) || serverError.Code != "40001" {
				t.Fatalf("database error = %v, want serialization rollback", err)
			}
			if bridge.rollback != serverError.Code {
				t.Fatalf("retry observer recorded %q, want %q", bridge.rollback, serverError.Code)
			}
		})
	}
}
