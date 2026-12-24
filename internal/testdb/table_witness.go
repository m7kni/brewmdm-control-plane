package testdb

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"
)

// PublicTableWitness records counts and ordered row digests for the matching
// public tables. Keep the whole refusal check, including empty tables, but
// send the reads in one batch instead of a round trip per table.
func (harness *Harness) PublicTableWitness(ctx context.Context, t testing.TB, prefix string, except ...string) string {
	t.Helper()
	rows, err := harness.admin.Query(ctx, `SELECT quote_ident(tablename) FROM pg_tables
 WHERE schemaname='public' AND tablename LIKE $1 AND tablename <> ALL(coalesce($2::text[], '{}'))
 ORDER BY tablename`, prefix+"%", except)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	result := make(map[string]string, len(tables))
	var batch pgx.Batch
	for _, table := range tables {
		// The table identifier comes from PostgreSQL's quote_ident above.
		batch.Queue(`SELECT count(*)::text||':'||md5(coalesce(string_agg(row_to_json(r)::text,'|' ORDER BY row_to_json(r)::text),'')) FROM public.` + table + ` r`).QueryRow(func(row pgx.Row) error {
			var value string
			if err := row.Scan(&value); err != nil {
				return err
			}
			result[table] = value
			return nil
		})
	}
	if batch.Len() > 0 {
		if err := harness.admin.SendBatch(ctx, &batch).Close(); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
