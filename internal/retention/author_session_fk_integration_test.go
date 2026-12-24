package retention

import (
	"context"
	"reflect"
	"testing"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAuthorSessionTombstoneForeignKeys(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load canonical schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	// #2556 (author session retention): the author tombstone predicate must
	// cover every FK that can block deletion from public.sessions. A NOT VALID
	// FK can still block deletion, so do not filter on convalidated. Cascades
	// such as activation-lock receipts do not belong in this inventory.
	rows, err := harness.MigrationPool().Query(context.Background(), `
		SELECT pg_catalog.format('%I.%I', ns.nspname, child.relname) AS child_table,
		       ARRAY(SELECT a.attname::text
		             FROM pg_catalog.unnest(fk.conkey) WITH ORDINALITY AS k(attnum, key_order)
		             JOIN pg_catalog.pg_attribute AS a ON a.attrelid = fk.conrelid AND a.attnum = k.attnum
		             ORDER BY k.key_order) AS child_columns,
		       ARRAY(SELECT a.attname::text
		             FROM pg_catalog.unnest(fk.confkey) WITH ORDINALITY AS k(attnum, key_order)
		             JOIN pg_catalog.pg_attribute AS a ON a.attrelid = fk.confrelid AND a.attnum = k.attnum
		             ORDER BY k.key_order) AS target_columns,
		       CASE fk.confdeltype WHEN 'r' THEN 'RESTRICT' WHEN 'a' THEN 'NO ACTION' END AS delete_action
		FROM pg_catalog.pg_constraint AS fk
		JOIN pg_catalog.pg_class AS child ON child.oid = fk.conrelid
		JOIN pg_catalog.pg_namespace AS ns ON ns.oid = child.relnamespace
		WHERE fk.contype = 'f'
		  AND fk.confrelid = 'public.sessions'::pg_catalog.regclass
		  AND fk.confdeltype IN ('r', 'a')
		ORDER BY child_table, child_columns, target_columns, delete_action
	`)
	if err != nil {
		t.Fatalf("query blocking foreign keys to public.sessions: %v", err)
	}
	defer rows.Close()

	type foreignKey struct {
		childTable    string
		childColumns  []string
		targetColumns []string
		deleteAction  string
	}
	var got []foreignKey
	for rows.Next() {
		var fk foreignKey
		if err := rows.Scan(&fk.childTable, &fk.childColumns, &fk.targetColumns, &fk.deleteAction); err != nil {
			t.Fatalf("scan blocking foreign key to public.sessions: %v", err)
		}
		got = append(got, fk)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read blocking foreign keys to public.sessions: %v", err)
	}
	want := []foreignKey{
		{"public.mdm_correlation_resolutions", []string{"actor_session_id"}, []string{"id"}, "RESTRICT"},
		{"public.mdm_layer_assignment_revisions", []string{"actor_session_id"}, []string{"id"}, "RESTRICT"},
		{"public.mdm_layer_group_priority_revisions", []string{"actor_session_id"}, []string{"id"}, "RESTRICT"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("blocking foreign keys to public.sessions changed; review the author tombstone predicate for #2556 (author session retention)\n got: %+v\nwant: %+v", got, want)
	}
}
