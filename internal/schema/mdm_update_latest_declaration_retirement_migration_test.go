package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The enforce-latest declaration retirement step (BMC-0447) starts at the exact
// preceding schema. It adds the bounded retirement definer, which only the
// application role may execute, and keeps declaration revisions append-only
// for every delete outside it. The step is found by the function it creates,
// so the test survives renumbering.
func TestMDMUpdateLatestDeclarationRetirementMigrationFromExactPredecessor(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current := currentSchemaCached(t)
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("CREATE FUNCTION retire_mdm_update_latest_declarations(")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the declaration retirement step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the declaration retirement step predecessor is not the exact preceding schema")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regprocedure('retire_mdm_update_latest_declarations(text,integer)') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("the predecessor already has the retirement function: %v (%v)", exists, err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	var executable, public, definer, deletable bool
	if err := pool.QueryRow(ctx, `SELECT has_function_privilege('brewmdm_app','retire_mdm_update_latest_declarations(text,integer)','EXECUTE'),
 EXISTS(SELECT 1 FROM pg_proc p, aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='retire_mdm_update_latest_declarations(text,integer)'::regprocedure AND a.grantee=0),
 (SELECT prosecdef FROM pg_proc WHERE oid='retire_mdm_update_latest_declarations(text,integer)'::regprocedure),
 has_table_privilege('brewmdm_app','mdm_declarations','DELETE') OR has_table_privilege('brewmdm_app','mdm_declaration_revisions','DELETE')`).Scan(&executable, &public, &definer, &deletable); err != nil {
		t.Fatal(err)
	}
	if !executable || public || !definer || deletable {
		t.Fatalf("retirement authority: app execute=%v public=%v definer=%v app delete=%v", executable, public, definer, deletable)
	}
}

// declarationReferenceSet reads every foreign key to mdm_declarations or
// mdm_declaration_revisions as "table(columns)->target:delete-action".
func declarationReferenceSet(ctx context.Context, t *testing.T, h *testdb.Harness) map[string]bool {
	t.Helper()
	rows, err := h.MigrationPool().Query(ctx, `SELECT source.relname::text||'('||(SELECT string_agg(a.attname::text,',' ORDER BY k.ordinality) FROM unnest(c.conkey) WITH ORDINALITY k(attnum,ordinality) JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum)||')->'||target.relname::text||':'||c.confdeltype::text
 FROM pg_constraint c JOIN pg_class source ON source.oid=c.conrelid JOIN pg_class target ON target.oid=c.confrelid
 WHERE c.contype='f' AND c.confrelid IN ('public.mdm_declarations'::regclass,'public.mdm_declaration_revisions'::regclass)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	set := map[string]bool{}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		set[key] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return set
}

// BMC-0447 (R80): the retirement delete cascades only to the declaration's own
// revisions; every other table that refers to a declaration or a revision is
// named in the candidate scan. This pins the exact set of foreign keys to that
// list, so a new referencing table (above all an ON DELETE CASCADE one) fails
// here instead of being deleted silently by a retirement.
func TestMDMUpdateLatestDeclarationRetirementNamesEveryDeclarationReference(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current := currentSchemaCached(t)
	fpApply(ctx, t, h, current)
	// The declaration's own rows: deleted with it, never named in the scan.
	owned := map[string]bool{
		"mdm_declaration_revisions(declaration_id)->mdm_declarations:c":         true,
		"mdm_declarations(current_revision_id,id)->mdm_declaration_revisions:a": true,
		// A restored revision and its source belong to the same declaration.
		// The composite reference requires both the declaration and the
		// original content to match. It cannot pin a different declaration.
		"mdm_declaration_revisions(restored_from,declaration_id,payload_digest)->mdm_declaration_revisions:a": true,
	}
	// Every other reference, with the table the scan must name.
	named := map[string]string{
		"mdm_declaration_assignments(declaration_id)->mdm_declarations:c":                      "public.mdm_declaration_assignments ",
		"mdm_declaration_assets(declaration_id)->mdm_declarations:c":                           "public.mdm_declaration_assets ",
		"mdm_update_latest_group_links(declaration_id)->mdm_declarations:a":                    "public.mdm_update_latest_group_links ",
		"mdm_layer_assignment_revisions(declaration_revision_id)->mdm_declaration_revisions:r": "public.mdm_layer_assignment_revisions ",
		"mdm_agent_package_deliveries(declaration_id)->mdm_declarations:r":                     "public.mdm_agent_package_deliveries ",
		"mdm_profile_assignments(profile_declaration_id)->mdm_declarations:r":                  "public.mdm_profile_assignments ",
		"mdm_profile_deliveries(profile_declaration_id)->mdm_declarations:r":                   "public.mdm_profile_deliveries ",
		"mdm_profile_route_actions(declaration_id)->mdm_declarations:r":                        "public.mdm_profile_route_actions ",
		"mdm_profile_command_ownership(declaration_id)->mdm_declarations:r":                    "public.mdm_profile_command_ownership ",
		// #1723: sealed relay header values cascade with their declaration, so a
		// declaration that holds one must never be retired.
		"mdm_declaration_protected_values(declaration_id)->mdm_declarations:c": "public.mdm_declaration_protected_values ",
		// Sealed assets keep every referenced declaration revision, not just the current one.
		"mdm_sealed_asset_revisions(revision_id,declaration_id)->mdm_declaration_revisions:a": "public.mdm_sealed_asset_revisions ",
		// #2205: private beta revision bindings keep every referenced declaration revision.
		"mdm_beta_revision_bindings(revision_id,declaration_id)->mdm_declaration_revisions:a": "public.mdm_beta_revision_bindings ",
		// #3338: an Apps and Books install keeps the declaration it published.
		"mdm_apps_books_installs(declaration_id)->mdm_declarations:a": "public.mdm_apps_books_installs ",
		// #1718: a replaced hosted asset's prior revisions cascade with their revision.
		"mdm_declaration_asset_revisions(revision_id,declaration_id)->mdm_declaration_revisions:c": "public.mdm_declaration_asset_revisions ",
		// #2733: dispatch evidence retains the declaration revision it names.
		"mdm_declaration_dispatches(revision_id)->mdm_declaration_revisions:a": "public.mdm_declaration_dispatches ",
	}
	compare := func(set map[string]bool) []string {
		var problems []string
		for key := range set {
			if _, ok := named[key]; !ok && !owned[key] {
				problems = append(problems, "unlisted reference "+key)
			}
		}
		for key := range owned {
			if !set[key] {
				problems = append(problems, "missing owned reference "+key)
			}
		}
		for key := range named {
			if !set[key] {
				problems = append(problems, "missing named reference "+key)
			}
		}
		return problems
	}
	if problems := compare(declarationReferenceSet(ctx, t, h)); len(problems) > 0 {
		t.Fatalf("foreign keys to declarations differ from the retirement scan's list (name the new table in retire_mdm_update_latest_declarations and here):\n%v", problems)
	}
	var source string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid='retire_mdm_update_latest_declarations(text,integer)'::regprocedure`).Scan(&source); err != nil {
		t.Fatal(err)
	}
	for key, table := range named {
		// Both the lock-free pre-check and the locked candidate scan name it.
		if n := bytes.Count([]byte(source), []byte("FROM "+table)); n != 2 {
			t.Errorf("the retirement scans name %s %d times, want 2 (%s)", table, n, key)
		}
	}
	// The check observes the live catalog: a new CASCADE reference fails it.
	if _, err := h.MigrationPool().Exec(ctx, `CREATE TABLE retirement_reference_probe (declaration_id uuid REFERENCES mdm_declarations(id) ON DELETE CASCADE)`); err != nil {
		t.Fatal(err)
	}
	if problems := compare(declarationReferenceSet(ctx, t, h)); len(problems) != 1 || problems[0] != "unlisted reference retirement_reference_probe(declaration_id)->mdm_declarations:c" {
		t.Fatalf("a new CASCADE reference was not reported: %v", problems)
	}
}
