package schema_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// #4280: a digest-and-size reading of the definition files is its own evidence
// kind, and rows that carry owner, group and mode keep the guard they had.
// #4133: a queued removal event may name the assignment and its author.
func TestDefinitionEvidenceKindAndRemovalAuthorMigration284(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "284" })
	if index < 1 || current.Steps[index-1].ID != "283" {
		t.Fatal("missing definition evidence kind and removal author transition from 283 to 284")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)

	// Fresh and upgraded catalogues would agree even if the restated guard
	// lost a branch. Take the three additions out and require the predecessor.
	guard := func(sql []byte) string {
		t.Helper()
		pos := bytes.LastIndex(sql, []byte("FUNCTION public.guard_patcher_files() RETURNS trigger"))
		if pos < 0 {
			t.Fatal("missing the definition file guard")
		}
		body, _, ok := bytes.Cut(sql[pos:], []byte("\n$$;"))
		if !ok {
			t.Fatal("unterminated definition file guard")
		}
		return string(body)
	}
	const measuredFiles = "        IF (jsonb_typeof(f)='object' AND f-ARRAY['path','size','sha256','uid','gid','mode']='{}'::jsonb\n"
	restated := guard(current.Steps[index].SQL)
	for _, change := range [][2]string{
		{"    measured boolean := true;\n", ""},
		{"        measured:=NEW.evidence_kind='file-metadata';\n", ""},
		{definitionDigestSizeGuard, measuredFiles},
	} {
		if strings.Count(restated, change[0]) != 1 {
			t.Fatalf("the restated guard does not hold exactly one %q", change[0])
		}
		restated = strings.Replace(restated, change[0], change[1], 1)
	}
	if restated != guard(prior.SQL) {
		t.Fatal("the restated guard changed what rows with owner, group and mode must satisfy")
	}

	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	migration, app := h.MigrationPool(), h.ApplicationPool()

	const constraint = "audit_events_mdm_apps_books_removal_queued_check"
	const queued = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES('mdm.apps-books.removal-queued',$1,$2,clock_timestamp(),$3::jsonb)`
	removal := func(version int, more string) string {
		return fmt.Sprintf(`{"schemaVersion":%d,"installId":%q,"commandUuid":%q,"adamId":"123456","reason":"unassigned"%s}`,
			version, uuid.NewString(), uuid.NewString(), more)
	}
	author := func(group, assignment, user string) string {
		return fmt.Sprintf(`,"groupId":%q,"assignmentId":%q,"assignedByUserId":%q`, group, assignment, user)
	}
	id := uuid.NewString
	var system *uuid.UUID
	actor, earlier := uuid.New(), uuid.New()
	mustExec(ctx, t, migration, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	mustExec(ctx, t, app, queued, system, earlier, removal(1, ""))
	_, err := app.Exec(ctx, queued, system, uuid.New(), removal(2, author(id(), id(), id())))
	requireReaderSetError(t, "version 2 before the migration", err, "23514", constraint, "")
	var before int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
 WHERE table_schema='public' AND table_name='third_party_patcher_file_observations' AND column_name='evidence_kind'`).Scan(&before); err != nil || before != 0 {
		t.Fatalf("the predecessor already has an evidence kind: %d (%v)", before, err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}

	// The new column is closed, defaults to the stricter kind and stays
	// insert-only for the application.
	var column bool
	if err := app.QueryRow(ctx, `SELECT a.attnotnull AND pg_get_expr(d.adbin,d.adrelid) LIKE '%file-metadata%'
 AND has_column_privilege('public.third_party_patcher_file_observations','evidence_kind','INSERT')
 AND NOT has_column_privilege('public.third_party_patcher_file_observations','evidence_kind','UPDATE')
 AND EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conrelid=a.attrelid AND c.conname='patcher_observation_evidence_kind' AND c.convalidated
   AND pg_get_constraintdef(c.oid) LIKE '%file-metadata%' AND pg_get_constraintdef(c.oid) LIKE '%digest-size%')
 FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid='public.third_party_patcher_file_observations'::regclass AND a.attname='evidence_kind'`).Scan(&column); err != nil || !column {
		t.Fatalf("the evidence kind column is not closed, defaulted and insert-only: %v", err)
	}

	// A reviewed source tree has no evidence kind: it always carries owner,
	// group and mode, and must still be owned by root.
	item := uuid.New()
	mustExec(ctx, t, app, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route,patcher_label)
 VALUES($1,'Fixture Definitions','com.example.definitions.pkg','EXAMPLE001',NULL,NULL,$2,now(),'definitions',NULL)`, item, actor)
	const admit = `INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at,definition_files)
 VALUES(gen_random_uuid(),$1,1,sha256('definitions'::bytea),11,'1.2.3',NULL,'EXAMPLE001','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$2,now(),$2,now(),$3::jsonb)`

	for _, refused := range []struct{ name, metadata, message string }{
		{"a reviewed tree with digest and size only", "", "invalid regular file metadata"},
		{"a reviewed tree owned by a user", `,"uid":501,"gid":20,"mode":493`, "invalid reviewed definition source"},
	} {
		_, err := app.Exec(ctx, admit, item, actor, reviewedDefinitionTree(refused.metadata))
		var guarded *pgconn.PgError
		if !errors.As(err, &guarded) || guarded.Code != "23514" || guarded.Message != refused.message {
			t.Errorf("%s: got %v, want %q", refused.name, err, refused.message)
		}
	}
	mustExec(ctx, t, app, admit, item, actor, reviewedDefinitionTree(`,"uid":0,"gid":0,"mode":493`))

	// Version 1 stays as it was. Version 2 names the group, the assignment
	// and its author, all three, and the author is data, never the actor.
	const nilID, upper = "00000000-0000-0000-0000-000000000000", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"
	for _, probe := range []struct {
		name    string
		actor   *uuid.UUID
		data    string
		refused bool
	}{
		{"version 1", system, removal(1, ""), false},
		{"version 2 naming the assignment and its author", system, removal(2, author(id(), id(), id())), false},
		{"version 1 with the version 2 keys", system, removal(1, author(id(), id(), id())), true},
		{"version 2 without the new keys", system, removal(2, ""), true},
		{"version 2 without the author", system, removal(2, `,"groupId":"`+id()+`","assignmentId":"`+id()+`"`), true},
		{"version 2 with a nil group", system, removal(2, author(nilID, id(), id())), true},
		{"version 2 with a nil assignment", system, removal(2, author(id(), nilID, id())), true},
		{"version 2 with a nil author", system, removal(2, author(id(), id(), nilID)), true},
		{"version 2 with an upper-case assignment", system, removal(2, author(id(), upper, id())), true},
		{"version 2 with another key", system, removal(2, author(id(), id(), id())+`,"note":"fixture"`), true},
		{"version 2 with an actor", &actor, removal(2, author(id(), id(), id())), true},
		{"version 3", system, removal(3, author(id(), id(), id())), true},
	} {
		_, err := app.Exec(ctx, queued, probe.actor, uuid.New(), probe.data)
		switch {
		case probe.refused:
			requireReaderSetError(t, probe.name, err, "23514", constraint, "")
		case err != nil:
			t.Errorf("%s: %v", probe.name, err)
		}
	}
	var kept int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.apps-books.removal-queued' AND subject_id=$1
 AND data->'schemaVersion'='1'::jsonb`, earlier).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("the version 1 event written before the migration did not survive: %d (%v)", kept, err)
	}
}

// definitionDigestSizeGuard is the whole of what migration 284 adds to the
// file loop: the digest-and-size shape, then the predecessor's check as the
// other branch.
const definitionDigestSizeGuard = `        IF NOT measured THEN
            IF (jsonb_typeof(f)='object' AND f-ARRAY['path','size','sha256']='{}'::jsonb
                AND jsonb_typeof(f->'path')='string' AND f->>'path'<>''
                AND f->>'path' !~ '(^/|/$|//|(^|/)[.]{1,2}(/|$)|[[:cntrl:]])'
                AND jsonb_typeof(f->'sha256')='string' AND (f->>'sha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
                AND jsonb_typeof(f->'size')='number' AND (f->>'size') COLLATE "C" ~ '^[0-9]+$') IS NOT TRUE THEN
                RAISE EXCEPTION 'invalid digest and size evidence' USING ERRCODE='23514';
            END IF;
        ELSIF (jsonb_typeof(f)='object' AND f-ARRAY['path','size','sha256','uid','gid','mode']='{}'::jsonb
`

func reviewedDefinitionTree(metadata string) string {
	var entries []string
	for i, path := range []string{"Installomator.sh", "fragments/functions.sh", "fragments/labels/example.sh"} {
		entries = append(entries, fmt.Sprintf(`{"path":%q,"size":%d,"sha256":%q%s}`, path, i+1, strings.Repeat(string(rune('a'+i)), 64), metadata))
	}
	return "[" + strings.Join(entries, ",") + "]"
}
