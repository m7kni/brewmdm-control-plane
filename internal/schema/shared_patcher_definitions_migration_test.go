package schema_test

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSharedPatcherDefinitionGuard(t *testing.T) {
	h := startEmptyParallel(t)
	fingerprinttest.Apply(t.Context(), t, h, currentSchemaCached(t))
	checkDefinitionTrees(t, h, func() {})
}

func TestSharedDefinitionReaderMigration327(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	prior, index := auditSchemaAt(t, current, "327")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	checkDefinitionTrees(t, h, func() {
		fingerprinttest.Apply(ctx, t, h, target)
		assertMigrationState(ctx, t, h, target, index+1)
		requireAccessResult(t, h.ApplicationPool(), `SELECT NOT EXISTS (SELECT 1 FROM mdm_patcher_shared_readers)
 AND has_table_privilege(current_user,'mdm_patcher_shared_readers','INSERT')
 AND has_table_privilege(current_user,'mdm_patcher_shared_readers','UPDATE')
 AND has_table_privilege(current_user,'mdm_patcher_shared_readers','DELETE')`)
	})
}

func TestSharedPatcherDefinitionMigration326(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	prior, index := auditSchemaAt(t, current, "326")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	checkDefinitionTrees(t, h, func() {
		fingerprinttest.Apply(ctx, t, h, target)
		assertMigrationState(ctx, t, h, target, index+1)
	})
}

// The application can write both trees without changing the original revision.
// Exercise the trigger independently of the service's narrower live review.
func checkDefinitionTrees(t *testing.T, h *testdb.Harness, upgrade func()) {
	ctx := t.Context()
	actor, item := uuid.New(), uuid.New()
	seedMigrationOwner(t, h, actor)
	app := h.ApplicationPool()
	mustExec(ctx, t, app, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,created_by_user_id,created_at,delivery_route)
 VALUES($1,'Fixture Definitions','com.example.definitions.pkg','EXAMPLE001',$2,now(),'definitions')`, item, actor)
	paths := []string{"Installomator.sh", "fragments/functions.sh", "fragments/labels/audacity3.sh", "fragments/labels/firefoxpkg.sh", "fragments/labels/googlechromepkg.sh", "fragments/labels/microsoftedge.sh", "fragments/labels/nextcloud.sh"}
	metadata := func(paths []string) []map[string]any {
		var files []map[string]any
		for _, path := range paths {
			files = append(files, map[string]any{"path": path, "size": 11, "sha256": strings.Repeat("a", 64), "uid": 0, "gid": 0, "mode": 0o755})
		}
		return files
	}
	insert := func(n int, files []map[string]any) error {
		_, err := app.Exec(ctx, `INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,definition_files)
 VALUES(gen_random_uuid(),$1,$2,sha256(uuid_send(gen_random_uuid())),11,$3,NULL,'EXAMPLE001','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$4,now(),$5::jsonb)`, item, n, strconv.Itoa(n)+".0", actor, files)
		return err
	}
	legacy := metadata(paths[:3])
	if err := insert(1, legacy); err != nil {
		t.Fatalf("legacy tree: %v", err)
	}
	upgrade()
	shared := metadata(paths)
	slices.Reverse(shared)
	if err := insert(2, shared); err != nil {
		t.Fatalf("shared seven-file tree refused: %v", err)
	}
	for name, alter := range map[string]func([]map[string]any) []map[string]any{
		"partial expansion": func(f []map[string]any) []map[string]any { return f[:4] },
		"missing label":     func(f []map[string]any) []map[string]any { return f[:6] },
		"helper":            func(f []map[string]any) []map[string]any { f[6]["path"] = "LabelVersionHelper.zsh"; return f },
		"duplicate":         func(f []map[string]any) []map[string]any { f[5] = f[6]; return f },
		"unknown":           func(f []map[string]any) []map[string]any { f[3]["path"] = "fragments/labels/firefox.sh"; return f },
		"extra": func(f []map[string]any) []map[string]any {
			return append(f, metadata([]string{"fragments/labels/other.sh"})...)
		},
		"missing functions":  func(f []map[string]any) []map[string]any { f[1]["path"] = "fragments/other.sh"; return f },
		"missing script":     func(f []map[string]any) []map[string]any { f[0]["path"] = "fragments/labels/other.sh"; return f },
		"unprivileged owner": func(f []map[string]any) []map[string]any { f[4]["uid"] = 501; return f },
		"not executable":     func(f []map[string]any) []map[string]any { f[0]["mode"] = 0o644; return f },
	} {
		err := insert(3, alter(metadata(paths)))
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.Message != "invalid reviewed definition source" {
			t.Fatalf("%s: expected reviewed tree refusal, got %v", name, err)
		}
	}
	requireAccessResult(t, app, `SELECT count(*)=2 AND bool_and(definition_files=CASE revision_number WHEN 1 THEN $2::jsonb ELSE $3::jsonb END) FROM mdm_package_catalogue_revisions WHERE item_id=$1`, item, legacy, shared)
}
