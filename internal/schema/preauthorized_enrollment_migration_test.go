package schema_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

const preauthorizedPost009Digest = "c0ee7f0ad6730efdcc2677a74cf1f3039bca745f8dc171a88998121c56185774"

func TestPreauthorizedEnrollmentMigrationPreservesPriorState(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	current := currentSchemaCached(t)
	stepIndex := -1
	for index, step := range current.Steps {
		if step.ID == "010" {
			stepIndex = index
			if step.FromDigest != preauthorizedPost009Digest {
				t.Fatalf("migration 010 predecessor=%s, want %s", step.FromDigest, preauthorizedPost009Digest)
			}
			break
		}
	}
	if stepIndex < 0 {
		t.Fatal("current schema has no migration 010")
	}
	prior := fpSnapshotSource(t, current, stepIndex)
	if prior.HexDigest() != preauthorizedPost009Digest {
		t.Fatalf("post-009 snapshot digest=%s, want %s", prior.HexDigest(), preauthorizedPost009Digest)
	}

	fpApply(ctx, t, harness, current)
	freshFingerprint := fpCatalogFingerprint(ctx, t, harness)
	harness.Reset(t)
	fpApply(ctx, t, harness, prior)
	owner := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO users (id, role, state, created_at) VALUES ($1, 'owner', 'active', clock_timestamp())`, owner); err != nil {
		t.Fatalf("seed owner in post-009 snapshot: %v", err)
	}
	fixture := seedPreauthorizedState(ctx, t, harness, owner)
	fpApply(ctx, t, harness, current)
	seedPreauthorizedAuthorization(ctx, t, harness, fixture)
	if got := fpCatalogFingerprint(ctx, t, harness); !bytes.Equal(got, freshFingerprint) {
		t.Fatalf("catalog fingerprint after migration differs from fresh target\n got: %x\nwant: %x", got, freshFingerprint)
	}

	var digest string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT digest FROM brewmdm_schema_state WHERE singleton`).Scan(&digest); err != nil {
		t.Fatalf("read final schema digest: %v", err)
	}
	if digest != current.HexDigest() {
		t.Fatalf("final schema digest=%s, want %s", digest, current.HexDigest())
	}
	var users, groups, revisions, oldAudit, ddmAudit, authorizations int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM users WHERE id=$1),
			(SELECT count(*) FROM device_groups WHERE id=$2),
			(SELECT count(*) FROM device_group_revisions WHERE group_id=$2 AND revision=1),
			(SELECT count(*) FROM audit_events WHERE event_type='foundation.started'),
			(SELECT count(*) FROM audit_events WHERE event_type='mdm.declaration.assigned'),
			(SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE id=$3)`, fixture.userID, fixture.groupID, fixture.authorizationID).Scan(&users, &groups, &revisions, &oldAudit, &ddmAudit, &authorizations); err != nil {
		t.Fatalf("read preserved migration state: %v", err)
	}
	if users != 1 || groups != 1 || revisions != 1 || oldAudit != 1 || ddmAudit != 1 || authorizations != 1 {
		t.Fatalf("preserved state users=%d groups=%d revisions=%d oldAudit=%d ddmAudit=%d authorizations=%d", users, groups, revisions, oldAudit, ddmAudit, authorizations)
	}

	entry, err := audit.NewPreauthorizedEnrollmentListed(fixture.userID.String(), 1, time.Now().UTC())
	if err != nil {
		t.Fatalf("construct post-migration audit event: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("append post-migration audit event: %v", err)
	}
	var listed int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='device.enrollment.preauthorization.listed'`).Scan(&listed); err != nil {
		t.Fatal(err)
	}
	if listed != 1 {
		t.Fatalf("post-migration event count=%d, want 1", listed)
	}
}

func TestPreauthorizedEnrollmentAuthorizationSchemaContract(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	source := currentSchemaCached(t)
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatalf("apply authoritative schema: %v", err)
	}

	const tableName = "preauthorized_enrollment_authorizations"
	wantColumns := []struct {
		name, typ, defaultFragment string
		notNull                    bool
	}{
		{name: "id", typ: "uuid", notNull: true},
		{name: "mint_batch_id", typ: "uuid", notNull: true},
		{name: "instance_id", typ: "uuid", notNull: true},
		{name: "lookup_key_version", typ: "smallint", notNull: true},
		{name: "lookup_mac", typ: "bytea", notNull: true},
		{name: "minted_by_user_id", typ: "uuid", notNull: true},
		{name: "minted_by_session_id", typ: "uuid"},
		{name: "platform", typ: "text", defaultFragment: "macos", notNull: true},
		{name: "device_identity_custody", typ: "text", defaultFragment: "system-keychain-root-helper/v1", notNull: true},
		{name: "endpoint_update_variant", typ: "text", notNull: true},
		{name: "placement", typ: "text"},
		{name: "target_group_id", typ: "uuid"},
		{name: "expires_at", typ: "timestamp with time zone", notNull: true},
		{name: "generation", typ: "bigint", defaultFragment: "1", notNull: true},
		{name: "maximum_uses", typ: "smallint", defaultFragment: "1", notNull: true},
		{name: "use_count", typ: "smallint", defaultFragment: "0", notNull: true},
		{name: "state", typ: "text", defaultFragment: "active", notNull: true},
		{name: "bound_device_key_fingerprint", typ: "bytea"},
		{name: "bound_at", typ: "timestamp with time zone"},
		{name: "reserved_at", typ: "timestamp with time zone"},
		{name: "consumed_at", typ: "timestamp with time zone"},
		{name: "revoked_at", typ: "timestamp with time zone"},
		{name: "revoked_by_user_id", typ: "uuid"},
		{name: "expired_at", typ: "timestamp with time zone"},
		{name: "created_at", typ: "timestamp with time zone", notNull: true},
		{name: "user_sign_in_id", typ: "uuid"},
		{name: "agent_use_id", typ: "uuid"},
		{name: "managed_delivery_id", typ: "uuid"},
		{name: "repair_of", typ: "uuid"},
		{name: "repair_key_fingerprint", typ: "bytea"},
	}
	rows, err := harness.MigrationPool().Query(ctx, `
		SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), a.attnotnull,
			COALESCE(pg_catalog.pg_get_expr(d.adbin, d.adrelid, true), '')
		FROM pg_catalog.pg_attribute AS a
		JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		LEFT JOIN pg_catalog.pg_attrdef AS d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
		WHERE n.nspname = 'public' AND c.relname = $1 AND a.attnum > 0 AND NOT a.attisdropped
		ORDER BY a.attnum`, tableName)
	if err != nil {
		t.Fatalf("inspect columns: %v", err)
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		var gotName, gotType, gotDefault string
		var gotNotNull bool
		if err := rows.Scan(&gotName, &gotType, &gotNotNull, &gotDefault); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		if index >= len(wantColumns) {
			t.Fatalf("unexpected column %q", gotName)
		}
		want := wantColumns[index]
		if gotName != want.name || gotType != want.typ || gotNotNull != want.notNull {
			t.Fatalf("column %d = (%q,%q,%t), want (%q,%q,%t)", index, gotName, gotType, gotNotNull, want.name, want.typ, want.notNull)
		}
		if want.defaultFragment == "" && gotDefault != "" {
			t.Fatalf("column %s default=%q, want no default", gotName, gotDefault)
		}
		if want.defaultFragment != "" && !strings.Contains(gotDefault, want.defaultFragment) {
			t.Fatalf("column %s default=%q, want fragment %q", gotName, gotDefault, want.defaultFragment)
		}
		index++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
	if index != len(wantColumns) {
		t.Fatalf("column count=%d, want %d", index, len(wantColumns))
	}

	constraintRows, err := harness.MigrationPool().Query(ctx, `
		SELECT con.contype, pg_catalog.pg_get_constraintdef(con.oid, true)
		FROM pg_catalog.pg_constraint AS con
		JOIN pg_catalog.pg_class AS c ON c.oid = con.conrelid
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relname = $1
		ORDER BY con.contype, con.conname`, tableName)
	if err != nil {
		t.Fatalf("inspect constraints: %v", err)
	}
	var primaryKeys, checks int
	wantUniques := map[string]bool{
		"UNIQUE(instance_id,lookup_key_version,lookup_mac)": true,
		"UNIQUE(user_sign_in_id)":                           true,
		"UNIQUE(agent_use_id)":                              true,
	}
	var checkDefinitions []string
	for constraintRows.Next() {
		var kind, definition string
		if err := constraintRows.Scan(&kind, &definition); err != nil {
			constraintRows.Close()
			t.Fatalf("scan constraint: %v", err)
		}
		switch kind {
		case "p":
			primaryKeys++
			if !strings.Contains(strings.ReplaceAll(definition, " ", ""), "PRIMARYKEY(id)") {
				t.Fatalf("primary key definition=%q", definition)
			}
		case "u":
			key := strings.ReplaceAll(definition, " ", "")
			if !wantUniques[key] {
				t.Fatalf("unexpected unique definition=%q", definition)
			}
			delete(wantUniques, key)
		case "c":
			checks++
			checkDefinitions = append(checkDefinitions, strings.ToLower(definition))
		}
	}
	constraintRows.Close()
	if err := constraintRows.Err(); err != nil {
		t.Fatalf("iterate constraints: %v", err)
	}
	if primaryKeys != 1 || len(wantUniques) != 0 || checks != 21 {
		t.Fatalf("constraint counts primary=%d checks=%d, want 1/21; missing uniques=%v", primaryKeys, checks, wantUniques)
	}
	wantCheckFragments := [][]string{
		{"repair_of", "repair_key_fingerprint", "octet_length", "32"},
		{"lookup_key_version", "> 0"},
		{"lookup_mac", "octet_length", "32"},
		{"platform", "macos"},
		{"device_identity_custody", "system-keychain-root-helper/v1"},
		{"placement", "octet_length", ">= 1", "<= 256"},
		{"endpoint_update_variant", "test", "production"},
		{"generation", "> 0"},
		{"maximum_uses >= 1", "maximum_uses <= 10000"},
		{"use_count", ">= 0", "<= maximum_uses"},
		{"state", "active", "reserved", "consumed", "revoked", "expired"},
		{"expires_at", ">", "created_at", "case", "maximum_uses = 1"},
		{"bound_device_key_fingerprint", "bound_at", "octet_length", "is not null"},
		{"reserved_at", ">=", "created_at"},
		{"consumed_at", ">=", "created_at"},
		{"revoked_at", ">=", "created_at"},
		{"expired_at", ">=", "created_at"},
		{"state = 'active'", "use_count = 0", "reserved_at is null", "revoked_by_user_id is null",
			"maximum_uses > 1", "target_group_id is not null", "bound_device_key_fingerprint is null", "use_count < maximum_uses", "use_count = maximum_uses"},
		{"user_sign_in_id is null", "target_group_id is not null"},
		{"minted_by_session_id", "agent_use_id", "managed_delivery_id", "= 1"},
		{"managed_delivery_id is null", "maximum_uses = 1", "target_group_id is not null", "user_sign_in_id is null"},
	}
	for _, fragments := range wantCheckFragments {
		found := false
		for _, definition := range checkDefinitions {
			if allPreauthorizedFragmentsPresent(definition, fragments...) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no CHECK definition contains %q; definitions=%v", fragments, checkDefinitions)
		}
	}

	fkRows, err := harness.MigrationPool().Query(ctx, `
		SELECT pg_catalog.pg_get_constraintdef(con.oid, true), con.confrelid::regclass::text, con.confdeltype::text
		FROM pg_catalog.pg_constraint AS con
		JOIN pg_catalog.pg_class AS c ON c.oid = con.conrelid
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relname = $1 AND con.contype = 'f'`, tableName)
	if err != nil {
		t.Fatalf("inspect foreign keys: %v", err)
	}
	var foreignKeys []string
	for fkRows.Next() {
		var definition, referencedTable, deleteAction string
		if err := fkRows.Scan(&definition, &referencedTable, &deleteAction); err != nil {
			fkRows.Close()
			t.Fatalf("scan foreign key: %v", err)
		}
		foreignKeys = append(foreignKeys, strings.ReplaceAll(strings.ToLower(definition), " ", "")+"|"+referencedTable+"|"+deleteAction)
	}
	fkRows.Close()
	if err := fkRows.Err(); err != nil {
		t.Fatalf("iterate foreign keys: %v", err)
	}
	wantForeignKeys := []string{
		"foreignkey(repair_of)referencespreauthorized_enrollment_authorizations(id)|preauthorized_enrollment_authorizations|a",
		"foreignkey(instance_id)referencesbrewmdm_instance_identity(instance_id)ondeleterestrict|brewmdm_instance_identity|r",
		"foreignkey(minted_by_user_id)referencesusers(id)ondeleterestrict|users|r",
		"foreignkey(target_group_id)referencesdevice_groups(id)ondeleterestrict|device_groups|r",
		"foreignkey(revoked_by_user_id)referencesusers(id)ondeleterestrict|users|r",
		"foreignkey(user_sign_in_id)referencesuser_enrolment_sign_ins(id)|user_enrolment_sign_ins|a",
		"foreignkey(agent_use_id)referencesapi_token_audit_events(id)|api_token_audit_events|a",
	}
	if len(foreignKeys) != len(wantForeignKeys) {
		t.Fatalf("foreign key count=%d, want %d (%v)", len(foreignKeys), len(wantForeignKeys), foreignKeys)
	}
	for _, want := range wantForeignKeys {
		found := false
		for _, got := range foreignKeys {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing foreign key %q in %v", want, foreignKeys)
		}
	}

	indexRows, err := harness.MigrationPool().Query(ctx, `SELECT indexname, indexdef FROM pg_catalog.pg_indexes WHERE schemaname = 'public' AND tablename = $1`, tableName)
	if err != nil {
		t.Fatalf("inspect indexes: %v", err)
	}
	indexes := make(map[string]string)
	for indexRows.Next() {
		var name, definition string
		if err := indexRows.Scan(&name, &definition); err != nil {
			indexRows.Close()
			t.Fatalf("scan index: %v", err)
		}
		indexes[name] = strings.ToLower(definition)
	}
	indexRows.Close()
	if err := indexRows.Err(); err != nil {
		t.Fatalf("iterate indexes: %v", err)
	}
	wantIndexes := map[string][]string{
		"preauthorized_repair_successor_idx":                    {"unique", "repair_of", "is not null"},
		"preauthorized_enrollment_authorizations_list_idx":      {"created_at", "id"},
		"preauthorized_enrollment_authorizations_expiry_idx":    {"expires_at", "state", "active", "reserved"},
		"preauthorized_enrollment_authorizations_group_idx":     {"target_group_id", "created_at", "id"},
		"preauthorized_enrollment_authorizations_bound_key_idx": {"bound_device_key_fingerprint", "is not null"},
		"preauthorized_enrollment_authorizations_managed_idx":   {"managed_delivery_id", "created_at desc", "is not null"},
	}
	for name, fragments := range wantIndexes {
		definition, ok := indexes[name]
		if !ok {
			t.Fatalf("missing index %s", name)
		}
		if !allPreauthorizedFragmentsPresent(definition, fragments...) {
			t.Fatalf("index %s definition=%q, want fragments %v", name, definition, fragments)
		}
	}

	var appOID uint32
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'brewmdm_app'`).Scan(&appOID); err != nil {
		t.Fatalf("read app role oid: %v", err)
	}
	var tablePrivileges []string
	tableRows, err := harness.MigrationPool().Query(ctx, `
		SELECT acl.privilege_type
		FROM pg_catalog.pg_class AS c
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		CROSS JOIN LATERAL aclexplode(c.relacl) AS acl
		WHERE n.nspname = 'public' AND c.relname = $1 AND acl.grantee = $2
		ORDER BY acl.privilege_type`, tableName, appOID)
	if err != nil {
		t.Fatalf("inspect table privileges: %v", err)
	}
	for tableRows.Next() {
		var privilege string
		if err := tableRows.Scan(&privilege); err != nil {
			tableRows.Close()
			t.Fatalf("scan table privilege: %v", err)
		}
		tablePrivileges = append(tablePrivileges, privilege)
	}
	tableRows.Close()
	if err := tableRows.Err(); err != nil {
		t.Fatalf("iterate table privileges: %v", err)
	}
	if len(tablePrivileges) != 2 || tablePrivileges[0] != "INSERT" || tablePrivileges[1] != "SELECT" {
		t.Fatalf("table privileges=%v, want [INSERT SELECT]", tablePrivileges)
	}
	var publicPrivileges int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT count(*)
		FROM pg_catalog.pg_class AS c
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		CROSS JOIN LATERAL aclexplode(c.relacl) AS acl
		WHERE n.nspname = 'public' AND c.relname = $1 AND acl.grantee = 0`, tableName).Scan(&publicPrivileges); err != nil {
		t.Fatalf("inspect public privileges: %v", err)
	}
	if publicPrivileges != 0 {
		t.Fatalf("public table privilege entries=%d, want 0", publicPrivileges)
	}
	columnRows, err := harness.MigrationPool().Query(ctx, `
		SELECT a.attname, acl.privilege_type
		FROM pg_catalog.pg_attribute AS a
		JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		CROSS JOIN LATERAL aclexplode(a.attacl) AS acl
		WHERE n.nspname = 'public' AND c.relname = $1 AND acl.grantee = $2
		ORDER BY a.attname`, tableName, appOID)
	if err != nil {
		t.Fatalf("inspect column privileges: %v", err)
	}
	wantUpdatedColumns := map[string]bool{
		"generation": true, "use_count": true, "state": true, "bound_device_key_fingerprint": true,
		"bound_at": true, "reserved_at": true, "consumed_at": true, "revoked_at": true,
		"revoked_by_user_id": true, "expired_at": true,
	}
	for columnRows.Next() {
		var column, privilege string
		if err := columnRows.Scan(&column, &privilege); err != nil {
			columnRows.Close()
			t.Fatalf("scan column privilege: %v", err)
		}
		if privilege != "UPDATE" || !wantUpdatedColumns[column] {
			columnRows.Close()
			t.Fatalf("unexpected column privilege %s %s", column, privilege)
		}
		delete(wantUpdatedColumns, column)
	}
	columnRows.Close()
	if err := columnRows.Err(); err != nil {
		t.Fatalf("iterate column privileges: %v", err)
	}
	if len(wantUpdatedColumns) != 0 {
		t.Fatalf("missing column UPDATE privileges for %v", wantUpdatedColumns)
	}
	for _, privilege := range []string{"DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"} {
		var allowed bool
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT has_table_privilege('brewmdm_app', $1, $2)`, "public."+tableName, privilege).Scan(&allowed); err != nil {
			t.Fatalf("inspect %s privilege: %v", privilege, err)
		}
		if allowed {
			t.Fatalf("brewmdm_app has unexpected %s privilege", privilege)
		}
	}

	owner, err := rolefixture.Create(ctx, harness.ApplicationPool(), rolefixture.RoleSpec{Role: "owner"})
	if err != nil {
		t.Fatalf("seed owner in authoritative schema: %v", err)
	}
	fixture := seedPreauthorizedState(ctx, t, harness, owner)
	testdb.SignIn(ctx, t, harness.ApplicationPool(), fixture.sessionID)
	base := preauthorizedInsertValues{
		userID: fixture.userID, sessionID: fixture.sessionID, groupID: fixture.groupID, instanceID: fixture.instanceID,
		expiresAt: time.Now().UTC().Add(time.Hour), createdAt: time.Now().UTC(), lookupKeyVersion: 7,
		lookupMAC: bytes.Repeat([]byte{0x2a}, sha256.Size), generation: 1, maximumUses: 1, useCount: 0, state: "active",
	}
	validID := uuid.New()
	valid := base
	valid.lookupMAC = preauthorizedSchemaLookupMAC(validID)
	valid.boundFingerprint = bytes.Repeat([]byte{0x31}, sha256.Size)
	valid.boundAt = valid.createdAt.Add(time.Minute)
	validArgs := valid.args(validID)
	if _, err := harness.MigrationPool().Exec(ctx, preauthorizedInsertForSchemaTest, validArgs...); err != nil {
		t.Fatalf("valid authorization insert failed: %v", err)
	}
	var mintedBy, session, group uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT minted_by_user_id, minted_by_session_id, target_group_id
		FROM preauthorized_enrollment_authorizations WHERE id=$1`, validID).Scan(&mintedBy, &session, &group); err != nil {
		t.Fatalf("read valid authorization as application: %v", err)
	}
	if mintedBy != fixture.userID || session != fixture.sessionID || group != fixture.groupID {
		t.Fatalf("valid authorization was not stored with the fixture owner, session and target group")
	}
	// A reusable enrolment token (#259) may admit up to the protocol's use
	// limit for up to a year, with no key binding.
	reusableID := uuid.New()
	reusable := base
	reusable.lookupMAC = preauthorizedSchemaLookupMAC(reusableID)
	reusable.maximumUses = 10000
	reusable.expiresAt = reusable.createdAt.Add(364 * 24 * time.Hour)
	if _, err := harness.MigrationPool().Exec(ctx, preauthorizedInsertForSchemaTest, reusable.args(reusableID)...); err != nil {
		t.Fatalf("valid reusable authorization insert failed: %v", err)
	}
	for _, testCase := range []struct {
		name, wantCode string
		fragments      []string
		mutate         func(*preauthorizedInsertValues)
	}{
		{name: "lookup_key_version", wantCode: "23514", fragments: []string{"lookup_key_version > 0"}, mutate: func(values *preauthorizedInsertValues) { values.lookupKeyVersion = 0 }},
		{name: "lookup_mac_length", wantCode: "23514", fragments: []string{"octet_length(lookup_mac) = 32"}, mutate: func(values *preauthorizedInsertValues) { values.lookupMAC = bytes.Repeat([]byte{0x2a}, sha256.Size-1) }},
		{name: "invalid_state", wantCode: "23514", fragments: []string{"state = 'active'", "state = 'expired'"}, mutate: func(values *preauthorizedInsertValues) { values.state = "unknown" }},
		{name: "expiry_not_after_creation", wantCode: "23514", fragments: []string{"expires_at > created_at"}, mutate: func(values *preauthorizedInsertValues) {
			values.createdAt = time.Now().UTC().Add(time.Hour)
			values.expiresAt = time.Now().UTC()
		}},
		{name: "generation", wantCode: "23514", fragments: []string{"generation > 0"}, mutate: func(values *preauthorizedInsertValues) { values.generation = 0 }},
		{name: "maximum_uses", wantCode: "23514", fragments: []string{"maximum_uses <= 10000"}, mutate: func(values *preauthorizedInsertValues) { values.maximumUses = 10001 }},
		{name: "one_use_beyond_a_day", wantCode: "23514", fragments: []string{"case when maximum_uses = 1"}, mutate: func(values *preauthorizedInsertValues) {
			values.expiresAt = values.createdAt.Add(48 * time.Hour)
		}},
		{name: "reusable_beyond_a_year", wantCode: "23514", fragments: []string{"case when maximum_uses = 1"}, mutate: func(values *preauthorizedInsertValues) {
			values.maximumUses = 2
			values.expiresAt = values.createdAt.Add(366 * 24 * time.Hour)
		}},
		{name: "reusable_bound_to_one_key", wantCode: "23514", fragments: []string{"maximum_uses > 1", "bound_device_key_fingerprint is null"}, mutate: func(values *preauthorizedInsertValues) {
			values.maximumUses = 2
			values.boundFingerprint = bytes.Repeat([]byte{0x31}, sha256.Size)
			values.boundAt = values.createdAt.Add(time.Minute)
		}},
		{name: "use_count", wantCode: "23514", fragments: []string{"use_count <= maximum_uses"}, mutate: func(values *preauthorizedInsertValues) { values.useCount = 2 }},
		{name: "fingerprint_length", wantCode: "23514", fragments: []string{"bound_device_key_fingerprint", "octet_length"}, mutate: func(values *preauthorizedInsertValues) {
			values.boundFingerprint = bytes.Repeat([]byte{0x31}, sha256.Size-1)
			values.boundAt = time.Now().UTC()
		}},
		{name: "fingerprint_without_bound_at", wantCode: "23514", fragments: []string{"bound_device_key_fingerprint", "bound_at", "octet_length"}, mutate: func(values *preauthorizedInsertValues) {
			values.boundFingerprint = bytes.Repeat([]byte{0x31}, sha256.Size)
		}},
		{name: "bound_at_without_fingerprint", wantCode: "23514", fragments: []string{"bound_device_key_fingerprint", "bound_at", "octet_length"}, mutate: func(values *preauthorizedInsertValues) {
			values.boundAt = time.Now().UTC()
		}},
		{name: "reserved_at_before_creation", wantCode: "23514", fragments: []string{"reserved_at >= created_at"}, mutate: func(values *preauthorizedInsertValues) {
			values.state = "reserved"
			values.reservedAt = values.createdAt.Add(-time.Minute)
		}},
		{name: "consumed_at_before_creation", wantCode: "23514", fragments: []string{"consumed_at >= created_at"}, mutate: func(values *preauthorizedInsertValues) {
			values.state = "consumed"
			values.useCount = 1
			values.reservedAt = values.createdAt.Add(time.Minute)
			values.consumedAt = values.createdAt.Add(-time.Minute)
		}},
		{name: "revoked_at_before_creation", wantCode: "23514", fragments: []string{"revoked_at >= created_at"}, mutate: func(values *preauthorizedInsertValues) {
			values.state = "revoked"
			values.revokedAt = values.createdAt.Add(-time.Minute)
			values.revokedByUserID = values.userID
		}},
		{name: "expired_at_before_creation", wantCode: "23514", fragments: []string{"expired_at >= created_at"}, mutate: func(values *preauthorizedInsertValues) {
			values.state = "expired"
			values.expiredAt = values.createdAt.Add(-time.Minute)
		}},
		{name: "missing_user", wantCode: "23503", fragments: []string{"foreign key (minted_by_user_id)"}, mutate: func(values *preauthorizedInsertValues) { values.userID = uuid.New() }},
		{name: "missing_group", wantCode: "23503", fragments: []string{"foreign key (target_group_id)"}, mutate: func(values *preauthorizedInsertValues) { values.groupID = uuid.New() }},
		{name: "neither_group_nor_sign_in", wantCode: "23514", fragments: []string{"user_sign_in_id IS NULL", "target_group_id IS NOT NULL"}, mutate: func(values *preauthorizedInsertValues) { values.groupID = nil }},
		{name: "missing_instance", wantCode: "23503", fragments: []string{"foreign key (instance_id)"}, mutate: func(values *preauthorizedInsertValues) { values.instanceID = uuid.New() }},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			values := base
			id := uuid.New()
			values.lookupMAC = preauthorizedSchemaLookupMAC(id)
			testCase.mutate(&values)
			args := values.args(id)
			_, err := harness.MigrationPool().Exec(ctx, preauthorizedInsertForSchemaTest, args...)
			assertPreauthorizedConstraintError(ctx, t, harness, err, testCase.wantCode, testCase.fragments...)
		})
	}
	for _, query := range []string{
		`INSERT INTO preauthorized_enrollment_authorizations (id, capability) VALUES ($1, $2)`,
		`INSERT INTO preauthorized_enrollment_authorizations (id, raw_capability) VALUES ($1, $2)`,
		`INSERT INTO preauthorized_enrollment_authorizations (id, secret) VALUES ($1, $2)`,
	} {
		if _, err := harness.MigrationPool().Exec(ctx, query, uuid.New(), []byte("plain-bearer")); err == nil {
			t.Fatalf("plain bearer-shaped column insert unexpectedly succeeded: %s", query)
		}
	}
}

func assertPreauthorizedConstraintError(ctx context.Context, t *testing.T, harness *testdb.Harness, err error, wantCode string, fragments ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("invalid authorization insert unexpectedly succeeded")
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != wantCode {
		t.Fatalf("insert error=%v, want PostgreSQL %s constraint error", err, wantCode)
	}
	var definition string
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT pg_catalog.pg_get_constraintdef(oid, true)
		FROM pg_catalog.pg_constraint
		WHERE conrelid = 'public.preauthorized_enrollment_authorizations'::regclass AND conname = $1`, pgErr.ConstraintName).Scan(&definition); err != nil {
		t.Fatalf("read constraint %q for PostgreSQL error: %v", pgErr.ConstraintName, err)
	}
	normalized := strings.ToLower(strings.Join(strings.Fields(definition), ""))
	for _, fragment := range fragments {
		if want := strings.ToLower(strings.Join(strings.Fields(fragment), "")); !strings.Contains(normalized, want) {
			t.Fatalf("constraint %q definition=%q, want fragment %q", pgErr.ConstraintName, definition, fragment)
		}
	}
}

func preauthorizedSchemaLookupMAC(id uuid.UUID) []byte {
	digest := sha256.Sum256(id[:])
	return digest[:]
}

func allPreauthorizedFragmentsPresent(value string, fragments ...string) bool {
	for _, fragment := range fragments {
		if !strings.Contains(value, strings.ToLower(fragment)) {
			return false
		}
	}
	return true
}

const preauthorizedInsertForSchemaTest = `
	INSERT INTO preauthorized_enrollment_authorizations (
		id, mint_batch_id, instance_id, lookup_key_version, lookup_mac, minted_by_user_id, minted_by_session_id,
		platform, device_identity_custody, endpoint_update_variant, placement, target_group_id, expires_at,
		generation, maximum_uses, use_count, state, bound_device_key_fingerprint, bound_at, reserved_at,
		consumed_at, revoked_at, revoked_by_user_id, expired_at, created_at)
	VALUES ($1, gen_random_uuid(), $20, $7, $8, $2, $3, 'macos', 'system-keychain-root-helper/v1', 'test', NULL,
		$4, $5, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $6)`

type preauthorizedInsertValues struct {
	userID, sessionID, instanceID         uuid.UUID
	groupID                               any
	expiresAt, createdAt                  time.Time
	lookupKeyVersion                      int16
	lookupMAC                             []byte
	generation                            int64
	maximumUses, useCount                 int16
	state                                 string
	boundFingerprint                      []byte
	boundAt, reservedAt, consumedAt       any
	revokedAt, revokedByUserID, expiredAt any
}

func (values preauthorizedInsertValues) args(id uuid.UUID) []any {
	return []any{
		id, values.userID, values.sessionID, values.groupID, values.expiresAt, values.createdAt,
		values.lookupKeyVersion, values.lookupMAC, values.generation, values.maximumUses, values.useCount,
		values.state, values.boundFingerprint, values.boundAt, values.reservedAt, values.consumedAt,
		values.revokedAt, values.revokedByUserID, values.expiredAt, values.instanceID,
	}
}

type preauthorizedMigrationFixture struct {
	userID, groupID, authorizationID, sessionID, instanceID uuid.UUID
}

func seedPreauthorizedState(ctx context.Context, t *testing.T, harness *testdb.Harness, owner uuid.UUID) preauthorizedMigrationFixture {
	t.Helper()
	fixture := preauthorizedMigrationFixture{userID: owner, groupID: uuid.New(), authorizationID: uuid.New(), sessionID: uuid.New()}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&fixture.instanceID); err != nil {
		t.Fatalf("read instance identity for fixture: %v", err)
	}
	tokenDigest := sha256.Sum256([]byte("migration-preauthorized-token"))
	csrfDigest := sha256.Sum256([]byte("migration-preauthorized-csrf"))
	declarationID := uuid.New()
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, fixture.sessionID, fixture.userID, tokenDigest[:], csrfDigest[:]); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id, name, description, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, 'Migration preauthorized group', 'migration fixture', 1, $2, clock_timestamp(), clock_timestamp())`, fixture.groupID, fixture.userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id, revision, name_snapshot, description_snapshot, membership_digest, created_by_user_id, created_at) VALUES ($1, 1, 'Migration preauthorized group', 'migration fixture', $2, $3, clock_timestamp())`, fixture.groupID, bytes.Repeat([]byte{0x17}, sha256.Size), fixture.userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_events (event_type, occurred_at) VALUES ('foundation.started', clock_timestamp())`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES ('mdm.declaration.assigned', $1, $2, clock_timestamp(), jsonb_build_object('schemaVersion', 1, 'declarationId', $3::text))`, fixture.userID, fixture.groupID, declarationID); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed preauthorisation fixture state: %v", err)
	}
	return fixture
}

func seedPreauthorizedAuthorization(ctx context.Context, t *testing.T, harness *testdb.Harness, fixture preauthorizedMigrationFixture) {
	t.Helper()
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			WITH fixture_clock AS (SELECT clock_timestamp() AS now)
			INSERT INTO preauthorized_enrollment_authorizations
				(id, mint_batch_id, instance_id, lookup_key_version, lookup_mac, minted_by_user_id, minted_by_session_id,
				 endpoint_update_variant, target_group_id, expires_at, created_at)
			SELECT $1, gen_random_uuid(), identity_record.instance_id, 7, decode(repeat('22', 32), 'hex'), $2, $3,
				'test', $4, fixture_clock.now + interval '1 hour', fixture_clock.now
			FROM brewmdm_instance_identity AS identity_record, fixture_clock
			WHERE identity_record.singleton`, fixture.authorizationID, fixture.userID, fixture.sessionID, fixture.groupID)
		return err
	}); err != nil {
		t.Fatalf("seed post-migration authorization: %v", err)
	}
}
