package mdmdb

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeclarationRevisionTriggerDerivesAndProtectsTokens(t *testing.T) {
	ctx := context.Background()
	source, err := appschema.BuildSQLOnly(declarativeSchemaFiles(t))
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	declarationID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier)
VALUES ($1, 'configuration', 'com.apple.configuration.management.test', 'com.example.declaration')`, declarationID); err != nil {
		t.Fatalf("insert declaration: %v", err)
	}

	firstRevisionID, firstToken := insertDeclarationRevision(ctx, t, harness, declarationID, `{"Enabled":true}`)
	_, secondToken := insertDeclarationRevision(ctx, t, harness, declarationID, `{"Enabled":false}`)
	if len(firstToken) != 64 || len(secondToken) != 64 {
		t.Fatalf("server token lengths = %d, %d; want 64", len(firstToken), len(secondToken))
	}
	if firstToken == secondToken {
		t.Fatal("server tokens match for distinct payloads")
	}

	_, err = harness.ApplicationPool().Exec(ctx, `
INSERT INTO mdm_declaration_revisions (id, declaration_id, payload, payload_digest, server_token)
VALUES ($1, $2, $3::jsonb, decode(repeat('00', 32), 'hex'), 'caller-supplied')`, uuid.New(), declarationID, `{"Enabled":true}`)
	var duplicate *pgconn.PgError
	if !errors.As(err, &duplicate) || duplicate.Code != "23505" {
		t.Fatalf("duplicate revision error = %v, want unique violation", err)
	}

	for name, statement := range map[string]string{
		"update": "UPDATE mdm_declaration_revisions SET payload = '{\"Enabled\":false}'::jsonb WHERE id = $1",
		"delete": "DELETE FROM mdm_declaration_revisions WHERE id = $1",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := harness.MigrationPool().Exec(ctx, statement, firstRevisionID)
			if err == nil || !strings.Contains(err.Error(), "append-only") {
				t.Fatalf("%s revision error = %v, want append-only refusal", name, err)
			}
		})
	}
}

func TestDeclarationIdentifierControlCharacterIsRejected(t *testing.T) {
	ctx := context.Background()
	source, err := appschema.BuildSQLOnly(declarativeSchemaFiles(t))
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	for _, identifier := range []string{
		"com.example.declaration\x1fambiguous",
		"com.example.declaration\x7fambiguous",
	} {
		t.Run("refuses control character", func(t *testing.T) {
			_, err = harness.ApplicationPool().Exec(ctx, `
INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier)
VALUES ($1, 'configuration', 'com.apple.configuration.management.test', $2)`, uuid.New(), identifier)
			if err == nil {
				t.Fatal("control-character identifier inserted; want check constraint refusal")
			}
			var check *pgconn.PgError
			if !errors.As(err, &check) || check.Code != "23514" {
				t.Fatalf("control-character identifier error = %v, want check violation", err)
			}
		})
	}
}

func TestDeclarativePersistenceQueries(t *testing.T) {
	ctx := context.Background()
	source, err := appschema.BuildSQLOnly(declarativeSchemaFiles(t))
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	enrolmentID := insertDeclarativeTestEnrolment(ctx, t, harness)
	queries := New(harness.ApplicationPool())
	declarationID := pgUUID(uuid.New())
	if err := queries.CreateMDMDeclaration(ctx, CreateMDMDeclarationParams{
		ID:               declarationID,
		DeclarationClass: "configuration",
		DeclarationType:  "com.apple.configuration.management.test",
		Identifier:       "com.example.declaration",
	}); err != nil {
		t.Fatalf("create declaration: %v", err)
	}
	if err := queries.CreateMDMDeclarationAssignment(ctx, CreateMDMDeclarationAssignmentParams{
		ID:            pgUUID(uuid.New()),
		DeclarationID: declarationID,
		EnrolmentID:   enrolmentID,
	}); err != nil {
		t.Fatalf("create assignment: %v", err)
	}
	if err := queries.CreateMDMDeclarationAssignment(ctx, CreateMDMDeclarationAssignmentParams{
		ID:            pgUUID(uuid.New()),
		DeclarationID: declarationID,
		EnrolmentID:   enrolmentID,
	}); err != nil {
		t.Fatalf("repeat assignment: %v", err)
	}
	affected, err := queries.ListMDMDeclarationAssignmentEnrolments(ctx, declarationID)
	if err != nil {
		t.Fatalf("list affected enrolments: %v", err)
	}
	if len(affected) != 1 || affected[0] != enrolmentID {
		t.Fatalf("affected enrolments = %#v, want [%#v]", affected, enrolmentID)
	}
	revisionID := pgUUID(uuid.New())
	serverToken, err := queries.CreateMDMDeclarationRevision(ctx, CreateMDMDeclarationRevisionParams{
		ID:            revisionID,
		DeclarationID: declarationID,
		Payload:       []byte(`{"Enabled":true}`),
	})
	if err != nil {
		t.Fatalf("create revision: %v", err)
	}
	if _, err := queries.SetMDMDeclarationCurrentRevision(ctx, SetMDMDeclarationCurrentRevisionParams{
		DeclarationID: declarationID,
		RevisionID:    revisionID,
	}); err != nil {
		t.Fatalf("set current revision: %v", err)
	}
	foreignDeclarationID := pgUUID(uuid.New())
	if err := queries.CreateMDMDeclaration(ctx, CreateMDMDeclarationParams{
		ID:               foreignDeclarationID,
		DeclarationClass: "configuration",
		DeclarationType:  "com.apple.configuration.management.foreign",
		Identifier:       "com.example.foreign-declaration",
	}); err != nil {
		t.Fatalf("create foreign declaration: %v", err)
	}
	foreignRevisionID := pgUUID(uuid.New())
	if _, err := queries.CreateMDMDeclarationRevision(ctx, CreateMDMDeclarationRevisionParams{
		ID:            foreignRevisionID,
		DeclarationID: foreignDeclarationID,
		Payload:       []byte(`{"Enabled":true}`),
	}); err != nil {
		t.Fatalf("create foreign revision: %v", err)
	}
	_, err = harness.ApplicationPool().Exec(ctx, `
UPDATE mdm_declarations SET current_revision_id = $2 WHERE id = $1`, declarationID, foreignRevisionID)
	var foreignRevision *pgconn.PgError
	if !errors.As(err, &foreignRevision) || foreignRevision.Code != "23503" {
		t.Fatalf("foreign current revision error = %v, want foreign-key violation", err)
	}
	declaration, err := queries.GetMDMDeclarationByID(ctx, declarationID)
	if err != nil {
		t.Fatalf("get declaration by id: %v", err)
	}
	if declaration.DeclarationClass != "configuration" || declaration.DeclarationType != "com.apple.configuration.management.test" || declaration.Identifier != "com.example.declaration" || string(declaration.Payload) != `{"Enabled": true}` {
		t.Fatalf("declaration by id = %#v, want stored declaration identity and payload", declaration)
	}
	validationRows, err := queries.ListMDMDeclarationValidationRows(ctx, enrolmentID)
	if err != nil {
		t.Fatalf("list declaration validation rows: %v", err)
	}
	if len(validationRows) != 1 || validationRows[0].DeclarationClass != "configuration" || validationRows[0].DeclarationType != "com.apple.configuration.management.test" || validationRows[0].Identifier != "com.example.declaration" || string(validationRows[0].Payload) != `{"Enabled": true}` {
		t.Fatalf("declaration validation rows = %#v, want stored declaration identity and payload", validationRows)
	}
	payload, err := queries.GetMDMDeclarationPayload(ctx, GetMDMDeclarationPayloadParams{
		EnrolmentID: enrolmentID,
		Identifier:  "com.example.declaration",
	})
	if err != nil {
		t.Fatalf("get assigned declaration payload: %v", err)
	}
	if payload.DeclarationClass != "configuration" || payload.DeclarationType != "com.apple.configuration.management.test" || payload.Identifier != "com.example.declaration" || payload.ServerToken != serverToken || string(payload.Payload) != `{"Enabled": true}` {
		t.Fatalf("assigned declaration payload = %#v, want declaration envelope and payload", payload)
	}
	inserted, err := queries.InsertMDMDeclarationStatusReport(ctx, InsertMDMDeclarationStatusReportParams{
		ID:          pgUUID(uuid.New()),
		EnrolmentID: enrolmentID,
		Report:      []byte(`{"StatusItems":{}}`),
	})
	if err != nil || !inserted.Valid {
		t.Fatalf("insert status report = (%v, %v), want valid UUID", inserted, err)
	}
	_, err = queries.InsertMDMDeclarationStatusReport(ctx, InsertMDMDeclarationStatusReportParams{
		ID:          pgUUID(uuid.New()),
		EnrolmentID: enrolmentID,
		Report:      []byte("{\n  \"StatusItems\": {}\n}"),
	})
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("duplicate status report error = %v, want pgx.ErrNoRows", err)
	}
	var storedDigest, canonicalDigest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT report_digest
FROM mdm_declaration_status_reports
WHERE enrolment_id = $1`, enrolmentID).Scan(&storedDigest); err != nil {
		t.Fatalf("read stored status digest: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT sha256(convert_to($1::jsonb::text, 'UTF8'))`, `{"StatusItems":{}}`).Scan(&canonicalDigest); err != nil {
		t.Fatalf("derive canonical status digest: %v", err)
	}
	if !bytes.Equal(storedDigest, canonicalDigest) {
		t.Fatalf("stored digest = %x, want canonical JSON digest %x", storedDigest, canonicalDigest)
	}

	first, err := queries.UpsertMDMEnrolmentDeclarationManifest(ctx, UpsertMDMEnrolmentDeclarationManifestParams{
		EnrolmentID:        enrolmentID,
		DeclarationsToken:  "first-token",
		Manifest:           []byte(`{"Declarations":{}}`),
		ManifestGeneration: 1,
	})
	if err != nil {
		t.Fatalf("insert manifest: %v", err)
	}
	if first.ManifestGeneration != 1 {
		t.Fatalf("initial generation = %d, want 1", first.ManifestGeneration)
	}
	var firstComputedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT computed_at FROM mdm_enrolment_declaration_manifests WHERE enrolment_id = $1`, enrolmentID).Scan(&firstComputedAt); err != nil {
		t.Fatalf("read initial manifest computed_at: %v", err)
	}
	sameToken, err := queries.UpsertMDMEnrolmentDeclarationManifest(ctx, UpsertMDMEnrolmentDeclarationManifestParams{
		EnrolmentID:        enrolmentID,
		DeclarationsToken:  "first-token",
		Manifest:           []byte(`{"Declarations":{"changed":true}}`),
		ManifestGeneration: 99,
	})
	if err != nil {
		t.Fatalf("upsert unchanged token: %v", err)
	}
	if sameToken.ManifestGeneration != first.ManifestGeneration {
		t.Fatalf("unchanged-token generation = %d, want %d", sameToken.ManifestGeneration, first.ManifestGeneration)
	}
	if !bytes.Equal(sameToken.Manifest, first.Manifest) {
		t.Fatalf("unchanged-token manifest = %s, want retained %s", sameToken.Manifest, first.Manifest)
	}
	var sameTokenComputedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT computed_at FROM mdm_enrolment_declaration_manifests WHERE enrolment_id = $1`, enrolmentID).Scan(&sameTokenComputedAt); err != nil {
		t.Fatalf("read unchanged-token manifest computed_at: %v", err)
	}
	if !sameTokenComputedAt.Equal(firstComputedAt) {
		t.Fatalf("unchanged-token computed_at = %s, want retained %s", sameTokenComputedAt, firstComputedAt)
	}
	changedToken, err := queries.UpsertMDMEnrolmentDeclarationManifest(ctx, UpsertMDMEnrolmentDeclarationManifestParams{
		EnrolmentID:        enrolmentID,
		DeclarationsToken:  "second-token",
		Manifest:           []byte(`{"Declarations":{"changed":true}}`),
		ManifestGeneration: 1,
	})
	if err != nil {
		t.Fatalf("upsert changed token: %v", err)
	}
	if changedToken.ManifestGeneration != first.ManifestGeneration+1 {
		t.Fatalf("changed-token generation = %d, want %d", changedToken.ManifestGeneration, first.ManifestGeneration+1)
	}
	if bytes.Equal(changedToken.Manifest, first.Manifest) {
		t.Fatalf("changed-token manifest = %s, want replacement", changedToken.Manifest)
	}
	var changedTokenComputedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT computed_at FROM mdm_enrolment_declaration_manifests WHERE enrolment_id = $1`, enrolmentID).Scan(&changedTokenComputedAt); err != nil {
		t.Fatalf("read changed-token manifest computed_at: %v", err)
	}
	if changedTokenComputedAt.Equal(firstComputedAt) {
		t.Fatalf("changed-token computed_at = %s, want update from %s", changedTokenComputedAt, firstComputedAt)
	}
	stored, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, enrolmentID)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	if stored.DeclarationsToken != "second-token" || stored.ManifestGeneration != changedToken.ManifestGeneration {
		t.Fatalf("stored manifest = %#v, want changed token and generation %d", stored, changedToken.ManifestGeneration)
	}

	if err := queries.InsertMDMEnrolmentDeclarativeState(ctx, InsertMDMEnrolmentDeclarativeStateParams{
		EnrolmentID: enrolmentID,
		EnabledBy:   "test",
	}); err != nil {
		t.Fatalf("insert declarative state: %v", err)
	}
	state, err := queries.GetMDMEnrolmentDeclarativeState(ctx, enrolmentID)
	if err != nil {
		t.Fatalf("read declarative state: %v", err)
	}
	if state.EnrolmentID != enrolmentID || state.EnabledBy != "test" {
		t.Fatalf("declarative state = %#v, want enrolment and enabled_by test", state)
	}

	deleted, err := queries.DeleteMDMDeclarationAssignment(ctx, DeleteMDMDeclarationAssignmentParams{
		DeclarationID: declarationID,
		EnrolmentID:   enrolmentID,
	})
	if err != nil {
		t.Fatalf("delete assignment: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("deleted assignments = %d, want 1", deleted)
	}
	affected, err = queries.ListMDMDeclarationAssignmentEnrolments(ctx, declarationID)
	if err != nil {
		t.Fatalf("list affected enrolments after delete: %v", err)
	}
	if len(affected) != 0 {
		t.Fatalf("affected enrolments after delete = %#v, want none", affected)
	}
}

func TestMDMDeclarationManifestLockIsTransactionScoped(t *testing.T) {
	ctx := context.Background()
	source, err := appschema.BuildSQLOnly(declarativeSchemaFiles(t))
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	declarationID := pgUUID(uuid.New())
	firstTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin first transaction: %v", err)
	}
	defer firstTx.Rollback(ctx) //nolint:errcheck // Commit below is the expected terminal path.
	if err := New(firstTx).LockMDMDeclarationManifest(ctx, declarationID); err != nil {
		t.Fatalf("acquire first manifest lock: %v", err)
	}

	started := make(chan struct{})
	acquired := make(chan error, 1)
	go func() {
		lockCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		close(started)
		secondTx, err := harness.ApplicationPool().Begin(lockCtx)
		if err != nil {
			acquired <- err
			return
		}
		defer secondTx.Rollback(context.Background()) //nolint:errcheck // The transaction owns only this lock.
		acquired <- New(secondTx).LockMDMDeclarationManifest(lockCtx, declarationID)
	}()
	<-started
	select {
	case err := <-acquired:
		t.Fatalf("second transaction acquired manifest lock before first ended: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := firstTx.Commit(ctx); err != nil {
		t.Fatalf("commit first transaction: %v", err)
	}
	select {
	case err := <-acquired:
		if err != nil {
			t.Fatalf("second transaction did not acquire manifest lock after first commit: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second transaction remained blocked after first commit")
	}
}

func TestMDMEnrolmentDeclarationManifestLockIsTransactionScoped(t *testing.T) {
	ctx := context.Background()
	source, err := appschema.BuildSQLOnly(declarativeSchemaFiles(t))
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	enrolmentID := pgUUID(uuid.New())
	firstTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin first transaction: %v", err)
	}
	defer firstTx.Rollback(ctx) //nolint:errcheck // Commit below is the expected terminal path.
	if err := New(firstTx).LockMDMEnrolmentDeclarationManifest(ctx, enrolmentID); err != nil {
		t.Fatalf("acquire first enrolment manifest lock: %v", err)
	}

	started := make(chan struct{})
	acquired := make(chan error, 1)
	go func() {
		lockCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		close(started)
		secondTx, err := harness.ApplicationPool().Begin(lockCtx)
		if err != nil {
			acquired <- err
			return
		}
		defer secondTx.Rollback(context.Background()) //nolint:errcheck // The transaction owns only this lock.
		acquired <- New(secondTx).LockMDMEnrolmentDeclarationManifest(lockCtx, enrolmentID)
	}()
	<-started
	select {
	case err := <-acquired:
		t.Fatalf("second transaction acquired enrolment manifest lock before first ended: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := firstTx.Commit(ctx); err != nil {
		t.Fatalf("commit first transaction: %v", err)
	}
	select {
	case err := <-acquired:
		if err != nil {
			t.Fatalf("second transaction did not acquire enrolment manifest lock after first commit: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second transaction remained blocked after first commit")
	}
}

func TestMDMEnabledEnrolmentIDByNormalisedID(t *testing.T) {
	ctx := context.Background()
	source, err := appschema.BuildSQLOnly(declarativeSchemaFiles(t))
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)

	disabledID := insertDeclarativeTestEnrolment(ctx, t, harness)
	var disabledNormalisedID string
	if err := harness.MigrationPool().QueryRow(ctx, `
SELECT normalised_id FROM mdm_enrolments WHERE id = $1`, disabledID).Scan(&disabledNormalisedID); err != nil {
		t.Fatalf("read disabled enrolment normalised id: %v", err)
	}
	enabledID, normalisedID := insertEnabledDeclarativeTestEnrolment(ctx, t, harness)
	queries := New(harness.ApplicationPool())
	resolvedID, err := queries.GetMDMEnabledEnrolmentIDByNormalisedID(ctx, normalisedID)
	if err != nil {
		t.Fatalf("resolve enabled enrolment: %v", err)
	}
	if resolvedID != enabledID {
		t.Fatalf("resolved enabled enrolment = %#v, want %#v", resolvedID, enabledID)
	}
	if _, err := queries.GetMDMEnabledEnrolmentIDByNormalisedID(ctx, disabledNormalisedID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("disabled enrolment error = %v, want pgx.ErrNoRows", err)
	}
}

func declarativeSchemaFiles(t *testing.T) fs.FS {
	t.Helper()
	const directory = "../../../db/schema"
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("read schema directory: %v", err)
	}
	files := make(fstest.MapFS)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		contents, err := os.ReadFile(directory + "/" + entry.Name())
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: contents}
	}
	return files
}

func insertDeclarationRevision(ctx context.Context, t *testing.T, harness *testdb.Harness, declarationID uuid.UUID, payload string) (uuid.UUID, string) {
	t.Helper()
	revisionID := uuid.New()
	var token string
	err := harness.ApplicationPool().QueryRow(ctx, `
INSERT INTO mdm_declaration_revisions (id, declaration_id, payload, payload_digest, server_token)
VALUES ($1, $2, $3::jsonb, decode(repeat('00', 32), 'hex'), 'caller-supplied')
RETURNING server_token`, revisionID, declarationID, payload).Scan(&token)
	if err != nil {
		t.Fatalf("insert declaration revision: %v", err)
	}
	return revisionID, token
}

func insertDeclarativeTestEnrolment(ctx context.Context, t *testing.T, harness *testdb.Harness) pgtype.UUID {
	t.Helper()
	deviceChannelID := "device-" + uuid.NewString()
	if _, err := harness.MigrationPool().Exec(ctx, `
INSERT INTO mdm_devices (device_channel_id, operating_system, os_version)
VALUES ($1, 'macOS', '26.0')`, deviceChannelID); err != nil {
		t.Fatalf("insert device: %v", err)
	}
	enrolmentID := pgUUID(uuid.New())
	if _, err := harness.MigrationPool().Exec(ctx, `
INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type)
VALUES ($1, $2, $2, 'device')`, enrolmentID, deviceChannelID); err != nil {
		t.Fatalf("insert enrolment: %v", err)
	}
	return enrolmentID
}

func insertEnabledDeclarativeTestEnrolment(ctx context.Context, t *testing.T, harness *testdb.Harness) (pgtype.UUID, string) {
	t.Helper()
	deviceChannelID := "device-" + uuid.NewString()
	if _, err := harness.MigrationPool().Exec(ctx, `
INSERT INTO mdm_devices (device_channel_id, operating_system, os_version)
VALUES ($1, 'macOS', '26.0')`, deviceChannelID); err != nil {
		t.Fatalf("insert enabled device: %v", err)
	}
	enrolmentID := pgUUID(uuid.New())
	if _, err := harness.MigrationPool().Exec(ctx, `
INSERT INTO mdm_enrolments (
    id, normalised_id, device_channel_id, enrolment_type,
    topic, push_magic, token_hex, enabled, token_update_tally
) VALUES ($1, $2, $2, 'device', 'topic', 'push-magic', 'token', true, 1)`, enrolmentID, deviceChannelID); err != nil {
		t.Fatalf("insert enabled enrolment: %v", err)
	}
	return enrolmentID, deviceChannelID
}

func pgUUID(id uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: true}
}
