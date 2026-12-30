package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

type declarationRenameState struct {
	Name         *string
	CurrentID    string
	Revisions    int
	ServerTokens []string
	Authors      []*string
	// ManifestTokens is each enrolment's declarations manifest token; a
	// rename sends nothing to devices, so it must leave every token as it was.
	ManifestTokens map[string]string
}

func readRenameState(t *testing.T, fixture operatorFixture, id string) declarationRenameState {
	t.Helper()
	ctx := context.Background()
	pool := fixture.harness.ApplicationPool()
	var state declarationRenameState
	if err := pool.QueryRow(ctx, `SELECT display_name, current_revision_id::text FROM mdm_declarations WHERE id = $1`, id).Scan(&state.Name, &state.CurrentID); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, `SELECT server_token, author_user_id::text FROM mdm_declaration_revisions WHERE declaration_id = $1 ORDER BY created_at, id`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var token string
		var author *string
		if err := rows.Scan(&token, &author); err != nil {
			t.Fatal(err)
		}
		state.Revisions++
		state.ServerTokens = append(state.ServerTokens, token)
		state.Authors = append(state.Authors, author)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	manifests, err := pool.Query(ctx, `SELECT enrolment_id::text, declarations_token FROM mdm_enrolment_declaration_manifests ORDER BY enrolment_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer manifests.Close()
	state.ManifestTokens = map[string]string{}
	for manifests.Next() {
		var enrolment, token string
		if err := manifests.Scan(&enrolment, &token); err != nil {
			t.Fatal(err)
		}
		state.ManifestTokens[enrolment] = token
	}
	if err := manifests.Err(); err != nil {
		t.Fatal(err)
	}
	return state
}

type renamedAuditRow struct {
	Actor, Subject, Data string
}

func renameAuditRows(t *testing.T, fixture operatorFixture) []renamedAuditRow {
	t.Helper()
	rows, err := fixture.harness.ApplicationPool().Query(context.Background(), `SELECT actor_user_id::text, subject_id::text, data::text FROM audit_events WHERE event_type = 'mdm.declaration.renamed' ORDER BY occurred_at, data->>'mutation' DESC`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []renamedAuditRow
	for rows.Next() {
		var row renamedAuditRow
		if err := rows.Scan(&row.Actor, &row.Subject, &row.Data); err != nil {
			t.Fatal(err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A rename changes the display name in place: no new revision, no change to
// any stored revision or its author, no manifest token change. It writes one
// value-free audit event per actual change, and an explicit empty name clears
// the name. Leaving the name out is not an operation of this service; the
// route refuses it, and saving a revision without a name keeps the stored one.
func TestOperatorRenameChangesTheNameWithoutARevision(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	created, err := service.Save(ctx, fixture.session, OperatorSaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.rename",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}, DisplayName: "Front desk Macs",
	}, "rename-create-save-key")
	if err != nil || created.Status != 200 {
		t.Fatalf("create = %#v, %v", created, err)
	}
	id := savedDeclarationID(t, created)
	before := readRenameState(t, fixture, id)
	if before.Revisions != 1 || before.Name == nil || *before.Name != "Front desk Macs" || before.Authors[0] == nil || before.ManifestTokens[fixture.enrolmentA.String()] == "" {
		t.Fatalf("state before = %+v", before)
	}
	libraryBefore := readBuilder(t, fixture, func(ctx context.Context, tx pgx.Tx) (builderread.Revisions, error) {
		return builderread.ReadRevisions(ctx, tx, id)
	})

	other := uuid.New()
	if _, err := rolefixture.Create(ctx, fixture.harness.ApplicationPool(), rolefixture.RoleSpec{UserID: other, Role: "owner"}); err != nil {
		t.Fatal(err)
	}

	result, err := service.Rename(ctx, fixture.session, id, "Reception Macs")
	if err != nil || result.Status != 200 {
		t.Fatalf("rename = %#v, %v", result, err)
	}
	var body struct {
		DeclarationID string  `json:"declarationId"`
		DisplayName   *string `json:"displayName"`
	}
	if err := json.Unmarshal(result.Body, &body); err != nil || body.DeclarationID != id || body.DisplayName == nil || *body.DisplayName != "Reception Macs" {
		t.Fatalf("rename body = %s, %v", result.Body, err)
	}
	after := readRenameState(t, fixture, id)
	want := before
	want.Name = body.DisplayName
	if !reflect.DeepEqual(after, want) {
		t.Fatalf("state after rename = %+v, want only the name changed from %+v", after, before)
	}
	libraryAfter := readBuilder(t, fixture, func(ctx context.Context, tx pgx.Tx) (builderread.Revisions, error) {
		return builderread.ReadRevisions(ctx, tx, id)
	})
	if !reflect.DeepEqual(libraryBefore, libraryAfter) {
		t.Fatalf("the revision list changed with a rename: %+v then %+v", libraryBefore, libraryAfter)
	}
	item := readBuilder(t, fixture, func(ctx context.Context, tx pgx.Tx) (builderread.Library, error) {
		return builderread.ReadLibraryScoped(ctx, tx, time.Now().UTC(), false, "", nil, builderread.Scope{})
	})
	if len(item.Items) != 1 || item.Items[0].Name == nil || *item.Items[0].Name != "Reception Macs" || item.Items[0].RevisionCount != 1 {
		t.Fatalf("library after rename = %+v", item.Items)
	}

	audits := renameAuditRows(t, fixture)
	if len(audits) != 1 || audits[0].Actor != fixture.session.UserID || audits[0].Subject != id {
		t.Fatalf("audit after rename = %+v", audits)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(audits[0].Data), &data); err != nil || len(data) != 2 || data["schemaVersion"] != float64(1) || data["mutation"] != "set" {
		t.Fatalf("audit data = %s, %v", audits[0].Data, err)
	}

	// Setting the same name again changes nothing and records nothing.
	if again, err := service.Rename(ctx, fixture.session, id, "Reception Macs"); err != nil || again.Status != 200 {
		t.Fatalf("repeat = %#v, %v", again, err)
	}
	if got := renameAuditRows(t, fixture); len(got) != 1 {
		t.Fatalf("a no-op rename was audited: %+v", got)
	}

	// An explicit empty name clears it.
	cleared, err := service.Rename(ctx, fixture.session, id, "")
	if err != nil || cleared.Status != 200 || !strings.Contains(string(cleared.Body), `"displayName":null`) {
		t.Fatalf("clear = %#v, %v", cleared, err)
	}
	after = readRenameState(t, fixture, id)
	want.Name = nil
	if !reflect.DeepEqual(after, want) {
		t.Fatalf("state after clear = %+v, want %+v", after, want)
	}
	audits = renameAuditRows(t, fixture)
	if len(audits) != 2 || !strings.Contains(audits[1].Data, `"cleared"`) {
		t.Fatalf("audit after clear = %+v", audits)
	}
	// Clearing a cleared name is a no-op too.
	if _, err := service.Rename(ctx, fixture.session, id, ""); err != nil {
		t.Fatal(err)
	}
	if got := renameAuditRows(t, fixture); len(got) != 2 {
		t.Fatalf("a no-op clear was audited: %+v", got)
	}
	for _, row := range audits {
		for _, name := range []string{"Front desk Macs", "Reception Macs"} {
			if strings.Contains(row.Data, name) {
				t.Fatalf("the audit event carries a display name: %+v", row)
			}
		}
	}

	// Saving a revision without a name keeps whatever the rename left; a
	// rename before it does not stop the immutable-revision rules.
	if _, err := service.Rename(ctx, fixture.session, id, "Kiosk Macs"); err != nil {
		t.Fatal(err)
	}
	next := OperatorSaveRequest{
		DeclarationID: id, DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.rename",
		Payload: []byte(`{"StandardConfigurations":["a"]}`),
	}
	if saved, err := service.Save(ctx, fixture.session, next, "rename-later-revision-key"); err != nil || saved.Status != 200 {
		t.Fatalf("later revision = %#v, %v", saved, err)
	}
	if got := readRenameState(t, fixture, id); got.Name == nil || *got.Name != "Kiosk Macs" || got.Revisions != 2 {
		t.Fatalf("state after a nameless revision = %+v", got)
	}
}

func TestOperatorRenameRefusesWhatItMustNotChange(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	created, err := service.Save(ctx, fixture.session, OperatorSaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.rename.refused",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}, DisplayName: "Kept",
	}, "rename-refused-create-key")
	if err != nil || created.Status != 200 {
		t.Fatalf("create = %#v, %v", created, err)
	}
	id := savedDeclarationID(t, created)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for name, invalid := range map[string]string{
		"over the bound":    strings.Repeat("n", int(limits.DeclarationDisplayNameUTF8Bytes)+1), // #nosec G115 -- bounded by the limits authority.
		"control character": "two\nlines",
		"padded":            " padded",
		"whitespace only":   "   ",
		"bidi override":     "rtl\u202eoverride",
		"invalid utf-8":     "bad\xff",
		"trailing no-break": "padded ",
		"c1 control":        "next\u0085line",
		"isolate":           "iso\u2066late",
		"del":               "del\x7f",
		"embedded nul":      "nul\x00name",
	} {
		if _, err := service.Rename(ctx, fixture.session, id, invalid); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("%s: err = %v, want invalid request", name, err)
		}
	}
	if _, err := service.Rename(ctx, fixture.session, "not-a-uuid", "Name"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("malformed id: %v", err)
	}
	if _, err := service.Rename(ctx, fixture.session, uuid.Nil.String(), "Name"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("zero id: %v", err)
	}
	if _, err := service.Rename(ctx, fixture.session, uuid.NewString(), "Name"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("unknown declaration: %v", err)
	}
	if _, err := service.Rename(ctx, auth.Session{ID: fixture.session.ID, UserID: fixture.session.UserID, Scope: authz.SessionScope("recovery")}, id, "Name"); !errors.Is(err, ErrOperatorForbidden) {
		t.Fatalf("a non-general session: %v", err)
	}
	// Declarations that are not operator-authored are not renamed here.
	legacy := uuid.NewString()
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier, origin) VALUES ($1, 'configuration', 'com.apple.configuration.legacy', 'com.example.rename.legacy', 'profile_route')`, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Rename(ctx, fixture.session, legacy, "Name"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("a profile-route declaration: %v", err)
	}
	// A revoked session cannot rename.
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, fixture.session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Rename(ctx, fixture.session, id, "Name"); !errors.Is(err, ErrOperatorForbidden) {
		t.Fatalf("a revoked session: %v", err)
	}
	got := readRenameState(t, fixture, id)
	if got.Name == nil || *got.Name != "Kept" || got.Revisions != 1 || len(renameAuditRows(t, fixture)) != 0 {
		t.Fatalf("a refused rename changed state: %+v audits=%+v", got, renameAuditRows(t, fixture))
	}
}
