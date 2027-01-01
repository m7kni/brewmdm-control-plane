package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
)

func readBuilder[T any](t *testing.T, fixture operatorFixture, read func(context.Context, pgx.Tx) (T, error)) T {
	t.Helper()
	ctx := context.Background()
	tx, err := fixture.harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	value, err := read(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func savedDeclarationID(t *testing.T, result OperatorResult) string {
	t.Helper()
	var saved struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(result.Body, &saved); err != nil || saved.DeclarationID == "" {
		t.Fatalf("save body=%s err=%v", result.Body, err)
	}
	return saved.DeclarationID
}

// The display name belongs to the declaration and is shown by the builder
// library; each saved revision records the saving user, whose display name the
// revision list returns. A save that sends no name keeps the stored one.
func TestOperatorSaveStoresDisplayNamesAndRevisionAuthors(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	pool := fixture.harness.ApplicationPool()
	request := OperatorSaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.named",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}, DisplayName: "Front desk Macs",
	}
	first, err := service.Save(ctx, fixture.session, request, "named-create-save-key")
	if err != nil || first.Status != 200 {
		t.Fatalf("create = %#v, %v", first, err)
	}
	id := savedDeclarationID(t, first)

	findItem := func() builderread.LibraryItem {
		t.Helper()
		library := readBuilder(t, fixture, func(ctx context.Context, tx pgx.Tx) (builderread.Library, error) {
			return builderread.ReadLibraryScoped(ctx, tx, time.Now().UTC(), false, "", nil, builderread.Scope{})
		})
		for _, item := range library.Items {
			if item.ID == id {
				return item
			}
		}
		t.Fatalf("declaration %s missing from library %+v", id, library)
		return builderread.LibraryItem{}
	}
	if item := findItem(); item.Name == nil || *item.Name != "Front desk Macs" || item.Kind != "declaration" {
		t.Fatalf("library name = %+v, want Front desk Macs", item)
	}

	// Before the saving user has an attributed display name there is no author
	// to show, and no login or email is substituted.
	revisions := func() builderread.Revisions {
		t.Helper()
		return readBuilder(t, fixture, func(ctx context.Context, tx pgx.Tx) (builderread.Revisions, error) {
			return builderread.ReadRevisions(ctx, tx, id)
		})
	}
	if got := revisions(); len(got.Revisions) != 1 || got.Revisions[0].Author != nil {
		t.Fatalf("revisions before the user is named = %+v", got.Revisions)
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET display_name = 'Alex Morgan', display_name_source = 'scim', display_name_updated_at = clock_timestamp() WHERE id = $1`, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	got := revisions()
	if len(got.Revisions) != 1 || got.Revisions[0].Author == nil || *got.Revisions[0].Author != "Alex Morgan" {
		t.Fatalf("revisions after the user is named = %+v", got.Revisions)
	}

	// A second revision without a name keeps the stored name; a third with a
	// new name renames the declaration. Every revision names its saver.
	second := request
	second.DeclarationID, second.DisplayName, second.EnrolmentIDs = id, "", nil
	second.Payload = []byte(`{"StandardConfigurations":["revision-a"]}`)
	if result, err := service.Save(ctx, fixture.session, second, "named-unnamed-edit-key"); err != nil || result.Status != 200 {
		t.Fatalf("unnamed edit = %#v, %v", result, err)
	}
	if item := findItem(); item.Name == nil || *item.Name != "Front desk Macs" || item.RevisionCount != 2 {
		t.Fatalf("name after an unnamed edit = %+v", item)
	}
	third := second
	third.DisplayName = "Reception Macs"
	third.Payload = []byte(`{"StandardConfigurations":["revision-b"]}`)
	if result, err := service.Save(ctx, fixture.session, third, "named-renaming-edit-key"); err != nil || result.Status != 200 {
		t.Fatalf("renaming edit = %#v, %v", result, err)
	}
	if item := findItem(); item.Name == nil || *item.Name != "Reception Macs" || item.RevisionCount != 3 {
		t.Fatalf("name after a renaming edit = %+v", item)
	}
	got = revisions()
	if len(got.Revisions) != 3 {
		t.Fatalf("revisions = %+v", got.Revisions)
	}
	for _, revision := range got.Revisions {
		if revision.Author == nil || *revision.Author != "Alex Morgan" {
			t.Fatalf("revision %d author = %v, want Alex Morgan", revision.Ordinal, revision.Author)
		}
	}
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), fixture.session.UserID) {
		t.Fatalf("revision list exposes the author's user id: %s", encoded)
	}

	// A revision saved by a different user shows that user's name; one saved
	// without any actor (older rows, direct engine saves) shows none.
	otherUser := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,display_name,display_name_source,display_name_updated_at) VALUES($1,'active','Sam Okafor','scim',clock_timestamp()) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, otherUser); err != nil {
		t.Fatal(err)
	}
	declarationID := uuid.MustParse(id)
	engine := NewPostgresEngine(pool, false)
	if _, err := engine.Save(ctx, SaveRequest{DeclarationID: declarationID, DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.named", Payload: []byte(`{"StandardConfigurations":["revision-c"]}`), Actor: otherUser}); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Save(ctx, SaveRequest{DeclarationID: declarationID, DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.named", Payload: []byte(`{"StandardConfigurations":["revision-d"]}`)}); err != nil {
		t.Fatal(err)
	}
	got = revisions()
	if len(got.Revisions) != 5 || got.Revisions[0].Author != nil || got.Revisions[1].Author == nil || *got.Revisions[1].Author != "Sam Okafor" {
		t.Fatalf("revisions by several actors = %+v", got.Revisions)
	}
	if item := findItem(); item.Name == nil || *item.Name != "Reception Macs" {
		t.Fatalf("an engine save without a name changed it: %+v", item)
	}
}

func TestOperatorSaveBoundsTheDisplayNameFromTheLimitsFile(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	bound := int(limits.DeclarationDisplayNameUTF8Bytes) // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
	base := OperatorSaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()},
	}
	attempt := func(identifier, name, key string) (OperatorResult, error) {
		request := base
		request.Identifier, request.DisplayName = identifier, name
		return service.Save(ctx, fixture.session, request, key)
	}
	storedName := func(identifier string) (name *string, rows int) {
		t.Helper()
		if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), max(display_name) FROM mdm_declarations WHERE identifier = $1`, identifier).Scan(&rows, &name); err != nil {
			t.Fatal(err)
		}
		return name, rows
	}
	for identifier, name := range map[string]string{
		"com.example.one-byte": "x", "com.example.at-bound": strings.Repeat("n", bound), "com.example.multibyte": "Büro – Ünïcode",
	} {
		if result, err := attempt(identifier, name, "accept-save-"+identifier); err != nil || result.Status != 200 {
			t.Fatalf("%q = %#v, %v", name, result, err)
		}
		if stored, rows := storedName(identifier); rows != 1 || stored == nil || *stored != name {
			t.Fatalf("stored name for %q = %v rows=%d", identifier, stored, rows)
		}
	}
	for identifier, name := range map[string]string{
		"com.example.over":        strings.Repeat("n", bound+1),
		"com.example.over-multi":  strings.Repeat("é", bound/2+1),
		"com.example.newline":     "two\nlines",
		"com.example.nul":         "nul\x00byte",
		"com.example.invalid-utf": "bad\xffbyte",
		"com.example.c1":          "next\u0085line",
		"com.example.bidi":        "rtl\u202eoverride",
		"com.example.isolate":     "iso\u2067late",
		"com.example.blank":       "   ",
		"com.example.leading":     " padded",
		"com.example.trailing":    "padded\t",
		"com.example.nbsp":        "pad\u00a0",
	} {
		if _, err := attempt(identifier, name, "refuse-save-"+identifier); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("%q error = %v, want invalid request", name, err)
		}
		if _, rows := storedName(identifier); rows != 0 {
			t.Fatalf("%q left %d declaration rows behind", name, rows)
		}
	}
	// The name is part of the request identity: the same key with another name
	// is a different request.
	if _, err := attempt("com.example.one-byte", "y", "accept-save-com.example.one-byte"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("an idempotency key replayed with a different display name = %v, want conflict", err)
	}
}

// The database refuses a stored name the service would not have written.
func TestDeclarationDisplayNameConstraintRefusesEmptyAndControlText(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	ctx := context.Background()
	pool := fixture.harness.ApplicationPool()
	id := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier) VALUES ($1, 'activation', 'com.apple.activation.simple', 'com.example.constraint')`, id); err != nil {
		t.Fatal(err)
	}
	// Each name breaks exactly one CHECK: the original rule (empty, controls,
	// bidi embedding/override/isolate, padding) or the invisible-character rule.
	const (
		baseRule      = "mdm_declarations_display_name_check"
		invisibleRule = "mdm_declarations_display_name_invisible_check"
	)
	for name, constraint := range map[string]string{
		"": baseRule, "line\nbreak": baseRule, "tab\there": baseRule, "del\x7f": baseRule, "c1\u0085control": baseRule, "c1\u009fcontrol": baseRule,
		"bidi\u202eoverride": baseRule, "bidi\u2066isolate": baseRule, "bidi\u2069pop": baseRule, " leading": baseRule, "trailing ": baseRule, " ": baseRule,
		"line\u2028separator": invisibleRule, "para\u2029separator": invisibleRule, "ltr\u200emark": invisibleRule, "rtl\u200fmark": invisibleRule, "alm\u061cmark": invisibleRule,
		"zero\u200bwidth": invisibleRule, "zero\u200cwidth": invisibleRule, "zero\u200dwidth": invisibleRule, "word\u2060joiner": invisibleRule, "\ufeffbom": invisibleRule, "mid\ufeffbom": invisibleRule,
	} {
		_, err := pool.Exec(ctx, `UPDATE mdm_declarations SET display_name = $2 WHERE id = $1`, id, name)
		var violation *pgconn.PgError
		if !errors.As(err, &violation) || violation.Code != "23514" || violation.ConstraintName != constraint {
			t.Fatalf("storing display name %q = %v, want SQLSTATE 23514 from %s", name, err, constraint)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_declarations SET display_name = 'Fine' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
}

// The Go rule is the full one: it refuses what the database CHECK cannot
// express and never trims.
func TestValidDeclarationDisplayNameRule(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"Front desk Macs": true, "a": true, "Büro – Ünï": true, "inner  double  space": true, "hyphen\u2010ated": true, "hair\u200aspace": true,
		"": false, " ": false, "\u00a0": false, " leading": false, "trailing ": false, "\ttab-led": false, "nbsp\u00a0": false,
		"nul\x00": false, "esc\x1b": false, "del\x7f": false, "c1\u0085": false, "c1\u0080": false, "c1\u009f": false,
		"two\u2028parts": false, "\u2028lead": false, "trail\u2029": false, "para\u2029graph": false,
		"ltr\u200emark": false, "\u200flead": false, "alm\u061cmark": false, "trail\u061c": false,
		"zero\u200bwidth": false, "zero\u200cwidth": false, "zero\u200dwidth": false, "word\u2060joiner": false, "\u200blead": false, "trail\u2060": false,
		"\ufeffbom": false, "mid\ufeffbom": false, "trail\ufeff": false,
		"\u202aembed": false, "over\u202eride": false, "iso\u2066late": false, "pop\u2069": false, "bad\xff": false,
	} {
		if got := ValidDeclarationDisplayName(name, 1024); got != want {
			t.Errorf("ValidDeclarationDisplayName(%q) = %v, want %v", name, got, want)
		}
	}
	if ValidDeclarationDisplayName("abcd", 3) || !ValidDeclarationDisplayName("abc", 3) {
		t.Error("byte limit not applied inclusively")
	}
}

func TestOperatorRestoreCreatesExactCopyAfterImpact(t *testing.T) {
	fixture := newOperatorFixture(t, true)
	service := newOperatorFixtureService(fixture)
	ctx := t.Context()
	request := OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.restore", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}}
	first, err := service.Save(ctx, fixture.session, request, "restore-original-save")
	if err != nil {
		t.Fatal(err)
	}
	id := savedDeclarationID(t, first)
	request.DeclarationID = id
	request.Payload = []byte(`{"StandardConfigurations":["other"]}`)
	request.EnrolmentIDs = nil
	if _, err = service.Save(ctx, fixture.session, request, "restore-revision-save"); err != nil {
		t.Fatal(err)
	}
	revisions := func() []builderread.Revision {
		return readBuilder(t, fixture, func(ctx context.Context, tx pgx.Tx) (builderread.Revisions, error) {
			return builderread.ReadRevisions(ctx, tx, id)
		}).Revisions
	}
	rows := revisions()
	restore := OperatorSaveRequest{DeclarationID: id, Restore: &RevisionRestore{Source: rows[1].ID, Current: rows[0].ID, Targets: []string{fixture.enrolmentB.String()}}}
	if _, err = service.Save(ctx, fixture.session, restore, "restore-wrong-target"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("wrong targets: %v", err)
	}
	restore.Restore.Targets = []string{fixture.enrolmentA.String()}
	if _, err = service.Save(ctx, fixture.session, restore, "restore-history-copy"); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Save(ctx, fixture.session, restore, "restore-history-copy"); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if _, err = service.Save(ctx, fixture.session, restore, "restore-stale-target"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	history := revisions()
	if len(history) != 3 || !history[0].Current || history[0].ID == rows[1].ID {
		t.Fatalf("history %+v", history)
	}
	var copied bool
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT a.payload=b.payload AND a.restored_from=b.id FROM mdm_declaration_revisions a,mdm_declaration_revisions b WHERE a.id=$1 AND b.id=$2`, history[0].ID, rows[1].ID).Scan(&copied); err != nil || !copied {
		t.Fatalf("exact copy: %t %v", copied, err)
	}
}

func TestOperatorRestoresUnassignedDeclarationWithoutDelivery(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	service := newOperatorFixtureService(fixture)
	ctx, pool := t.Context(), fixture.harness.ApplicationPool()
	request := OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple",
		Identifier: "com.example.restore.unassigned", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String()}}
	first, err := service.Save(ctx, fixture.session, request, "restore-unassigned-original")
	if err != nil {
		t.Fatal(err)
	}
	request.DeclarationID = savedDeclarationID(t, first)
	request.Payload = []byte(`{"StandardConfigurations":["active"]}`)
	request.EnrolmentIDs = nil
	if _, err := service.Save(ctx, fixture.session, request, "restore-unassigned-newer"); err != nil {
		t.Fatal(err)
	}
	revisions := func() []builderread.Revision {
		return readBuilder(t, fixture, func(ctx context.Context, tx pgx.Tx) (builderread.Revisions, error) {
			return builderread.ReadRevisions(ctx, tx, request.DeclarationID)
		}).Revisions
	}
	rows := revisions()
	restore := OperatorSaveRequest{DeclarationID: request.DeclarationID,
		Restore: &RevisionRestore{Source: rows[1].ID, Current: rows[0].ID, Targets: []string{}}}
	if _, err := service.Save(ctx, fixture.session, restore, "restore-empty-impact-went-stale"); !errors.Is(err, ErrOperatorConflict) {
		t.Errorf("empty impact on an assigned declaration: %v, want conflict", err)
	}
	if _, err := service.Unassign(ctx, fixture.session, request.DeclarationID, fixture.enrolmentA.String(), "restore-unassigned-remove"); err != nil {
		t.Fatal(err)
	}
	type delivery struct {
		manifest, token    string
		generation, queued int
	}
	readDelivery := func() delivery {
		t.Helper()
		var state delivery
		err := pool.QueryRow(ctx, `SELECT manifest::text,declarations_token,manifest_generation,
			(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1)
			FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, fixture.enrolmentA).Scan(&state.manifest, &state.token, &state.generation, &state.queued)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := readDelivery()
	for i := 0; i < 2; i++ {
		if _, err := service.Save(ctx, fixture.session, restore, "restore-unassigned-copy"); err != nil {
			t.Fatalf("unassigned restore: %v", err)
		}
	}
	history := revisions()
	if len(history) != 3 || !history[0].Current || history[0].ID == rows[1].ID {
		t.Fatalf("expected one new current immutable revision, found %d revisions", len(history))
	}
	var copied bool
	err = pool.QueryRow(ctx, `SELECT copied.payload=original.payload AND copied.restored_from=original.id
		AND NOT EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE declaration_id=copied.declaration_id)
		FROM mdm_declaration_revisions copied JOIN mdm_declaration_revisions original ON original.id=$2 WHERE copied.id=$1`,
		history[0].ID, rows[1].ID).Scan(&copied)
	if err != nil || !copied || readDelivery() != before {
		t.Fatalf("expected exact unassigned copy and unchanged device delivery: copy=%t %v", copied, err)
	}
}
