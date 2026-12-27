package thirdpartypatcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	token, csrf := sha256.Sum256([]byte("token-"+sessionID.String())), sha256.Sum256([]byte("csrf-"+sessionID.String()))
	for _, statement := range []struct {
		sql       string
		arguments []any
	}{
		{`WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, []any{userID, role}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp() - interval '2 hours',clock_timestamp() - interval '2 hours',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`, []any{sessionID, userID, token[:], csrf[:]}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.arguments...); err != nil {
			t.Fatalf("seed %s session: %v", role, err)
		}
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func integrationService(t *testing.T) (*testdb.Harness, *Service) {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	service, err := NewService(harness.ApplicationPool(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return harness, service
}

func published(ctx context.Context, t *testing.T, harness *testdb.Harness, service *Service) Published {
	t.Helper()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	current, err := service.Published(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	return current
}

// publish publishes a revision bound to the preview this server shows of it.
func publish(ctx context.Context, service *Service, session auth.Session, revision, expected int64) (Publication, error) {
	var previewed ProfileDigests
	if read, err := service.Revision(ctx, session, revision); err == nil && read.Preview.Rendered != nil {
		previewed = read.Preview.Rendered.Digests()
	}
	return service.Publish(ctx, session, revision, expected, previewed)
}

func TestAnAuthorisedUserSavesReopensAndPublishesAndARestrictedSessionCannotPublish(t *testing.T) {
	harness, service := integrationService(t)
	ctx := t.Context()
	owner, operator, auditor := seedSession(ctx, t, harness, "owner"), seedSession(ctx, t, harness, "operator"), seedSession(ctx, t, harness, "auditor")
	release, _ := service.catalogue.Release(DefaultRelease)

	view, err := service.View(ctx, auditor)
	if err != nil || view.SaveAvailable || view.PublicationAvailable || len(view.Revisions) != 0 || len(view.Publications) != 0 {
		t.Fatalf("auditor view = %+v %v", view, err)
	}
	if view, err = service.View(ctx, operator); err != nil || !view.SaveAvailable || view.PublicationAvailable {
		t.Fatalf("operator may save %v, publish %v, %v", view.SaveAvailable, view.PublicationAvailable, err)
	}
	if _, err := service.Save(ctx, auditor, DefaultRelease, usable(release), 0); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor save = %v", err)
	}
	// An Operator drafts; publishing is refused, and nothing is published.
	first, err := service.Save(ctx, operator, DefaultRelease, usable(release), 0)
	if err != nil || first.Revision != 1 {
		t.Fatalf("operator save = %+v %v", first, err)
	}
	for name, session := range map[string]auth.Session{"operator": operator, "auditor": auditor} {
		if _, err := publish(ctx, service, session, 1, 0); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s publish = %v", name, err)
		}
	}
	recovery, agent := owner, owner
	recovery.Scope = authz.SessionScope("recovery")
	agent.AgentGrant = &auth.AgentGrant{}
	for name, session := range map[string]auth.Session{"recovery": recovery, "agent": agent} {
		if _, err := publish(ctx, service, session, 1, 0); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s publish = %v", name, err)
		}
		if _, err := service.Save(ctx, session, DefaultRelease, usable(release), 1); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s save = %v", name, err)
		}
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT 1 FROM third_party_patcher_profile_publications`).Scan(new(int)); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("a refused publication was stored: %v", err)
	}

	// Reopened as it was saved, and previewed the same way.
	reopened, err := service.Revision(ctx, auditor, 1)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(first.Preview)
	after, _ := json.Marshal(reopened.Preview)
	if !bytes.Equal(before, after) || reopened.SavedBy != operator.UserID {
		t.Fatalf("reopened = %s, saved %s", after, before)
	}
	if _, err := service.Revision(ctx, owner, 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing revision = %v", err)
	}
	// A stale save is refused.
	if _, err := service.Save(ctx, owner, DefaultRelease, usable(release), 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale save = %v", err)
	}

	publication, err := publish(ctx, service, owner, 1, 0)
	if err != nil || publication.Publication != 1 || publication.Revision != 1 || publication.PublishedBy != owner.UserID || publication.AccessSHA256 != "" || publication.NotificationsSHA256 == "" {
		t.Fatalf("publication = %+v %v", publication, err)
	}
	current := published(ctx, t, harness, service)
	digest := sha256.Sum256(current.Preferences)
	if hex.EncodeToString(digest[:]) != publication.PreferencesSHA256 || publication.PreferencesSHA256 != first.Preview.Rendered.Profiles[0].SHA256 || current.Access != nil {
		t.Fatal("the published bytes are not the previewed ones")
	}
	// A stale publication and publishing the current revision again are refused.
	for _, expected := range []int64{0, 1} {
		if _, err := publish(ctx, service, owner, 1, expected); !errors.Is(err, ErrConflict) {
			t.Fatalf("publish expecting %d = %v", expected, err)
		}
	}
	// Two revisions can be compared, and the older one published again.
	changed := usable(release)
	changed.Values["DeadlineDaysHard"] = int64(21)
	if _, err := service.Save(ctx, owner, DefaultRelease, changed, 1); err != nil {
		t.Fatal(err)
	}
	second, err := service.Revision(ctx, owner, 2)
	if err != nil || second.Preview.Settings.Values["DeadlineDaysHard"] != int64(21) || first.Preview.Settings.Values["DeadlineDaysHard"] != int64(10) {
		t.Fatalf("second = %+v %v", second, err)
	}
	if publication, err = publish(ctx, service, owner, 2, 1); err != nil || publication.Publication != 2 {
		t.Fatalf("second publication = %+v %v", publication, err)
	}
	if publication, err = publish(ctx, service, owner, 1, 2); err != nil || publication.PreferencesSHA256 != first.Preview.Rendered.Profiles[0].SHA256 {
		t.Fatalf("restored publication = %+v %v", publication, err)
	}
	if view, err = service.View(ctx, owner); err != nil || len(view.Revisions) != 2 || len(view.Publications) != 3 || view.Publications[0].Revision != 1 || !view.PublicationAvailable {
		t.Fatalf("view = %+v %v", view, err)
	}
	// The application role can rewrite neither history.
	for _, statement := range []string{`UPDATE third_party_patcher_profile_publications SET revision = 2`, `DELETE FROM third_party_patcher_profile_publications`, `UPDATE third_party_patcher_profile_revisions SET settings = '{}'`, `DELETE FROM third_party_patcher_profile_revisions`} {
		_, err := harness.ApplicationPool().Exec(ctx, statement)
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Code != "42501" {
			t.Errorf("%s = %v, want permission denied", statement, err)
		}
	}
}

func TestEditorPublicationMustMatchTheSavedRelease(t *testing.T) {
	harness, service := integrationService(t)
	ctx := t.Context()
	owner := seedSession(ctx, t, harness, "owner")
	release, _ := service.catalogue.Release(DefaultRelease)
	if _, err := service.Save(ctx, owner, DefaultRelease, usable(release), 0); err != nil {
		t.Fatal(err)
	}
	first, err := publish(ctx, service, owner, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	before := published(ctx, t, harness, service)
	if _, err := service.Save(ctx, owner, DefaultRelease, usable(release), 1); err != nil {
		t.Fatal(err)
	}

	// The foreign key checks the revision number alone. A publication for a
	// different release occupies its number but is not of this saved profile.
	_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO third_party_patcher_profile_publications
		(publication, revision, catalogue_release, preferences_profile, published_by_user_id, published_by_session_id, published_at)
		VALUES (2, 2, '0.0', 'other', $1, $2, clock_timestamp())`, owner.UserID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.View(ctx, owner)
	if err != nil || !slices.Equal(view.Publications, []Publication{first}) {
		t.Errorf("editor publication history = %+v, %v; want only publication 1", view.Publications, err)
	}
	if got := published(ctx, t, harness, service); got.Publication != before.Publication || !bytes.Equal(got.Preferences, before.Preferences) {
		t.Errorf("current publication = %d, want unchanged publication 1", got.Publication.Publication)
	}
	if _, err := publish(ctx, service, owner, 1, 2); !errors.Is(err, ErrConflict) {
		t.Fatalf("publish using mismatched head = %v, want conflict", err)
	}
	if next, err := publish(ctx, service, owner, 2, 1); err != nil || next.Publication != 3 || next.Revision != 2 {
		t.Fatalf("publish after mismatched row = %+v, %v; want publication 3 of revision 2", next, err)
	}
}

// The organisation's own contact prefills the profile; a value a control does
// not accept, or an unreadable organisation, leaves it empty.
func TestThePresetTakesTheOrganisationsSupportContact(t *testing.T) {
	harness, service := integrationService(t)
	ctx := t.Context()
	owner := seedSession(ctx, t, harness, "owner")
	organisation, failure := runtimesettings.Organisation{DisplayName: "Organisation", HelpDeskName: "Help desk", SupportEmail: "help@example.test", SupportLink: "ftp://example.test"}, error(nil)
	service.organisation = func(context.Context) (runtimesettings.Organisation, error) { return organisation, failure }
	view, err := service.View(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	release := view.Releases[0]
	preset := func(key string) any {
		return release.Controls[slices.IndexFunc(release.Controls, func(control Control) bool { return control.Key == key })].Preset
	}
	if release.Preset.Values["SupportTeamName"] != "Help desk" || release.Preset.Values["SupportTeamEmail"] != "help@example.test" || preset("CompanyName") != "Organisation" || release.Preset.Values["SupportTeamWebsite"] != "" {
		t.Fatalf("preset = %v", release.Preset.Values)
	}
	// The shared presets are untouched.
	if controlByKey["SupportTeamName"].Preset != "" {
		t.Fatal("one view changed the preset of every later one")
	}
	failure = errors.New("unavailable")
	if view, err = service.View(ctx, owner); err != nil || view.Releases[0].Preset.Values["SupportTeamName"] != "" {
		t.Fatalf("preset with no readable organisation = %v %v", view.Releases[0].Preset.Values, err)
	}
}

// An upgrade that loses a preference is refused with the preference named. The
// profile already published stays current, byte for byte.
func TestAnUnsupportedPreferenceOnUpgradeKeepsTheLastPublication(t *testing.T) {
	harness, service := integrationService(t)
	ctx := t.Context()
	owner := seedSession(ctx, t, harness, "owner")
	release, _ := service.catalogue.Release(DefaultRelease)
	if _, err := service.Save(ctx, owner, DefaultRelease, usable(release), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := publish(ctx, service, owner, 1, 0); err != nil {
		t.Fatal(err)
	}
	before := published(ctx, t, harness, service)

	// The next release no longer reads one preference the profile sets, and adds
	// one nobody has reviewed.
	next := *release
	next.Tag = "1.6.0"
	next.Keys = slices.DeleteFunc(slices.Clone(release.Keys), func(key Key) bool { return key.Name == "QuietApplyNotifications" })
	next.Keys = append(next.Keys, Key{Name: "ZNewPreference", Type: "boolean", SourceDefault: "false"})
	upgraded := &Service{pool: service.pool, limits: service.limits, catalogue: &Catalogue{releases: []*Release{&next, release}}}
	saved, err := upgraded.Revision(ctx, owner, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = upgraded.Save(ctx, owner, next.Tag, *saved.Preview.Settings, 1)
	var refused *IssuesError
	if !errors.As(err, &refused) || len(refused.Issues) != 1 || refused.Issues[0].Code != "unsupported-preference" || refused.Issues[0].Field != "QuietApplyNotifications" {
		t.Fatalf("upgrade = %v %+v", err, refused)
	}
	if view, err := upgraded.View(ctx, owner); err != nil || len(view.Revisions) != 1 || len(view.Publications) != 1 {
		t.Fatalf("view after a refused upgrade = %+v %v", view, err)
	}
	if after := published(ctx, t, harness, upgraded); !bytes.Equal(after.Preferences, before.Preferences) || after.Publication != before.Publication {
		t.Fatal("a refused upgrade changed the published profile")
	}

	// Without the preference it saves. The unreviewed addition is not written.
	settings := *saved.Preview.Settings
	delete(settings.Values, "QuietApplyNotifications")
	moved, err := upgraded.Save(ctx, owner, next.Tag, settings, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, property := range moved.Preview.Rendered.Profiles[0].Properties {
		if property.Key == "QuietApplyNotifications" || property.Key == "ZNewPreference" {
			t.Errorf("the upgraded profile writes %s", property.Key)
		}
	}

	// A server that drops the release cannot publish its revisions, and what was
	// published still stands.
	if _, err := service.Save(ctx, owner, DefaultRelease, usable(release), 2); err != nil {
		t.Fatal(err)
	}
	dropped := &Service{pool: service.pool, limits: service.limits, catalogue: &Catalogue{releases: []*Release{&next}}}
	refused = nil
	if _, err := publish(ctx, dropped, owner, 3, 1); !errors.As(err, &refused) || refused.Issues[0].Code != "unsupported-release" {
		t.Fatalf("publish of a dropped release = %v", err)
	}
	if after := published(ctx, t, harness, dropped); !bytes.Equal(after.Preferences, before.Preferences) {
		t.Fatal("a dropped release changed the published profile")
	}
	if gone, err := dropped.Revision(ctx, owner, 1); err != nil || gone.Preview.Rendered != nil || gone.Preview.Issues[0].Code != "unsupported-release" || gone.Preview.Settings == nil {
		t.Fatalf("a revision of a dropped release = %+v %v", gone, err)
	}
}

// A configuration the release cannot honour is saved as a draft with the reason
// and refused at publication, and the last publication stands.
func TestAnIncompatibleRevisionIsExplainedAndNeverPublished(t *testing.T) {
	harness, service := integrationService(t)
	ctx := t.Context()
	owner := seedSession(ctx, t, harness, "owner")
	release, _ := service.catalogue.Release(DefaultRelease)
	if _, err := service.Save(ctx, owner, DefaultRelease, usable(release), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := publish(ctx, service, owner, 1, 0); err != nil {
		t.Fatal(err)
	}
	before := published(ctx, t, harness, service)
	unsafe := usable(release)
	unsafe.Values["BlockingProcessAction"] = "kill"
	draft, err := service.Save(ctx, owner, DefaultRelease, unsafe, 1)
	if err != nil || !slices.Contains(codes(draft.Preview.Issues, SeverityBlocking), "open-work-not-preserved:BlockingProcessAction") {
		t.Fatalf("draft = %+v %v", draft.Preview.Issues, err)
	}
	var refused *IssuesError
	if _, err := publish(ctx, service, owner, 2, 1); !errors.As(err, &refused) {
		t.Fatalf("publish = %v", err)
	}
	if after := published(ctx, t, harness, service); !bytes.Equal(after.Preferences, before.Preferences) {
		t.Fatal("a refused publication changed the published profile")
	}
}

// A save and a publication take the routine session check, the one every other
// profile write takes: a live session of a role that holds the capability, signed
// in by an identity that is still active (#1668). The page offers each write
// exactly when the check would pass.
func TestEveryWriteTakesTheRoutineSessionCheck(t *testing.T) {
	harness, service := integrationService(t)
	ctx := t.Context()
	release, _ := service.catalogue.Release(DefaultRelease)
	exec := func(query string, arguments ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, query, arguments...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}

	owner, operator := seedSession(ctx, t, harness, "owner"), seedSession(ctx, t, harness, "operator")
	ended, unidentified := seedSession(ctx, t, harness, "owner"), seedSession(ctx, t, harness, "owner")
	exec(`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = $1`, ended.UserID)
	exec(`UPDATE sessions SET oidc_identity_id = NULL WHERE id = $1`, unidentified.ID)

	for _, tc := range []struct {
		name                string
		session             auth.Session
		read, save, publish bool
	}{
		{"Owner", owner, true, true, true},
		{"Operator", operator, true, true, false},
		{"Owner of an ended identity", ended, false, false, false},
		{"Owner session without an identity", unidentified, false, false, false},
	} {
		ctx := auth.WithStepUpSignal(ctx)
		view, err := service.View(ctx, tc.session)
		if tc.read != (err == nil) || err != nil && !errors.Is(err, ErrForbidden) || view.SaveAvailable != tc.save || view.PublicationAvailable != tc.publish {
			t.Errorf("%s: view offers save %v and publish %v, %v", tc.name, view.SaveAvailable, view.PublicationAvailable, err)
		}
		// Authority is decided before anything else, so an admitted write with a
		// stale expectation is a conflict and a refused one is forbidden.
		_, saveErr := service.Save(ctx, tc.session, DefaultRelease, usable(release), 999)
		_, publishErr := service.Publish(ctx, tc.session, 1, 999, ProfileDigests{})
		for write, result := range map[string]struct {
			err     error
			allowed bool
		}{"save": {saveErr, tc.save}, "publish": {publishErr, tc.publish}} {
			want := ErrForbidden
			if result.allowed {
				want = ErrConflict
			}
			if !errors.Is(result.err, want) {
				t.Errorf("%s %s = %v, want %v", tc.name, write, result.err, want)
			}
		}
		// The check is the routine one: no proof window, so no prompt.
		if auth.StepUpRequired(ctx) {
			t.Errorf("%s was asked to step up", tc.name)
		}
	}

	// Admitted means stored, against the session that acted.
	if _, err := service.Save(ctx, owner, DefaultRelease, usable(release), 0); err != nil {
		t.Fatal(err)
	}
	publication, err := publish(ctx, service, owner, 1, 0)
	if err != nil || publication.PublishedBy != owner.UserID {
		t.Fatalf("publication = %+v %v", publication, err)
	}
}

// A publication is of the preview that was read. When this server renders the
// revision differently it is refused and nothing is published, and an earlier
// revision published again is this server's rendering, not the earlier bytes.
func TestAPublicationIsBoundToThePreviewThatWasRead(t *testing.T) {
	harness, service := integrationService(t)
	ctx := t.Context()
	owner := seedSession(ctx, t, harness, "owner")
	release, _ := service.catalogue.Release(DefaultRelease)
	saved, err := service.Save(ctx, owner, DefaultRelease, usable(release), 0)
	if err != nil {
		t.Fatal(err)
	}
	read := saved.Preview.Rendered.Digests()
	if read.Preferences == "" || read.Notifications == "" || read.Access != "" {
		t.Fatalf("previewed = %+v", read)
	}
	another := hex.EncodeToString(make([]byte, sha256.Size))
	for name, previewed := range map[string]ProfileDigests{
		"none":                  {},
		"another preferences":   {Preferences: another, Notifications: read.Notifications},
		"another notifications": {Preferences: read.Preferences, Notifications: another},
		"no notifications":      {Preferences: read.Preferences},
		"access granted":        {Preferences: read.Preferences, Notifications: read.Notifications, Access: another},
	} {
		if _, err := service.Publish(ctx, owner, 1, 0, previewed); !errors.Is(err, ErrPreviewChanged) {
			t.Errorf("publish of %s = %v", name, err)
		}
	}

	// A newer server renders the same settings to other bytes.
	changed := *release
	changed.notifier = bytes.ReplaceAll(release.notifier, []byte("com.gilburns.PatcherNotifier"), []byte("com.gilburns.PatcherNotifier.Next"))
	newer := &Service{pool: service.pool, limits: service.limits, catalogue: &Catalogue{releases: []*Release{&changed}}}
	if _, err := newer.Publish(ctx, owner, 1, 0, read); !errors.Is(err, ErrPreviewChanged) {
		t.Fatalf("publish on a newer server of the preview an older one gave = %v", err)
	}
	if view, err := service.View(ctx, owner); err != nil || len(view.Publications) != 0 {
		t.Fatalf("a refused publication was stored: %+v %v", view.Publications, err)
	}

	before, err := service.Publish(ctx, owner, 1, 0, read)
	if err != nil || before.PreferencesSHA256 != read.Preferences || before.NotificationsSHA256 != read.Notifications || before.AccessSHA256 != read.Access {
		t.Fatalf("publication = %+v %v", before, err)
	}
	other := usable(release)
	other.Values["DeadlineDaysHard"] = int64(21)
	if _, err := newer.Save(ctx, owner, DefaultRelease, other, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := publish(ctx, newer, owner, 2, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := newer.Publish(ctx, owner, 1, 2, read); !errors.Is(err, ErrPreviewChanged) {
		t.Fatalf("publish of revision 1 again by its old digests = %v", err)
	}
	after, err := publish(ctx, newer, owner, 1, 2)
	if err != nil || after.PreferencesSHA256 != before.PreferencesSHA256 || after.NotificationsSHA256 == before.NotificationsSHA256 {
		t.Fatalf("revision 1 published again = %+v %v, first %+v", after, err, before)
	}
}
