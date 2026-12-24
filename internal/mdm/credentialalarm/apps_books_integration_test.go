package credentialalarm_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

const appsBooksTokenMarker = "SYNTHETIC-APPS-BOOKS-TOKEN" // #nosec G101 -- synthetic leak sentinel, not a credential.

// appsBooksEnvelope replaces only the instance key: the alarm must never open
// a record, so opening is counted.
type appsBooksEnvelope struct{ opened int }

func (*appsBooksEnvelope) seal(raw []byte) ([]byte, error) {
	out := bytes.Clone(raw)
	for i := range out {
		out[i] ^= 0x5a
	}
	return out, nil
}

func (e *appsBooksEnvelope) SealMDMAppsBooksToken(_ context.Context, _ string, raw []byte, _ int) ([]byte, error) {
	return e.seal(raw)
}

func (e *appsBooksEnvelope) OpenMDMAppsBooksToken(_ context.Context, _ string, raw []byte, _ int) ([]byte, error) {
	e.opened++
	return e.seal(raw)
}

func (e *appsBooksEnvelope) SealMDMAppsBooksWebhook(_ context.Context, _ string, raw []byte, _ int) ([]byte, error) {
	return e.seal(raw)
}

func (e *appsBooksEnvelope) OpenMDMAppsBooksWebhook(_ context.Context, _ string, raw []byte, _ int) ([]byte, error) {
	return e.seal(raw)
}

// appsBooksApple is Apple's Apps and Books service for any number of
// locations, each found by its exact token. Asset reads are refused, so
// registration leaves the catalogue refresh pending.
type appsBooksApple struct {
	t             *testing.T
	serviceConfig []byte
	locations     map[string]*appsBooksLocation
}

type appsBooksLocation struct {
	uid    string
	expiry time.Time
	claim  *appsbooks.MdmInfo
}

func (a *appsBooksApple) RoundTrip(request *http.Request) (*http.Response, error) {
	respond := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body))}, nil
	}
	if request.URL.Path == "/mdm/v2/service/config" {
		return respond(http.StatusOK, a.serviceConfig)
	}
	location := a.locations[strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")]
	if location == nil || request.URL.Path != "/mdm/v2/client/config" {
		return respond(http.StatusTooManyRequests, []byte("{}"))
	}
	if request.Method == http.MethodPost {
		var body struct {
			MdmInfo *appsbooks.MdmInfo `json:"mdmInfo"`
		}
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			a.t.Errorf("claim body: %v", err)
		}
		location.claim = body.MdmInfo
	}
	raw, err := json.Marshal(map[string]any{"uId": location.uid, "locationName": location.uid, "mdmInfo": location.claim, "tokenExpirationDate": location.expiry.Format(time.RFC3339)})
	if err != nil {
		return nil, err
	}
	return respond(http.StatusOK, raw)
}

// Every Apps and Books location token alarms on the shared schedule from its
// active custody record, written here by the production registration and
// activation paths. Each (expiry, window) notifies once; the console shows the
// earliest current expiry across locations; a replaced token and a quarantined
// location stop alarming; and the alarm opens no custody record.
func TestReportAppsBooksTokenExpiryFollowsActiveCustody(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	h := startAlarmHarness(ctx, t)
	pool := h.ApplicationPool()
	service, err := notification.NewService(pool, unusedCipher{})
	if err != nil {
		t.Fatal(err)
	}
	reads, err := credentialalarm.NewReadService(pool)
	if err != nil {
		t.Fatal(err)
	}
	session := ownerSession(ctx, t, pool)
	var instance uuid.UUID
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT instance_id,clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance, &now); err != nil {
		t.Fatal(err)
	}
	now = now.UTC().Truncate(time.Second)
	serviceConfig, err := os.ReadFile("../appsbooks/testdata/service-config.json")
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	envelope := &appsBooksEnvelope{}
	apple := &appsBooksApple{t: t, serviceConfig: serviceConfig, locations: map[string]*appsBooksLocation{}}
	var replacement time.Time
	config := appsbooks.CustodyConfig{Enabled: true, Pool: pool, InstanceID: instance, Envelope: envelope, Verify: func(_ context.Context, _ []byte, unit appsbooks.Unit) (appsbooks.VerifiedLibrary, error) {
		return appsbooks.VerifiedLibrary{LibraryUID: unit.UID, MdmInfo: unit.MdmInfo, ExpiresAt: replacement}, nil
	}}
	setup, err := appsbooks.NewOwnerSetup(config, apple, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := appsbooks.NewCustody(config)
	if err != nil {
		t.Fatal(err)
	}
	// register runs the production registration: the active record expires at
	// the earlier of the token's own date and the date Apple reports.
	register := func(uid string, token, provider time.Time) uuid.UUID {
		t.Helper()
		encoded := base64.StdEncoding.EncodeToString([]byte(`{"token":"` + appsBooksTokenMarker + uid + `","expDate":"` + token.Format(time.RFC3339) + `"}`))
		apple.locations[encoded] = &appsBooksLocation{uid: uid, expiry: provider}
		receipt, err := setup.Register(ctx, session, appsbooks.RegistrationInput{ContentToken: []byte(encoded)})
		if err != nil {
			t.Fatalf("register %s: %v", uid, err)
		}
		return uuid.MustParse(receipt.UnitID)
	}
	tick := func(want bool) {
		t.Helper()
		opened := envelope.opened
		recorded, err := credentialalarm.ReportAppsBooksTokenExpiry(ctx, pool, service)
		if err != nil || recorded != want {
			t.Fatalf("report = (%v, %v), want (%v, nil)", recorded, err, want)
		}
		if envelope.opened != opened {
			t.Fatal("the alarm opened a custody record")
		}
	}
	shows := func(window credentialalarm.Window, expiry time.Time) {
		t.Helper()
		read, err := reads.Active(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		if window == "" {
			if len(read.Alarms) != 0 {
				t.Fatalf("alarms %+v, want none", read.Alarms)
			}
			return
		}
		if len(read.Alarms) != 1 {
			t.Fatalf("alarms %+v, want exactly one", read.Alarms)
		}
		if got := read.Alarms[0]; got.Kind != credentialalarm.KindAppsBooksToken || got.Window != window || !got.ExpiresAt.Equal(expiry) {
			t.Fatalf("alarm %+v, want %s at %s", got, window, expiry)
		}
	}
	day := 24 * time.Hour

	tick(false) // no location registered
	register("library-year", now.Add(365*day), now.Add(365*day))
	tick(false)
	shows("", time.Time{})

	for _, step := range []struct {
		uid    string
		left   time.Duration
		window credentialalarm.Window
	}{
		{"library-60", 45 * day, credentialalarm.Window60},
		{"library-30", 20 * day, credentialalarm.Window30},
		{"library-14", 10 * day, credentialalarm.Window14},
	} {
		register(step.uid, now.Add(step.left), now.Add(365*day))
		tick(true)
		tick(false)
		shows(step.window, now.Add(step.left))
	}
	// Apple's earlier date, not the token's own, is the custody expiry here.
	nearest := now.Add(3 * day)
	nearestUnit := register("library-7", now.Add(300*day), nearest)
	tick(true)
	tick(false)
	shows(credentialalarm.Window7, nearest)

	// A later claim for a token with more time left never hides the nearest.
	register("library-50", now.Add(50*day), now.Add(50*day))
	tick(true)
	shows(credentialalarm.Window7, nearest)

	// Replacing the nearest token activates a new record: its alarm clears and
	// the next location shows. The replacement itself is outside the schedule.
	replacement = now.Add(364 * day)
	candidate, err := custody.StageImport(ctx, session, nearestUnit, 1, []byte(appsBooksTokenMarker), replacement)
	if err != nil {
		t.Fatal(err)
	}
	tick(false) // a staged candidate is not the active record
	shows(credentialalarm.Window7, nearest)
	if _, err := custody.VerifyAndActivate(ctx, session, candidate); err != nil {
		t.Fatal(err)
	}
	tick(false)
	shows(credentialalarm.Window14, now.Add(10*day))

	// Records are immutable, so only the migration owner can move one past its
	// expiry.
	lapse := func(where string, expiry time.Time) {
		t.Helper()
		for _, statement := range []string{
			`ALTER TABLE mdm_apps_books_custody_records DISABLE TRIGGER mdm_apps_books_custody_records_immutable`,
			`UPDATE mdm_apps_books_custody_records r SET expires_at='` + expiry.Format(time.RFC3339) + `' FROM mdm_apps_books_custody_heads h WHERE h.unit_id=r.unit_id AND r.kind='runtime-token' AND ` + where,
			`ALTER TABLE mdm_apps_books_custody_records ENABLE TRIGGER mdm_apps_books_custody_records_immutable`,
		} {
			if _, err := h.MigrationPool().Exec(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The superseded record expiring is not an alarm: the active one has a year.
	lapse(`h.credential_version<>r.id AND r.library_uid='library-7'`, now.Add(-2*time.Hour))
	tick(false)
	shows(credentialalarm.Window14, now.Add(10*day))

	// The active record reaches the expired window.
	lapsed := now.Add(-time.Hour)
	lapse(`h.credential_version=r.id AND r.library_uid='library-14'`, lapsed)
	tick(true)
	tick(false)
	shows(credentialalarm.WindowExpired, lapsed)

	// A quarantined location has no active credential: it neither shows nor
	// alarms again, even for a window it has not claimed yet.
	var lapsedUnit uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM mdm_apps_books_units WHERE library_uid='library-14'`).Scan(&lapsedUnit); err != nil {
		t.Fatal(err)
	}
	if err := custody.Quarantine(ctx, session, lapsedUnit, 1); err != nil {
		t.Fatal(err)
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_credential_expiry_alarms WHERE credential_kind='apps-and-books-token' AND alarm_window='expired'`); got != 1 {
		t.Fatalf("expired claims %d, want 1", got)
	}
	tick(false)
	shows(credentialalarm.Window30, now.Add(20*day))
	untouched := register("library-quarantined", now.Add(5*day), now.Add(5*day))
	if err := custody.Quarantine(ctx, session, untouched, 1); err != nil {
		t.Fatal(err)
	}
	tick(false)
	shows(credentialalarm.Window30, now.Add(20*day))

	for query, want := range map[string]int{
		`SELECT count(*) FROM notification_deliveries d JOIN mdm_credential_expiry_alarms a ON a.id=d.event_record_id WHERE a.credential_kind='apps-and-books-token'`: 6,
		`SELECT count(*) FROM mdm_credential_expiry_alarms`: 6,
	} {
		if got := count(ctx, t, pool, query); got != want {
			t.Fatalf("%s = %d, want %d", query, got, want)
		}
	}
	var stored string
	if err := pool.QueryRow(ctx, `SELECT concat_ws(' ',(SELECT string_agg(row_to_json(a)::text,' ') FROM mdm_credential_expiry_alarms a),(SELECT string_agg(row_to_json(d)::text,' ') FROM notification_deliveries d),(SELECT string_agg(row_to_json(o)::text,' ') FROM outbox_events o))`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{appsBooksTokenMarker, base64.StdEncoding.EncodeToString([]byte(`{"token":"` + appsBooksTokenMarker)), "library-7"} {
		if strings.Contains(stored, secret) {
			t.Fatal("custody content reached the alarm rows or notifications")
		}
	}
}

type failingPublisher struct{ err error }

func (p failingPublisher) PublishInTx(context.Context, pgx.Tx, notification.EventType, string) error {
	return p.err
}

// A claim and its notification commit together: a failed publish records no
// claim, so the next tick alarms.
func TestReportAppsBooksTokenExpiryRollsBackAFailedPublish(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	h := startAlarmHarness(ctx, t)
	pool := h.ApplicationPool()
	service, err := notification.NewService(pool, unusedCipher{})
	if err != nil {
		t.Fatal(err)
	}
	session := ownerSession(ctx, t, pool)
	var instance uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Add(6 * 24 * time.Hour).Truncate(time.Second)
	unit := appsbooks.Unit{ID: uuid.NewString(), UID: "library", MdmInfo: appsbooks.MdmInfo{ID: instance.String(), Name: "BrewMDM", Metadata: "library"}}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := appsbooks.RegisterUnitTx(ctx, tx, unit); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	custody, err := appsbooks.NewCustody(appsbooks.CustodyConfig{Enabled: true, Pool: pool, InstanceID: instance, Envelope: &appsBooksEnvelope{}, Verify: func(_ context.Context, _ []byte, u appsbooks.Unit) (appsbooks.VerifiedLibrary, error) {
		return appsbooks.VerifiedLibrary{LibraryUID: u.UID, MdmInfo: u.MdmInfo, ExpiresAt: expiry}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := custody.StageImport(ctx, session, uuid.MustParse(unit.ID), 0, []byte(appsBooksTokenMarker), expiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := custody.VerifyAndActivate(ctx, session, candidate); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("publish refused")
	if recorded, err := credentialalarm.ReportAppsBooksTokenExpiry(ctx, pool, failingPublisher{refused}); recorded || !errors.Is(err, refused) {
		t.Fatalf("report = (%v, %v), want the publish failure", recorded, err)
	}
	if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_credential_expiry_alarms`); got != 0 {
		t.Fatalf("claims %d after a failed publish, want 0", got)
	}
	if recorded, err := credentialalarm.ReportAppsBooksTokenExpiry(ctx, pool, service); !recorded || err != nil {
		t.Fatalf("report = (%v, %v), want the alarm on the next tick", recorded, err)
	}
}
