package report

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// seedOIDCContact persists a report contact the way the sign-in projection
// does: an 'oidc' row bound to the user's verifying identity on the one
// active connection. state is "verified" or "disabled" (retired).
func seedOIDCContact(ctx context.Context, t *testing.T, harness *testdb.Harness, user, id uuid.UUID, state string, nonce, ciphertext, tag []byte) {
	t.Helper()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO oidc_connections (
 issuer, client_id, client_secret_reference, client_secret_version_locator, token_endpoint_auth_method, redirect_uri,
 discovery_document_uri, discovery_document_digest, authorization_endpoint, token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest)
VALUES ('https://idp.example.test', 'console', 'secret://oidc/console', 'version/1', 'client_secret_basic', 'https://control.example.test/cb',
 'https://idp.example.test/.well-known/openid-configuration', $1, 'https://idp.example.test/a', 'https://idp.example.test/t', 'https://idp.example.test/k', false, 1, $1)
ON CONFLICT DO NOTHING`, make([]byte, 32)); err != nil {
		t.Fatalf("seed OIDC connection: %v", err)
	}
	// The startup-bound composition: only a verified OIDC contact is eligible.
	if _, err := pool.Exec(ctx, `UPDATE oidc_connections SET trust_digest=$1 WHERE state='active'`, make([]byte, 32)); err != nil {
		t.Fatalf("bind startup trust: %v", err)
	}
	var identity uuid.UUID
	if err := pool.QueryRow(ctx, `
INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
SELECT id, issuer, 'subject-' || $1::text, $1::uuid FROM oidc_connections
ON CONFLICT (connection_id, user_id) DO UPDATE SET state = oidc_identities.state RETURNING id`, user).Scan(&identity); err != nil {
		t.Fatalf("seed OIDC identity: %v", err)
	}
	blindIndex := sha256.Sum256([]byte("contact-" + id.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id,disabled_at,created_at)
VALUES($1,$2,1,$3,$4,$5,$6,$7,'oidc',$8,CASE WHEN $7='disabled' THEN clock_timestamp() END,clock_timestamp())`, id, user, blindIndex[:], nonce, ciphertext, tag, state, identity); err != nil {
		t.Fatalf("seed OIDC contact: %v", err)
	}
}

// allowRolelessUsers applies, for the subset schema these tests load, the one
// statement of fragment 000000001169 they need: a user may hold no console role.
func allowRolelessUsers(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	if _, err := harness.AdminPool().Exec(ctx, `ALTER TABLE users ALTER COLUMN role DROP NOT NULL`); err != nil {
		t.Fatal(err)
	}
}

func contactUser(ctx context.Context, t *testing.T, harness *testdb.Harness, contact uuid.UUID) uuid.UUID {
	t.Helper()
	var user uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT user_id FROM user_email_identities WHERE id=$1`, contact).Scan(&user); err != nil {
		t.Fatal(err)
	}
	return user
}

func retireContact(ctx context.Context, t *testing.T, harness *testdb.Harness, contact uuid.UUID) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE user_email_identities SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1`, contact); err != nil {
		t.Fatal(err)
	}
}

func scheduleInputFor(limits Limits, contacts ...uuid.UUID) ScheduleInput {
	ids := make([]string, 0, len(contacts))
	for _, contact := range contacts {
		ids = append(ids, contact.String())
	}
	return ScheduleInput{Types: []Type{CompliancePosture}, WindowSeconds: limits.DefaultWindowSeconds, CadenceSeconds: limits.DefaultScheduleCadenceSeconds, RecipientEmailIdentityIDs: ids}
}

// AC4: schedule writes accept only current verified contacts of active users
// who hold a console role.
func TestScheduleWritesAcceptOnlySelectableContacts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	allowRolelessUsers(ctx, t, harness)
	user, session, contact := seedScheduleAuthority(ctx, t, harness)
	limits := scheduleTestLimits()
	service, err := NewScheduleService(harness.ApplicationPool(), limits, fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	pool := harness.ApplicationPool()
	legacy := uuid.New() // a login address row without verified OIDC provenance
	if _, err := pool.Exec(ctx, `INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,created_at) VALUES($1,$2,1,$3,$4,$5,$6,'active',clock_timestamp())`, legacy, user, make([]byte, 32), make([]byte, 12), []byte("x"), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, user.String(), session.String(), "legacy-key", scheduleInputFor(limits, legacy)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a legacy login address was accepted as a recipient: %v", err)
	}
	roleless := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id) VALUES($1)`, roleless); err != nil {
		t.Fatal(err)
	}
	rolelessContact := uuid.New()
	seedOIDCContact(ctx, t, harness, roleless, rolelessContact, "verified", make([]byte, 12), []byte("x"), make([]byte, 16))
	if _, err := service.Create(ctx, user.String(), session.String(), "roleless-key", scheduleInputFor(limits, rolelessContact)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a contact of a user without a console role was accepted: %v", err)
	}
	if _, err := service.Create(ctx, user.String(), session.String(), "good-key", scheduleInputFor(limits, contact)); err != nil {
		t.Fatalf("a verified contact was refused: %v", err)
	}
	retireContact(ctx, t, harness, contact)
	if _, err := service.Create(ctx, user.String(), session.String(), "retired-key", scheduleInputFor(limits, contact)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a retired contact was accepted: %v", err)
	}
}

// AC5: a retired contact shows delivery unavailable, and a later verified
// address is a new contact ID that a schedule uses only after reselection.
func TestScheduleShowsDeliveryUnavailableUntilReselected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	user, session, contact := seedScheduleAuthority(ctx, t, harness)
	limits := scheduleTestLimits()
	service, err := NewScheduleService(harness.ApplicationPool(), limits, fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(ctx, user.String(), session.String(), "create", scheduleInputFor(limits, contact))
	if err != nil || len(created.Recipients) != 1 || created.Recipients[0].Delivery != DeliveryAvailable {
		t.Fatalf("created recipients = %#v, %v", created.Recipients, err)
	}
	retireContact(ctx, t, harness, contact)
	list, err := service.List(ctx, user.String(), session.String(), ScheduleListInput{})
	if err != nil || len(list.Items) != 1 || list.Items[0].Recipients[0].Delivery != DeliveryUnavailable {
		t.Fatalf("list after retirement = %#v, %v", list, err)
	}
	// A later verified address is a new contact ID; the schedule keeps the
	// retired one until the operator selects the replacement.
	replacement := uuid.New()
	seedOIDCContact(ctx, t, harness, user, replacement, "verified", make([]byte, 12), []byte("x"), make([]byte, 16))
	list, _ = service.List(ctx, user.String(), session.String(), ScheduleListInput{})
	if got := list.Items[0].Recipients; len(got) != 1 || got[0].EmailIdentityID != contact.String() || got[0].Delivery != DeliveryUnavailable {
		t.Fatalf("a new contact silently replaced the retired recipient: %#v", got)
	}
	stale := scheduleInputFor(limits, contact)
	stale.ExpectedUpdatedAt = list.Items[0].UpdatedAt.Format("2006-01-02T15:04:05.999999999Z07:00")
	if _, err := service.Update(ctx, user.String(), session.String(), "keep-retired", created.ID, stale); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("an update kept the retired contact: %v", err)
	}
	reselected := scheduleInputFor(limits, replacement)
	reselected.ExpectedUpdatedAt = stale.ExpectedUpdatedAt
	updated, err := service.Update(ctx, user.String(), session.String(), "reselect", created.ID, reselected)
	if err != nil || len(updated.Recipients) != 1 || updated.Recipients[0].EmailIdentityID != replacement.String() || updated.Recipients[0].Delivery != DeliveryAvailable {
		t.Fatalf("explicit reselection = %#v, %v", updated.Recipients, err)
	}
}

// AC5: retirement suppresses a queued digest recipient, and neither a later
// verified match nor regained eligibility revives it. A disabled user and a
// user who lost the last console role (as when the last SCIM group mapping is
// removed or replaced) are suppressed the same way.
func TestDigestDispatchSuppressesIneligibleContacts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		invalidate func(ctx context.Context, t *testing.T, harness *testdb.Harness, contact, user uuid.UUID)
	}{
		{"retired contact", func(ctx context.Context, t *testing.T, h *testdb.Harness, contact, _ uuid.UUID) {
			retireContact(ctx, t, h, contact)
		}},
		{"disabled user", func(ctx context.Context, t *testing.T, h *testdb.Harness, _, user uuid.UUID) {
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE users SET state='disabled' WHERE id=$1`, user); err != nil {
				t.Fatal(err)
			}
		}},
		{"role removed", func(ctx context.Context, t *testing.T, h *testdb.Harness, _, user uuid.UUID) {
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE users SET role=NULL WHERE id=$1`, user); err != nil {
				t.Fatal(err)
			}
		}},
		{"identity disabled", func(ctx context.Context, t *testing.T, h *testdb.Harness, _, user uuid.UUID) {
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state='disabled', disabled_at=clock_timestamp() WHERE user_id=$1`, user); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, harness, manager, contact, delivery := prepareDigestDelivery(t, "verified")
			allowRolelessUsers(ctx, t, harness)
			user := contactUser(ctx, t, harness, contact)
			sender := &recordingDigestSender{}
			dispatcher := newTestDigestDispatcher(t, harness, manager, sender)
			tc.invalidate(ctx, t, harness, contact, user)
			if err := dispatcher.Dispatch(ctx, delivery); err != nil {
				t.Fatalf("Dispatch: %v", err)
			}
			if len(sender.messages) != 0 || digestRecipientState(ctx, t, harness, delivery.ReportDigestID, contact.String()) != "suppressed" {
				t.Fatalf("an ineligible contact was not suppressed: sent %d", len(sender.messages))
			}
			// Restore eligibility, and add a fresh verified contact for the same
			// user: the suppressed recipient is terminal and is never revived.
			pool := harness.ApplicationPool()
			for _, restore := range []string{
				`UPDATE users SET state='active' WHERE id=$1`,
				`UPDATE users SET role='operator' WHERE id=$1`,
				`UPDATE oidc_identities SET state='active', disabled_at=NULL WHERE user_id=$1`,
			} {
				if _, err := pool.Exec(ctx, restore, user); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "retired contact" {
				seedOIDCContact(ctx, t, harness, user, uuid.New(), "verified", make([]byte, 12), []byte("x"), make([]byte, 16))
			}
			if err := dispatcher.Dispatch(ctx, delivery); err != nil {
				t.Fatalf("replay Dispatch: %v", err)
			}
			if len(sender.messages) != 0 || digestRecipientState(ctx, t, harness, delivery.ReportDigestID, contact.String()) != "suppressed" {
				t.Fatal("a suppressed recipient was revived")
			}
		})
	}
}

// A fully suppressed digest completes without sending, so its outcome is shown
// on the schedule and counted: suppression is never silent (#1667).
func TestASuppressedDigestIsCountedAndShownOnItsSchedule(t *testing.T) {
	previous := otel.GetMeterProvider()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		_ = provider.Shutdown(context.Background())
		otel.SetMeterProvider(previous)
	})
	outcomes := func() map[string]int64 {
		t.Helper()
		var collected metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &collected); err != nil {
			t.Fatal(err)
		}
		counts := map[string]int64{}
		for _, scope := range collected.ScopeMetrics {
			for _, instrument := range scope.Metrics {
				if instrument.Name != "brewmdm.report.digest.recipients" {
					continue
				}
				for _, point := range instrument.Data.(metricdata.Sum[int64]).DataPoints {
					if point.Attributes.Len() != 1 {
						t.Fatalf("attributes = %v, want the outcome alone", point.Attributes)
					}
					value, _ := point.Attributes.Value("outcome")
					counts[value.AsString()] += point.Value
				}
			}
		}
		return counts
	}
	ctx, harness, manager, contact, delivery := prepareDigestDelivery(t, "verified")
	pool := harness.ApplicationPool()
	var creator, session uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT s.created_by_user_id, b.id FROM report_schedules s JOIN sessions b ON b.user_id = s.created_by_user_id`).Scan(&creator, &session); err != nil {
		t.Fatal(err)
	}
	limits := scheduleTestLimits()
	if _, err := pool.Exec(ctx, `UPDATE report_schedules SET cadence_seconds=$1, window_seconds=$2`, limits.DefaultScheduleCadenceSeconds, limits.DefaultWindowSeconds); err != nil {
		t.Fatal(err)
	}
	service, err := NewScheduleService(pool, limits, fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	last := func() *ScheduleDigest {
		t.Helper()
		list, err := service.List(ctx, creator.String(), session.String(), ScheduleListInput{})
		if err != nil || len(list.Items) != 1 {
			t.Fatalf("list = %#v, %v", list, err)
		}
		return list.Items[0].LastDigest
	}
	if got := last(); got == nil || got.Pending != 1 || got.Sent+got.Failed+got.Suppressed != 0 {
		t.Fatalf("queued digest = %#v, want one pending recipient", got)
	}
	retireContact(ctx, t, harness, contact)
	sender := &recordingDigestSender{}
	if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil || len(sender.messages) != 0 {
		t.Fatalf("dispatch = %v, sent %d", err, len(sender.messages))
	}
	if got := last(); got == nil || got.Suppressed != 1 || got.Sent+got.Failed+got.Pending != 0 || got.DueAt.IsZero() {
		t.Fatalf("suppressed digest = %#v, want one suppressed recipient", got)
	}
	if got := outcomes(); len(got) != 1 || got["suppressed"] != 1 {
		t.Fatalf("recipient outcomes = %v, want one suppressed", got)
	}

	// A contact retired after its lease is suppressed and counted too, and a
	// delivered one is counted as sent.
	requeue := func(state string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE user_email_identities SET state='verified', disabled_at=NULL WHERE id=$1`, contact); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE report_digest_recipients SET state=$1, attempt_count=0, last_attempt_at=NULL, suppressed_at=NULL`, state); err != nil {
			t.Fatal(err)
		}
	}
	requeue("queued")
	dispatcher := newTestDigestDispatcher(t, harness, manager, sender)
	dispatcher.quota = retiringQuota{t: t, harness: harness, contact: contact}
	if err := dispatcher.Dispatch(ctx, delivery); err != nil || len(sender.messages) != 0 {
		t.Fatalf("dispatch over a contact retired after its lease = %v, sent %d", err, len(sender.messages))
	}
	if got := outcomes(); got["suppressed"] != 2 || len(got) != 1 {
		t.Fatalf("recipient outcomes = %v, want two suppressed", got)
	}
	requeue("queued")
	if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil || len(sender.messages) != 1 {
		t.Fatalf("dispatch to a verified contact = %v, sent %d", err, len(sender.messages))
	}
	if got := outcomes(); got["sent"] != 1 || got["suppressed"] != 2 || len(got) != 2 {
		t.Fatalf("recipient outcomes = %v, want one sent", got)
	}
	if got := last(); got == nil || got.Sent != 1 || got.Suppressed != 0 {
		t.Fatalf("sent digest = %#v", got)
	}
}

// retiringQuota retires the contact between its lease and the send.
type retiringQuota struct {
	t       *testing.T
	harness *testdb.Harness
	contact uuid.UUID
}

func (quota retiringQuota) AdmitEmailSend(ctx context.Context, _ pgx.Tx, _ []byte) error {
	retireContact(ctx, quota.t, quota.harness, quota.contact)
	return nil
}

// AC4: the picker lists only selectable contacts, masked.
func TestRecipientDirectoryListsOnlySelectableMaskedContacts(t *testing.T) {
	t.Parallel()
	ctx, harness, manager, contact, _ := prepareDigestDelivery(t, "verified")
	allowRolelessUsers(ctx, t, harness)
	directory, err := NewRecipientDirectory(harness.ApplicationPool(), manager, 100)
	if err != nil {
		t.Fatal(err)
	}
	list, err := directory.List(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var found *SelectableRecipient
	for index := range list.Items {
		if list.Items[index].EmailIdentityID == contact.String() {
			found = &list.Items[index]
		}
	}
	if found == nil || found.Label != "d***@example.test" {
		t.Fatalf("picker = %#v, want the masked contact", list.Items)
	}
	user := contactUser(ctx, t, harness, contact)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET role=NULL WHERE id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if list, _ = directory.List(ctx, ""); func() bool {
		for _, item := range list.Items {
			if item.EmailIdentityID == contact.String() {
				return true
			}
		}
		return false
	}() {
		t.Fatal("a user without a console role is selectable")
	}
}

var _ = outbox.TopicReportDigestReady

type contactTestSessions struct{ user string }

func (sessions contactTestSessions) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return auth.Session{ID: uuid.NewString(), UserID: sessions.user, Scope: authz.GeneralSession}, nil
}

// contactTestGenerator serves the routes of a test that never opens a report.
type contactTestGenerator struct{}

func (contactTestGenerator) Page(context.Context, Inputs, string, PageBounds) ([]byte, error) {
	return nil, ErrUnavailable
}

func (contactTestGenerator) ExportCSV(context.Context, Inputs) (*CSVExport, error) {
	return nil, ErrUnavailable
}

// AC4: the console reads selectable recipients through the reports routes.
func TestRecipientPickerRoute(t *testing.T) {
	t.Parallel()
	ctx, harness, manager, contact, _ := prepareDigestDelivery(t, "verified")
	directory, err := NewRecipientDirectory(harness.ApplicationPool(), manager, 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	schedules, err := NewScheduleService(harness.ApplicationPool(), scheduleTestLimits(), fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := MountHTTPRoutes(router, HTTPConfig{
		Sessions: contactTestSessions{user: uuid.NewString()}, Generator: contactTestGenerator{}, Limits: scheduleTestLimits(),
		GeneratedAt: func(*http.Request) (time.Time, error) { return time.Now().UTC(), nil },
		Schedules:   schedules, Recipients: directory, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/report-recipients", nil).WithContext(ctx)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("picker = %d %s", recorder.Code, recorder.Body.String())
	}
	var body RecipientList
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range body.Items {
		found = found || (item.EmailIdentityID == contact.String() && item.Label == "d***@example.test")
		if strings.Contains(item.Label, "digest-recipient") {
			t.Fatalf("the picker returned an unmasked address: %q", item.Label)
		}
	}
	if !found {
		t.Fatalf("picker items = %#v", body.Items)
	}
	query := httptest.NewRequest(http.MethodGet, "/api/v1/report-recipients?x=1", nil).WithContext(ctx)
	rejected := httptest.NewRecorder()
	router.ServeHTTP(rejected, query)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("picker with a query = %d, want 400", rejected.Code)
	}
}
