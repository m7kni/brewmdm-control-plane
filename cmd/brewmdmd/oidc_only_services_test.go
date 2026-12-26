package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	cataloguelimits "github.com/m7kni/brewmdm-protocol/go/catalogue"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

const (
	oidcOnlySubject          = "break-glass-subject"
	oidcOnlyClaim            = "brewmdm_emergency"
	oidcOnlyContact          = "owner.reports@example.test"
	ordinaryOIDCOwnerSubject = "ordinary-owner-subject"
)

// oidcOnlyEnvironment is a deployment at the cutover: the ten startup trust
// keys, and the existing delivery key carried over as the mail quota key.
func oidcOnlyEnvironment(issuer string) map[string]string {
	values := firstOwnerEnvironment(issuer)
	for key := range values {
		if strings.HasPrefix(key, "BREWMDM_NONPRODUCTION_OIDC_SEED_") {
			delete(values, key)
		}
	}
	values[config.OIDCIssuerKey] = issuer
	values[config.OIDCClientIDKey] = firstOwnerClient
	values[config.OIDCRedirectURIKey] = firstOwnerRedirect
	values[config.OIDCBreakGlassSubjectKey] = oidcOnlySubject
	values[config.OIDCBreakGlassClaimKey] = oidcOnlyClaim
	values[config.MailQuotaKeyKey] = values["BREWMDM_MAGIC_LINK_DELIVERY_KEY"]
	values[config.MailQuotaKeyVersionKey] = values["BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION"]
	return values
}

func servingEnvironment(issuer string) map[string]string {
	values := oidcOnlyEnvironment(issuer)
	for key := range values {
		if strings.HasPrefix(key, "BREWMDM_MAGIC_LINK_") {
			delete(values, key)
		}
	}
	return values
}

func environmentLookup(values map[string]string) config.LookupEnv {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

type oidcOnlyMail struct{ messages []email.Message }

func (mail *oidcOnlyMail) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	mail.messages = append(mail.messages, message)
	return email.Receipt{Queued: message.To}, nil
}

// unreachableProvider is an identity provider outage.
type unreachableProvider struct{}

func (unreachableProvider) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("identity provider is unreachable")
}

// oidcOnlyProcess is one process start: the shared values runServer would
// already hold, the composed services and the OIDC-only router over them. It has
// only the application pool.
type oidcOnlyProcess struct {
	services oidcOnlyServices
	handler  http.Handler
	mail     *oidcOnlyMail
}

func oidcOnlyInstance(ctx context.Context, t *testing.T, harness *testdb.Harness) uuid.UUID {
	t.Helper()
	var instanceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	return instanceID
}

func oidcOnlyFixtureDependencies(ctx context.Context, t *testing.T, harness *testdb.Harness, values map[string]string, provider *http.Client) oidcOnlyDependencies {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	process, err := config.Load(environmentLookup(values))
	must(err)
	trust, err := config.LoadOIDCStartupTrust(environmentLookup(values))
	must(err)
	mailQuotaKey, err := config.LoadMailQuotaKey(environmentLookup(values))
	must(err)
	pool, appender, instanceID := harness.ApplicationPool(), audit.NewPostgresAppender(), oidcOnlyInstance(ctx, t, harness)
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: process.DEKWrappingKeyVersion, Material: process.DEKWrappingKey()})
	must(err)
	contactCipher, err := brewcrypto.NewTxCipherFactory(instanceID.String(), keys)
	must(err)
	identities, err := brewcrypto.NewInstanceDEKManager(instanceID.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	must(err)
	must(identities.Prepare(ctx))
	sessions := auth.NewStore(pool, appender)
	quotaMaintenance, err := quota.NewResolvedIdentityMaintenanceController(quota.CatalogueRequestPolicy{
		LocalUserMaximum: cataloguelimits.CatalogueV1RequestUserMaximum,
		LocalUserWindow:  time.Duration(cataloguelimits.CatalogueV1RequestUserWindowSeconds) * time.Second,
	})
	must(err)
	retentionPolicy := retention.NewRuntimePolicyService(pool, retentionAuditAppender{appender: appender})
	must(retentionPolicy.Ensure(ctx))
	return oidcOnlyDependencies{
		pool: pool, process: process, trust: trust, mailQuotaKey: mailQuotaKey, instanceID: instanceID, identities: identities, contactCipher: contactCipher,
		sessions: sessions, appender: appender, providerHTTP: provider, quotaMaintenance: quotaMaintenance, retentionPolicy: retentionPolicy,
		emailConfig: email.Config{Enabled: true, From: email.Address{Address: "reports@example.test", Name: "BrewMDM"}},
	}
}

func startOIDCOnly(ctx context.Context, t *testing.T, harness *testdb.Harness, values map[string]string, provider *http.Client, configure ...func(*httpapi.RouterConfig, oidcOnlyDependencies)) (oidcOnlyProcess, error) {
	t.Helper()
	deps := oidcOnlyFixtureDependencies(ctx, t, harness, values, provider)
	mail := &oidcOnlyMail{}
	deps.emailSender = mail
	services, err := newOIDCOnlyServices(ctx, deps)
	if err != nil {
		return oidcOnlyProcess{}, err
	}
	routes := httpapi.RouterConfig{ReleaseVersion: deps.process.ReleaseVersion, Ready: readyStub{}, BrowserSessions: deps.sessions}
	for _, apply := range configure {
		apply(&routes, deps)
	}
	router, err := newServingRouter(routes, services)
	if err != nil {
		t.Fatal(err)
	}
	return oidcOnlyProcess{services: services, handler: router, mail: mail}, nil
}

func TestOIDCOnlyServicesRefuseMissingMailQuotaBeforeBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	values := oidcOnlyEnvironment(idp.server.URL)
	deps := oidcOnlyFixtureDependencies(ctx, t, harness, values, idp.server.Client())
	deps.emailSender = &oidcOnlyMail{}
	validQuota := deps.mailQuotaKey
	deps.mailQuotaKey = config.MailQuotaKey{}
	if _, err := newOIDCOnlyServices(ctx, deps); !errors.Is(err, email.ErrUnavailable) {
		t.Fatalf("cold start without mail quota custody = %v, want mail quota refusal", err)
	}
	var connection, selector bool
	if err := deps.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_connections), EXISTS (SELECT 1 FROM oidc_emergency_selectors)`).Scan(&connection, &selector); err != nil {
		t.Fatal(err)
	}
	if connection || selector {
		t.Errorf("refused start persisted OIDC trust: connection=%t selector=%t", connection, selector)
	}
	deps.mailQuotaKey = validQuota
	if _, err := newOIDCOnlyServices(ctx, deps); err != nil {
		t.Fatalf("startup with valid mail quota custody: %v", err)
	}
}

// seedOIDCOnlyPast gives the isolated copy what a deployment of the old
// composition leaves: an overdue invitation job with a past run whose receipt is
// gone, a recipient that has had one report under the delivery key, and the
// spent buckets of the retired sign-in routes.
func seedOIDCOnlyPast(ctx context.Context, t *testing.T, harness *testdb.Harness, values map[string]string) {
	t.Helper()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, "INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, completed_at) VALUES ($1, 'invitation', clock_timestamp() - interval '3 days', clock_timestamp() - interval '2 days')", uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at, run_id, lease_owner, lease_expires_at) VALUES ('invitation', clock_timestamp() - interval '2 days', clock_timestamp() - interval '1 day', NULL, NULL, NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO admission_global_quota_buckets (bucket_name, available_tokens, refilled_at, cooldown_until) SELECT name, 0, clock_timestamp(), clock_timestamp() + interval '1 hour' FROM unnest($1::text[]) name", []string{string(quota.BucketTenantEmailLoginRequestGlobal), string(quota.BucketTenantEmailConfirm)}); err != nil {
		t.Fatal(err)
	}
	deliveryKey, err := base64.RawURLEncoding.DecodeString(values["BREWMDM_MAGIC_LINK_DELIVERY_KEY"])
	if err != nil {
		t.Fatal(err)
	}
	instanceID := oidcOnlyInstance(ctx, t, harness)
	key, err := email.DeriveRecipientQuotaKey(deliveryKey, instanceID[:])
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := email.RecipientQuotaDigest(key, oidcOnlyContact)
	if err != nil {
		t.Fatal(err)
	}
	accountQuota, err := quota.NewAccountController()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error { return accountQuota.AdmitEmailSend(ctx, tx, recipient) }); err != nil {
		t.Fatal(err)
	}
}

// #1669 AC5: cold and populated starts, with and without an existing provider
// connection, on an isolated copy. Each serves sign-in under the shared OIDC
// quota, sends report mail under the recipient's existing quota, and runs
// maintenance without the invitation job, and no retired authenticator exists to
// help. A restart needs no identity provider.
func TestOIDCOnlyServicesStartColdAndPopulated(t *testing.T) {
	for name, test := range map[string]struct {
		populate func(context.Context, *testing.T, *testdb.Harness, *fixtureIdentityProvider) uuid.UUID
		refusal  error
		sends    int64
	}{
		"cold": {sends: 1},
		"populated without a provider": {
			populate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _ *fixtureIdentityProvider) uuid.UUID {
				seedUnboundOwner(ctx, t, harness, "clock_timestamp() - interval '2 hours'")
				return uuid.Nil
			},
			refusal: oidc.ErrStartupBindingRequiresApply, sends: 2,
		},
		"populated with an existing provider": {
			populate: seedOrdinaryOIDCOwner,
			refusal:  oidc.ErrStartupBindingMismatch, sends: 2,
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
			pool, client := harness.ApplicationPool(), idp.server.Client()
			idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true, "email": oidcOnlyContact, "email_verified": true}}
			values := oidcOnlyEnvironment(idp.server.URL)
			var ordinaryOwnerID uuid.UUID
			if test.populate != nil {
				ordinaryOwnerID = test.populate(ctx, t, harness, idp)
				seedOIDCOnlyPast(ctx, t, harness, values)
				if _, err := startOIDCOnly(ctx, t, harness, values, client); !errors.Is(err, test.refusal) {
					t.Fatalf("start before the binding was applied = %v, want %v", err, test.refusal)
				}
				process, err := config.LoadOIDCStartupTrust(environmentLookup(values))
				if err != nil {
					t.Fatal(err)
				}
				trust, err := oidc.NewStartupTrust(process)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := oidc.PreflightStartupBinding(ctx, pool, trust, client); err != nil {
					t.Fatalf("preflight: %v", err)
				}
				if _, err := oidc.ApplyStartupBinding(ctx, pool, trust, audit.NewPostgresAppender()); err != nil {
					t.Fatalf("apply: %v", err)
				}
			}
			first, err := startOIDCOnly(ctx, t, harness, values, client)
			if err != nil {
				t.Fatalf("start: %v", err)
			}
			restarted, err := startOIDCOnly(ctx, t, harness, values, &http.Client{Transport: unreachableProvider{}})
			if err != nil {
				t.Fatalf("restart with the provider down: %v", err)
			}
			firstConsole := &firstOwnerConsole{t: t, idp: idp, handler: first.handler}
			if ordinaryOwnerID != uuid.Nil {
				ordinary := firstConsole.signIn(ordinaryOIDCOwnerSubject)
				var session struct {
					UserID uuid.UUID `json:"userId"`
					Role   string    `json:"role"`
				}
				if status := firstConsole.call(ordinary, http.MethodGet, "/api/v1/session", "", &session); status != http.StatusOK || session.UserID != ordinaryOwnerID || session.Role != "owner" {
					t.Fatalf("ordinary Owner was not retained through adoption: session status %d role %q", status, session.Role)
				}
				if status := firstConsole.call(ordinary, http.MethodGet, "/api/v1/oidc/admission", "", nil); status != http.StatusOK {
					t.Fatalf("ordinary Owner could not read admission after adoption: %d", status)
				}
			}
			owner := firstConsole.signIn(oidcOnlySubject)
			console := &firstOwnerConsole{t: t, idp: idp, handler: restarted.handler}

			assertOIDCOnlyQuota(ctx, t, harness, console, owner, test.sends-1)
			assertOIDCOnlyMaintenance(ctx, t, harness, console, owner, restarted)
			assertOIDCOnlyReportMail(ctx, t, harness, restarted, test.sends)

		})
	}
}

func TestOIDCOnlySavedReportAndBearerMinterDisableAcrossReconstruction(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	pool, client := harness.ApplicationPool(), idp.server.Client()
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true, "email": oidcOnlyContact, "email_verified": true}}
	values := oidcOnlyEnvironment(idp.server.URL)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	minterID := seedOrdinaryOIDCOwner(ctx, t, harness, idp).String()
	trustConfig, err := config.LoadOIDCStartupTrust(environmentLookup(values))
	must(err)
	trust, err := oidc.NewStartupTrust(trustConfig)
	must(err)
	_, err = oidc.PreflightStartupBinding(ctx, pool, trust, client)
	must(err)
	_, err = oidc.ApplyStartupBinding(ctx, pool, trust, audit.NewPostgresAppender())
	must(err)

	adminLimits, err := adminapi.LimitsV1()
	must(err)
	reportLimits := report.Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
	// Use the same pool-local clock as the OIDC session expiry fixture, but
	// only for the schedule service. The worker and its writes use database time.
	admin := harness.AdminPool()
	_, err = admin.Exec(ctx, `
CREATE SCHEMA fixture_clock;
CREATE TABLE fixture_clock.wall_time (instant timestamptz NOT NULL);
CREATE FUNCTION fixture_clock.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE
AS 'SELECT COALESCE((SELECT instant FROM fixture_clock.wall_time), pg_catalog.clock_timestamp())';
GRANT USAGE ON SCHEMA fixture_clock TO brewmdm_app;
GRANT SELECT ON fixture_clock.wall_time TO brewmdm_app;`)
	must(err)
	scheduleConfig := pool.Config().Copy()
	scheduleConfig.ConnConfig.RuntimeParams["search_path"] = "fixture_clock, pg_catalog, public"
	schedulePool, err := pgxpool.NewWithConfig(ctx, scheduleConfig)
	must(err)
	t.Cleanup(schedulePool.Close)

	var dueWorker report.DueWorker
	configure := func(routes *httpapi.RouterConfig, deps oidcOnlyDependencies) {
		t.Helper()
		sessions, origin := routes.BrowserSessions, deps.process.PublicOrigin
		tokens, err := newServingAPITokenService(pool)
		must(err)
		routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: origin}
		routes.OwnerWaveTwo = &httpapi.OwnerWaveTwoRoutesConfig{
			Sessions: sessions, Reads: ownerread.NewService(pool, adminLimits.PageItems, adminLimits.ResponseBytes),
			Activation: policy.NewService(pool, nil, deps.appender), Compliance: compliance.NewService(pool, deps.appender),
			ExpectedOrigin: origin, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
		}
		routes.AccessLifecycle = &httpapi.AccessLifecycleRoutesConfig{Sessions: sessions, Service: access.NewService(pool, deps.appender), ExpectedOrigin: origin}
		reportSessions, err := httpapi.NewReportBrowserSessions(sessions, pool)
		must(err)
		generator, err := report.NewPostgreSQLGenerator(pool, int(reportlimits.ReportV1MaximumRowsPerReport))
		must(err)
		schedules, err := report.NewScheduleService(schedulePool, reportLimits, reportEmailAvailability{enabled: deps.emailConfig.Enabled})
		must(err)
		recipients, err := report.NewRecipientDirectory(pool, deps.identities, int(adminLimits.PageItems)) // #nosec G115 -- the admin page bound is a small protocol constant.
		must(err)
		routes.Reports = &report.HTTPConfig{
			Sessions: reportSessions, Generator: generator, Limits: reportLimits, GeneratedAt: databaseReportTime(pool),
			Schedules: schedules, Recipients: recipients, ExpectedOrigin: origin,
		}
		dueWorker = report.DueWorker{
			Pool: pool, Schedules: report.NewPostgreSQLScheduleStore(pool), Generator: generator, Outbox: report.NewPostgreSQLDigestOutboxWriter(),
		}
	}
	first, err := startOIDCOnly(ctx, t, harness, values, client, configure)
	must(err)
	console := &firstOwnerConsole{t: t, idp: idp, handler: first.handler}
	minter := console.signIn(ordinaryOIDCOwnerSubject)
	owner := console.signIn(oidcOnlySubject)
	var ownerSession struct {
		UserID string `json:"userId"`
		Role   string `json:"role"`
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/session", "", &ownerSession); status != http.StatusOK || ownerSession.Role != "owner" || uuid.Validate(ownerSession.UserID) != nil || ownerSession.UserID == minterID {
		t.Fatalf("independent Owner session: status %d", status)
	}
	var contactID string
	must(pool.QueryRow(ctx, `SELECT id::text FROM user_email_identities WHERE user_id=$1 AND source='oidc' AND state='verified'`, ownerSession.UserID).Scan(&contactID))

	const schedulePath = "/api/v1/report-schedules"
	input := report.ScheduleInput{
		Types: []report.Type{report.CompliancePosture}, WindowSeconds: reportLimits.DefaultWindowSeconds,
		CadenceSeconds: reportLimits.DefaultScheduleCadenceSeconds, RecipientEmailIdentityIDs: []string{contactID},
	}
	body, err := json.Marshal(input)
	must(err)
	create := httptest.NewRequest(http.MethodPost, firstOwnerOrigin+schedulePath, strings.NewReader(string(body))).WithContext(ctx)
	create.Header.Set("Content-Type", "application/json")
	create.Header.Set("Origin", firstOwnerOrigin)
	create.Header.Set("Sec-Fetch-Site", "same-origin")
	create.Header.Set("Sec-Fetch-Mode", "cors")
	create.Header.Set("X-CSRF-Token", owner.csrf.Value)
	create.Header.Set("Idempotency-Key", "saved-report-fixture-key")
	create.AddCookie(owner.csrf)
	create.AddCookie(owner.session)
	// Author one cadence before the database's present so the service saves
	// a genuinely due first occurrence without editing the saved schedule.
	_, err = admin.Exec(ctx, `INSERT INTO fixture_clock.wall_time
SELECT pg_catalog.clock_timestamp() - make_interval(secs => $1::double precision)`, float64(input.CadenceSeconds))
	must(err)
	response := console.record(create)
	_, err = admin.Exec(ctx, `DELETE FROM fixture_clock.wall_time`)
	must(err)
	var saved report.ScheduleView
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &saved) != nil ||
		uuid.Validate(saved.ID) != nil || saved.NextDueAt.IsZero() || saved.LastDigest != nil ||
		saved.ScheduleKind != report.ScheduleInterval || saved.CadenceSeconds != input.CadenceSeconds || saved.WindowSeconds != input.WindowSeconds ||
		!slices.Equal(saved.Types, input.Types) || !slices.Equal(saved.Recipients, []report.ScheduleRecipient{{EmailIdentityID: contactID, Delivery: "available"}}) {
		t.Fatalf("save schedule with independent verified recipient: status %d", response.Code)
	}

	console.confirmIdentityProvider(minter, ordinaryOIDCOwnerSubject)
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Format(time.RFC3339)
	mint := console.browserRequest(minter, http.MethodPost, "/api/v1/access/api-tokens",
		`{"name":"fixture operations reader","scopes":["agent:operations"],"expiresAt":"`+expires+`"}`)
	var minted apitoken.Minted
	if mint.Code != http.StatusCreated || json.Unmarshal(mint.Body.Bytes(), &minted) != nil || minted.Secret == "" ||
		uuid.Validate(minted.Token.ID) != nil || minted.Token.CreatedByUserID != minterID || !slices.Equal(minted.Token.Scopes, []apitoken.Scope{apitoken.AgentOperations}) {
		t.Fatalf("mint ordinary Owner operations credential: status %d", mint.Code)
	}
	readWithBearer := func(phase string, want int) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, firstOwnerOrigin+"/api/v1/devices", nil).WithContext(ctx)
		request.Header.Set("Authorization", "Bearer "+minted.Secret)
		result := console.record(request)
		if result.Code != want {
			t.Fatalf("%s: cookie-free devices read = %d, want %d", phase, result.Code, want)
		}
		if want == http.StatusOK {
			var page ownerread.DevicePage
			if json.Unmarshal(result.Body.Bytes(), &page) != nil || page.Items == nil || len(page.Items) != 0 || page.NextCursor != nil {
				t.Fatalf("%s: devices read did not return an empty page", phase)
			}
		}
	}
	readSchedule := func(phase string) report.ScheduleView {
		t.Helper()
		var list report.ScheduleList
		if status := console.call(owner, http.MethodGet, schedulePath, "", &list); status != http.StatusOK || !list.Available || len(list.Items) != 1 {
			t.Fatalf("%s: saved schedule list status %d, count %d", phase, status, len(list.Items))
		}
		return list.Items[0]
	}
	readWithBearer("before reconstruction", http.StatusOK)
	if before := readSchedule("before reconstruction"); !reflect.DeepEqual(before, saved) {
		t.Fatal("schedule readback does not match creation")
	}

	restarted, err := startOIDCOnly(ctx, t, harness, values, client, configure)
	must(err)
	console.handler = restarted.handler
	readWithBearer("after reconstruction", http.StatusOK)
	if after := readSchedule("after reconstruction"); !reflect.DeepEqual(after, saved) {
		t.Fatal("reconstruction changed the saved schedule or recipient")
	}
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if status := console.call(owner, http.MethodPost, "/api/v1/access/users/"+minterID+"/lifecycle", `{"action":"disable"}`, nil); status != http.StatusNoContent {
		t.Fatalf("disable original minter: status %d, want 204", status)
	}
	readWithBearer("after minter disable", http.StatusUnauthorized)
	var revoked bool
	must(pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_tokens WHERE id=$1 AND created_by_user_id=$2 AND revoked_at IS NOT NULL AND revoked_by_user_id=$3)`,
		minted.Token.ID, minterID, ownerSession.UserID).Scan(&revoked))
	if !revoked {
		t.Fatal("disable did not commit revocation of the original token by the independent Owner")
	}
	if after := readSchedule("after minter disable"); !reflect.DeepEqual(after, saved) {
		t.Fatal("minter disable changed the saved schedule or recipient")
	}

	// Run the saved occurrence at the real database time, then dispatch only
	// to the fixture sender. The digest insert uses the same database clock.
	now, err := databaseTime(ctx, pool)
	must(err)
	if saved.NextDueAt.After(now) {
		t.Fatalf("saved occurrence at %s is not due at database time %s", saved.NextDueAt, now)
	}
	worked, err := dueWorker.RunNextDue(ctx, now)
	if err != nil || !worked {
		t.Fatalf("run the saved occurrence: worked=%t, err=%v", worked, err)
	}
	var digestID string
	must(pool.QueryRow(ctx, `SELECT id::text FROM report_digests WHERE schedule_id=$1 AND due_at=$2`, saved.ID, saved.NextDueAt).Scan(&digestID))
	must(restarted.services.reportDelivery.Dispatch(ctx, outbox.Delivery{Topic: outbox.TopicReportDigestReady, ReportDigestID: digestID}))
	if got := restarted.mail.messages; len(got) != 1 || !slices.Equal(got[0].To, []string{oidcOnlyContact}) || got[0].Headers["X-BrewMDM-Correlation"] != digestID {
		t.Fatal("the saved occurrence did not deliver once to its original verified contact")
	}
	settled := readSchedule("after report dispatch")
	if settled.ID != saved.ID || !slices.Equal(settled.Recipients, saved.Recipients) ||
		settled.LastDigest == nil || !settled.LastDigest.DueAt.Equal(saved.NextDueAt) || settled.LastDigest.Sent != 1 ||
		settled.LastDigest.Failed != 0 || settled.LastDigest.Suppressed != 0 || settled.LastDigest.Pending != 0 {
		t.Fatal("the saved schedule did not record a sent digest for the original occurrence")
	}
}

// seedOrdinaryOIDCOwner makes a previously configured connection with an
// assigned Owner, not a database marked for development use.
func seedOrdinaryOIDCOwner(ctx context.Context, t *testing.T, harness *testdb.Harness, idp *fixtureIdentityProvider) uuid.UUID {
	t.Helper()
	return seedOrdinaryOIDCOwnerWithJIT(ctx, t, harness, idp, false)
}

func seedOrdinaryOIDCOwnerWithJIT(ctx context.Context, t *testing.T, harness *testdb.Harness, idp *fixtureIdentityProvider, jitEnabled bool) uuid.UUID {
	t.Helper()
	pool := harness.ApplicationPool()
	trustConfig, err := config.LoadOIDCStartupTrust(environmentLookup(oidcOnlyEnvironment(idp.server.URL)))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := oidc.NewStartupTrust(trustConfig)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := oidc.NewDiscoveryAcquirer(idp.server.Client()).Acquire(ctx, trust.Binding, trust.ClientSecret, jitEnabled)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.NewConnectionConfigStore(pool).Create(ctx, candidate); err != nil {
		t.Fatal(err)
	}
	ownerID := uuid.New()
	if _, err := pool.Exec(ctx, insertFixtureAssignment, ownerID, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id, state)
		SELECT id, issuer, $1, $2, 'active' FROM oidc_connections WHERE state = 'active'`, ordinaryOIDCOwnerSubject, ownerID); err != nil {
		t.Fatal(err)
	}
	return ownerID
}

// Sign-in spends the shared OIDC budget, is refused when it is spent, and the
// quota page shows that surface and the account usage alone, with the sends
// counted before this start.
func assertOIDCOnlyQuota(ctx context.Context, t *testing.T, harness *testdb.Harness, console *firstOwnerConsole, owner consoleAccount, sent int64) {
	t.Helper()
	start := func() int {
		request := httptest.NewRequest(http.MethodGet, firstOwnerOrigin+"/api/v1/auth/oidc/start", nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "navigate")
		request.Header.Set("Sec-Fetch-Dest", "document")
		recorder := httptest.NewRecorder()
		console.handler.ServeHTTP(recorder, request)
		return recorder.Code
	}
	check := func(state string) {
		t.Helper()
		var view struct {
			Items []struct {
				Surface string `json:"surface"`
				State   string `json:"state"`
			} `json:"items"`
			Usage []struct {
				Scope       string `json:"scope"`
				Consumption int64  `json:"consumption"`
			} `json:"usage"`
		}
		if status := console.call(owner, http.MethodGet, "/api/v1/admission/quotas", "", &view); status != http.StatusOK {
			t.Fatalf("admission quotas = %d", status)
		}
		if len(view.Items) != 1 || view.Items[0].Surface != "oidc-authorization" || view.Items[0].State != state || len(view.Usage) != 1 || view.Usage[0].Consumption != sent {
			t.Fatalf("admission quotas = %+v, want the OIDC surface alone, %s, and one usage row of %d sends", view, state, sent)
		}
	}
	if code := start(); code != http.StatusSeeOther {
		t.Fatalf("sign-in start = %d", code)
	}
	check("available")
	spent, err := harness.ApplicationPool().Exec(ctx, "UPDATE admission_global_quota_buckets SET available_tokens = 0, refilled_at = clock_timestamp() + interval '1 hour', cooldown_until = clock_timestamp() - interval '1 second' WHERE bucket_name = $1", string(quota.BucketOIDCAuthorizationStartGlobal))
	if err != nil || spent.RowsAffected() != 1 {
		t.Fatalf("spend the shared bucket = %d rows, %v; sign-in did not use it", spent.RowsAffected(), err)
	}
	if code := start(); code != http.StatusTooManyRequests {
		t.Fatalf("sign-in start with the budget spent = %d, want 429", code)
	}
	check("limited")
}

// Health has no invitation job, however overdue the last one was, and the
// running scheduler never starts one. Its past runs stay.
func assertOIDCOnlyMaintenance(ctx context.Context, t *testing.T, harness *testdb.Harness, console *firstOwnerConsole, owner consoleAccount, process oidcOnlyProcess) {
	t.Helper()
	var health struct {
		Domains []struct {
			Domain   string `json:"domain"`
			DueState string `json:"dueState"`
		} `json:"domains"`
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/maintenance/health", "", &health); status != http.StatusOK {
		t.Fatalf("maintenance health = %d", status)
	}
	domains := make([]string, 0, len(health.Domains))
	for _, domain := range health.Domains {
		domains = append(domains, domain.Domain)
		if domain.DueState == "overdue" {
			t.Errorf("%s reads as overdue", domain.Domain)
		}
	}
	if want := []string{"external_device_metadata", "quota", "retention", "transient"}; !reflect.DeepEqual(domains, want) {
		t.Fatalf("health domains = %v, want %v", domains, want)
	}
	pool := harness.ApplicationPool()
	runs := func(query string) (count int) {
		t.Helper()
		if err := pool.QueryRow(ctx, query).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	const invitationRuns = "SELECT count(*) FROM maintenance_domain_runs WHERE domain = 'invitation'"
	before := runs(invitationRuns)
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	result := process.services.maintenance.Start(runCtx)
	completed := 0
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline) && completed < 3; time.Sleep(50 * time.Millisecond) {
		completed = runs("SELECT count(DISTINCT domain) FROM maintenance_domain_runs WHERE completed_at IS NOT NULL AND domain IN ('quota', 'retention', 'transient')")
	}
	stop()
	if err := <-result; err != nil {
		t.Fatalf("maintenance stopped with %v", err)
	}
	if completed != 3 {
		t.Fatalf("%d of the three shared jobs completed", completed)
	}
	if after := runs(invitationRuns); after != before {
		t.Errorf("invitation runs went from %d to %d: the retired job was scheduled", before, after)
	}
}

func enqueueOIDCOnlyReport(ctx context.Context, t *testing.T, harness *testdb.Harness) string {
	t.Helper()
	pool := harness.ApplicationPool()
	var contact, user string
	if err := pool.QueryRow(ctx, "SELECT id::text, user_id::text FROM user_email_identities WHERE source = 'oidc' AND state = 'verified'").Scan(&contact, &user); err != nil {
		t.Fatalf("the verified report contact: %v", err)
	}
	schedule, due := uuid.New(), time.Now().UTC().Add(-time.Minute)
	if _, err := pool.Exec(ctx, "INSERT INTO report_schedules (id, created_by_user_id, cadence_seconds, window_seconds, next_due_at, created_at, updated_at) VALUES ($1, $2::uuid, 1, 1, $3, $3, $3)", schedule, user, due); err != nil {
		t.Fatal(err)
	}
	intent := report.DigestIntent{
		ScheduleID: schedule.String(), DueAt: due, RecipientEmailIdentityIDs: []string{contact},
		Documents: []report.Document{{Type: report.CompliancePosture, Window: report.Window{Start: due.Add(-time.Hour), End: due}, GeneratedAt: due, Rows: []report.Row{{"kind": "summary"}}}},
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return report.NewPostgreSQLDigestOutboxWriter().EnqueueReportDigest(ctx, tx, intent)
	}); err != nil {
		t.Fatal(err)
	}
	var digest string
	if err := pool.QueryRow(ctx, "SELECT id::text FROM report_digests WHERE schedule_id = $1", schedule).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	return digest
}

// A report reaches the contact the verified sign-in brought, and its send lands
// in the recipient's own bucket: the one the delivery key had already made.
func assertOIDCOnlyReportMail(ctx context.Context, t *testing.T, harness *testdb.Harness, process oidcOnlyProcess, sends int64) {
	t.Helper()
	assertOIDCOnlyReportDelivery(ctx, t, harness, process, enqueueOIDCOnlyReport(ctx, t, harness), sends)
}

func assertOIDCOnlyReportDelivery(ctx context.Context, t *testing.T, harness *testdb.Harness, process oidcOnlyProcess, digest string, sends int64) {
	t.Helper()
	pool := harness.ApplicationPool()
	if err := process.services.reportDelivery.Dispatch(ctx, outbox.Delivery{ID: uuid.NewString(), Topic: outbox.TopicReportDigestReady, ReportDigestID: digest}); err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if len(process.mail.messages) != 1 || !reflect.DeepEqual(process.mail.messages[0].To, []string{oidcOnlyContact}) {
		t.Fatalf("%d messages were sent, want one to the verified contact", len(process.mail.messages))
	}
	var accountSent int64
	if err := pool.QueryRow(ctx, "SELECT sent_count FROM account_email_send_quota_bucket WHERE singleton").Scan(&accountSent); err != nil || accountSent != sends {
		t.Errorf("account quota = %d sends, %v; want %d", accountSent, err, sends)
	}
	var buckets, sent int64
	if err := pool.QueryRow(ctx, "SELECT count(*), coalesce(max(sent_count), 0) FROM address_email_send_quota_buckets").Scan(&buckets, &sent); err != nil {
		t.Fatal(err)
	}
	if buckets != 1 || sent != sends {
		t.Errorf("recipient quota = %d buckets, %d sends; want one bucket with %d: the recipient's quota started again", buckets, sent, sends)
	}
}

// This source check catches direct references to known retired authenticators,
// their keys and the delivery pool. The start test checks for retired rows.
func TestOIDCOnlyServicesConstructNoRetiredAuthenticator(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "oidc_only_services.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		for _, retired := range []string{"/internal/magiclink", "/internal/invitation", "/internal/recovery", "/internal/devauth", "/internal/bootstrapcmd", "webauthn"} {
			if strings.HasSuffix(path, retired) || strings.Contains(path, "go-webauthn") {
				t.Errorf("imports %s", path)
			}
		}
	}
	retired := map[string]bool{
		"MagicLinkRootKey": true, "MagicLinkDeliveryKey": true, "MagicLinkDeliveryDatabaseURL": true, "deliveryPool": true, "openPool": true,
		"NewWebAuthnService": true, "NewMagicLinkController": true, "NewMagicLinkSessionMinter": true, "NewProtocolAdmissionController": true, "newWaveFourRuntime": true,
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if name, ok := node.(*ast.Ident); ok && retired[name.Name] {
			t.Errorf("names %s", name.Name)
		}
		return true
	})
}

func TestServingSourceRequiresOIDCOnlyServices(t *testing.T) {
	// The offline recovery command reuses input validation, not serving
	// composition. Pin serving and both recovery modes to the dispatcher.
	assertServingSourceSites(t, map[string][]string{
		"runServer":                                {"main.go:run"},
		"runRecoveryCheck":                         {"main.go:run"},
		"runRecoveryConfigCheck":                   {"main.go:run"},
		"loadServingConfiguration":                 {"main.go:runServer", "recovery_check.go:runRecoveryConfigCheck", "recovery_check.go:runRecoveryCheck"},
		"newServingServices":                       {"main.go:runServer"},
		"bindAndAssembleServingServer":             {"main.go:runServer"},
		"newServingRouter":                         {"agent_origin.go:bindAndAssembleServingServer"},
		"newOIDCFileVaultRevealRuntime":            {"main.go:runServer"},
		"newMDMFileVaultRevealRuntime":             nil,
		"NewRouter":                                {"oidc_serving.go:newServingRouter"},
		"OIDCSessionAuthority":                     {"oidc_serving.go:newServingRouter"},
		"newOIDCOnlyServices":                      {"serving_services.go:newServingServices"},
		"newStartupBoundOIDCRoutes":                {"oidc_only_services.go:newOIDCOnlyServices"},
		"NewStartupBoundAuthenticationFactory":     {"oidc_only_services.go:newStartupBoundOIDCRoutes"},
		"InitializeStartupBinding":                 {"oidc_only_services.go:newOIDCOnlyServices"},
		"LoadMailQuotaKey":                         {"oidc_config.go:runOIDCConfigCommand", "oidc_serving.go:loadServingConfiguration"},
		"newWaveFourRuntime":                       nil,
		"newOIDCHTTPRoutes":                        nil,
		"NewUnavailableHTTPRoutesConfig":           nil,
		"NewActiveConnectionAuthenticationFactory": nil,
		"runBootstrap":                             nil,
		"NewWebAuthnService":                       nil,
		"NewMagicLinkController":                   nil,
		"NewMagicLinkSessionMinter":                nil,
		"NewRecoveryRoutes":                        nil,
		"MountRecoveryRoutes":                      nil,
		"MountRecoveryCredentialRoutes":            nil,
		"NewDevelopmentSessionService":             nil,
		"newDevelopmentAuthRuntime":                nil,
		"InitializeStartupSeed":                    nil,
		"MagicLinkDeliveryDatabaseURL":             nil,
		"MagicLinkDeliveryKey":                     nil,
		"MagicLinkRootKey":                         nil,
		"DatabaseDelivery":                         nil,
	})
}

// Count all identifier references, including aliases and function values, and
// pin their containing function. Ignore only the defining identifier itself.
func assertServingSourceSites(t *testing.T, want map[string][]string) {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string][]string)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			for _, retired := range []string{"/internal/bootstrapcmd", "/internal/devauth", "/internal/magiclink", "/internal/invitation", "/internal/recovery", "/go-webauthn"} {
				if strings.Contains(path, retired) {
					t.Errorf("%s imports retired authentication package %s", entry.Name(), path)
				}
			}
		}
		for _, declaration := range file.Decls {
			var definition *ast.Ident
			site := entry.Name() + ":<package>"
			if function, ok := declaration.(*ast.FuncDecl); ok {
				definition = function.Name
				site = entry.Name() + ":" + definition.Name
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				if name, ok := node.(*ast.Ident); ok && name != definition {
					if _, tracked := want[name.Name]; tracked {
						got[name.Name] = append(got[name.Name], site)
					}
				}
				return true
			})
		}
	}
	for name, sites := range want {
		if !slices.Equal(got[name], sites) {
			t.Errorf("serving %s sites = %v, want %v", name, got[name], sites)
		}
	}
}
