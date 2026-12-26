package fleetbrewfilesuite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticscontrol"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/recoverylock"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	fleetMetaTaxonomyPut    = "PUT /api/v1/package-taxonomy/packages/{kind}/{identity}/override"
	fleetMetaTaxonomyDelete = "DELETE /api/v1/package-taxonomy/packages/{kind}/{identity}/override"
	fleetMetaRedact         = "POST /api/v1/devices/{deviceId}/notes/{noteId}/redact"
	fleetMetaGovernancePut  = "PUT /api/v1/governance/retention-policy"
	fleetMetaControlGet     = "GET /api/v1/command-analytics/user-origin/control"
	fleetMetaControlPut     = "PUT /api/v1/command-analytics/user-origin/control"
	fleetMetaAssigned       = "GET /api/v1/device-groups/{groupId}/assigned-items"
	fleetMetaADE            = "GET /api/v1/mdm/ade/minimum-os-refusals"
	fleetMetaLock           = "GET /api/v1/mdm/enrolments/{enrolmentId}/lock-readiness"
	fleetMetaDismiss        = "POST /api/v1/onboarding/dismiss"
	fleetMetaScheduleCreate = "POST /api/v1/report-schedules"
	fleetMetaScheduleUpdate = "PUT /api/v1/report-schedules/{scheduleId}"
	fleetMetaScheduleDelete = "DELETE /api/v1/report-schedules/{scheduleId}"
	fleetMetaRetentionPost  = "POST /api/v1/retention/policy"
	fleetMetaOIDCGet        = "GET /api/v1/oidc/connection"

	fleetMetaTaxonomyBase = "/api/v1/package-taxonomy/packages/formula/homebrew%2Fcore%2F"
)

type fleetMetaEmail struct{}

func (fleetMetaEmail) ReportEmailAvailability(context.Context) (bool, string) { return true, "" }

type fleetMetaOIDCAuthentication struct{}

func (fleetMetaOIDCAuthentication) Active(context.Context) (oidc.HTTPAuthentication, error) {
	return nil, oidc.ErrUnavailable
}
func (fleetMetaOIDCAuthentication) SignInConfigured(context.Context) (bool, error) { return false, nil }

var fleetMetaOIDCSecret = oidc.ClientSecretBinding{Reference: "secret://oidc/fleet-meta", VersionLocator: "version/1"}

type fleetMetaSecretKey struct{}

func (fleetMetaSecretKey) WithDEK(_ context.Context, use func([]byte) error) error {
	key := bytes.Repeat([]byte{0x5a}, 32)
	defer clear(key)
	return use(key)
}

// fleetMetaRetentionAppender is the production adapter: the runtime policy
// change lands as a shared audit event, which the audit appender links to the
// admitted agent use.
type fleetMetaRetentionAppender struct{ appender audit.Appender }

func (a fleetMetaRetentionAppender) AppendRuntimePolicyChanged(ctx context.Context, tx pgx.Tx, event retention.RuntimePolicyChangedEvent) error {
	entry, err := audit.NewRetentionPolicyChanged(event.ActorOwnerUserID.String(), event.Revision, event.OccurredAt)
	if err != nil {
		return err
	}
	return a.appender.Append(ctx, tx, entry)
}

// fleetMetaServices are the services the mounted routes use, kept so a test
// can call each with an admitted use directly.
type fleetMetaServices struct {
	taxonomy   *packagetaxonomy.Service
	meta       *devicemeta.Service
	governance *retentionpolicy.Service
	runtime    *retention.RuntimePolicyService
	control    *commandanalyticscontrol.Service
	assigned   *groups.AssignmentReader
	secrets    *endpointsecret.Service
	refusals   *aderefusal.Repository
	ade        *aderefusal.ReadService
	lock       *recoverylock.Service
	onboarding *onboarding.Service
	schedules  *report.ScheduleService
	oidc       *oidc.PostgresHTTPConfiguration
	provider   *httptest.Server

	assignedBytes uint64
}

func fleetMetaWire(t *testing.T, kit *agentKit, config *httpapi.RouterConfig) *fleetMetaServices {
	t.Helper()
	s := &fleetMetaServices{}
	var err error
	appender := audit.NewPostgresAppender()
	s.taxonomy = packagetaxonomy.NewService(kit.pool)
	config.PackageTaxonomy = &httpapi.PackageTaxonomyRoutesConfig{Sessions: kit.sessions, Reads: s.taxonomy, Writes: s.taxonomy, ExpectedOrigin: agentKitOrigin, ResponseBytes: 1 << 20}

	limits := devicemeta.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 16, CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 1024}
	if s.meta, err = devicemeta.NewService(kit.pool, limits); err != nil {
		t.Fatal(err)
	}
	config.DeviceMetadata = &httpapi.DeviceMetadataRoutesConfig{Sessions: kit.sessions, Service: s.meta, ExpectedOrigin: agentKitOrigin, Limits: limits}

	s.governance = retentionpolicy.NewService(kit.pool)
	config.ConfigurableRetention = &httpapi.ConfigurableRetentionRoutesConfig{Sessions: kit.sessions, Service: s.governance, ExpectedOrigin: agentKitOrigin}

	s.runtime = retention.NewRuntimePolicyService(kit.pool, fleetMetaRetentionAppender{appender})
	if err = s.runtime.Ensure(kit.ctx); err != nil {
		t.Fatal(err)
	}
	config.Retention = &retention.RuntimePolicyHTTPConfig{Sessions: agentFixtureRetentionSessions{kit.sessions}, Policy: s.runtime, ExpectedOrigin: agentKitOrigin}

	reportSessions, err := httpapi.NewReportBrowserSessions(kit.sessions, kit.pool)
	if err != nil {
		t.Fatal(err)
	}
	s.control = commandanalyticscontrol.NewService(kit.pool)
	config.CommandAnalyticsControl = &httpapi.CommandAnalyticsControlRoutesConfig{Sessions: reportSessions, Service: s.control, ExpectedOrigin: agentKitOrigin}

	// Device groups, and the assigned-items read over a real endpoint secret service.
	kit.withGroups(config)
	cipher, err := endpointsecret.NewAESGCMCipher(fleetMetaSecretKey{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if s.secrets, err = endpointsecret.NewService(kit.pool, cipher, endpointsecret.PostgresSessionAuthorizer{}); err != nil {
		t.Fatal(err)
	}
	// The assignment reader and the secret service share the published admin bounds.
	adminLimits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	const bound = 1 << 20
	groupService := groups.NewService(kit.pool, groups.Limits{PageItems: adminLimits.PageItems, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
		NameUTF8Bytes: adminLimits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: adminLimits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: adminLimits.PageItems})
	s.assigned = groups.NewAssignmentReader(groupService, s.secrets)
	config.DeviceGroups.Assignments = s.assigned
	config.DeviceGroups.ResponseBytes = adminLimits.ResponseBytes
	s.assignedBytes = adminLimits.ResponseBytes

	budget, err := machineinfo.OSVersionBudget()
	if err != nil {
		t.Fatal(err)
	}
	s.refusals = aderefusal.New(kit.pool, budget)
	if s.ade, err = aderefusal.NewReadService(s.refusals, "28.3"); err != nil {
		t.Fatal(err)
	}
	config.ADEMinimumRefusals = &httpapi.OwnerADEMinimumRefusalRoutesConfig{Sessions: kit.sessions, Service: s.ade, ExpectedOrigin: agentKitOrigin, ResponseBytes: bound}

	s.lock = recoverylock.NewService(kit.pool, nil, appender)
	config.MDMRecoveryLock = &httpapi.MDMRecoveryLockRoutesConfig{Sessions: kit.sessions, Service: s.lock, ExpectedOrigin: agentKitOrigin}

	s.onboarding = onboarding.NewService(kit.pool, appender)
	config.Onboarding = &httpapi.OnboardingRoutesConfig{Sessions: kit.sessions, ExpectedOrigin: agentKitOrigin, Service: s.onboarding}

	reportLimits := report.Limits{MaximumWindowSeconds: 86400, DefaultWindowSeconds: 3600, MaximumRowsPerReport: 100, MaximumExportBytes: 1048576, ScheduleCadenceMinimumSeconds: 60, DefaultScheduleCadenceSeconds: 3600, MaximumRecipientsPerSchedule: 5}
	generator, err := report.NewPostgreSQLGenerator(kit.pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	if s.schedules, err = report.NewScheduleService(kit.pool, reportLimits, fleetMetaEmail{}); err != nil {
		t.Fatal(err)
	}
	config.Reports = &report.HTTPConfig{Sessions: reportSessions, Generator: generator, Schedules: s.schedules, Limits: reportLimits, ExpectedOrigin: agentKitOrigin,
		GeneratedAt: func(*http.Request) (time.Time, error) { return time.Now().UTC(), nil }}

	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oidc.DiscoveryDocument{Issuer: provider.URL, AuthorizationEndpoint: provider.URL + "/authorize", TokenEndpoint: provider.URL + "/token", JWKSURI: provider.URL + "/jwks",
			ResponseTypesSupported: []string{"code"}, CodeChallengeMethodsSupport: []string{"S256"}, TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"}})
	}))
	t.Cleanup(provider.Close)
	s.provider = provider
	s.oidc = oidc.NewPostgresHTTPConfiguration(kit.pool)
	config.OIDC = &oidc.HTTPRoutesConfig{Sessions: kit.sessions, Configuration: s.oidc, Authentication: fleetMetaOIDCAuthentication{}, ExpectedOrigin: agentKitOrigin, SuccessRedirectPath: "/"}
	return s
}

func fleetMetaExec(kit *agentKit, sql string, args ...any) {
	kit.t.Helper()
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, sql, args...); err != nil {
		kit.t.Fatal(err)
	}
}

func fleetMetaStatus(t *testing.T, name string, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("%s: %d %s, want %d", name, w.Code, w.Body, want)
	}
}

func fleetMetaPackage(kit *agentKit, s *fleetMetaServices, token string) string {
	kit.t.Helper()
	if err := s.taxonomy.Upsert(kit.ctx, packagetaxonomy.PackageMetadata{Kind: "formula", TapKey: "homebrew/core", Token: token, Description: "Fleet metadata fixture", Homepage: "https://example.test/" + token}); err != nil {
		kit.t.Fatal(err)
	}
	return fleetMetaTaxonomyBase + token
}

// fleetMetaEmailIdentity seeds a report recipient: the verified address of a
// colleague's provider identity. A person has one current verified address, so
// each call seeds another colleague.
func fleetMetaEmailIdentity(kit *agentKit) string {
	kit.t.Helper()
	id, person := uuid.NewString(), uuid.NewString()
	fleetMetaExec(kit, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person`, person)
	index := sha256.Sum256([]byte(id))
	identity := testdb.EnsureIdentity(kit.ctx, kit.t, kit.pool, person)
	fleetMetaExec(kit, `INSERT INTO user_email_identities (id, user_id, blind_index_version, blind_index, nonce, ciphertext, tag, state, source, oidc_identity_id, created_at) VALUES ($1, $2, 1, $3, $4, $5, $6, 'verified', 'oidc', $7, clock_timestamp())`,
		id, person, index[:], make([]byte, 12), []byte("ciphertext"), make([]byte, 16), identity)
	return id
}

func fleetMetaEnrolment(kit *agentKit) string {
	kit.t.Helper()
	id, channel := uuid.NewString(), "fleet-meta-"+uuid.NewString()
	fleetMetaExec(kit, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,apple_silicon,authentication_generation) VALUES($1,'macos','Mac','macOS','15.1',true,$2)`, channel, uuid.New())
	fleetMetaExec(kit, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, id, channel)
	fleetMetaExec(kit, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	return id
}

// fleetMetaOIDCConnection replaces the fixture's connection with one the store
// writes, so its digest is the one the read verifies. The fixture's people keep
// their sign-ins: their identities move to it.
func fleetMetaOIDCConnection(kit *agentKit, s *fleetMetaServices) {
	kit.t.Helper()
	binding := oidc.ClientBinding{Issuer: s.provider.URL, ClientID: "fleet-meta-client", RedirectURI: "https://console.example.test/api/v1/auth/oidc/callback"}
	connection, err := oidc.NewDiscoveryAcquirer(s.provider.Client()).Acquire(kit.ctx, binding, fleetMetaOIDCSecret, false)
	if err != nil {
		kit.t.Fatalf("read OIDC provider metadata: %v", err)
	}
	fleetMetaExec(kit, `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE state='active'`)
	if _, err := oidc.NewConnectionConfigStore(kit.pool).Create(kit.ctx, connection); err != nil {
		kit.t.Fatalf("configure OIDC connection: %v", err)
	}
	fleetMetaExec(kit, `UPDATE oidc_connections SET trust_digest=sha256('fleet meta trust') WHERE state='active'`)
	fleetMetaExec(kit, `UPDATE oidc_identities i SET connection_id=c.id,issuer=c.issuer FROM oidc_connections c WHERE c.state='active'`)
}

// fleetMetaSameBody sends one read as the browser Owner and as the agent and
// requires one status and one body.
func fleetMetaSameBody(t *testing.T, kit *agentKit, name, route, path string) string {
	t.Helper()
	browser := kit.console("GET", path, "", "")
	fleetMetaStatus(t, name+" as the browser Owner", browser, 200)
	agent := kit.bearer(kit.grant.Secret, "GET", path, "", "")
	fleetMetaStatus(t, name+" as the agent", agent, 200)
	if browser.Body.String() != agent.Body.String() {
		t.Fatalf("%s: agent body %s differs from the browser Owner's %s", name, agent.Body, browser.Body)
	}
	kit.lastUse(route)
	return agent.Body.String()
}

// fleetMetaUse is one delegated service call: prepare seeds fresh state and
// returns the call, which takes an admitted use. Each is run once before
// revocation and once after it.
type fleetMetaUse struct {
	name       string
	route      string
	capability authz.Capability
	tables     []string
	prepare    func() func(context.Context, auth.Session) error
	refused    error
	// request reaches the route with a body of the right shape, whose
	// admission fails first for a revoked or demoted grant.
	method, path, body, key string
}

func TestFleetMetaAgentGrantDelegatesMetadataGovernanceReportsAndReads(t *testing.T) {
	t.Parallel()
	var s *fleetMetaServices
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) { s = fleetMetaWire(t, kit, config) })
	ctx, pool := kit.ctx, kit.pool

	t.Run("package tag overrides", func(t *testing.T) {
		browser, agent := fleetMetaPackage(kit, s, "browser-client"), fleetMetaPackage(kit, s, "agent-client")
		body := `{"tags":["communication"]}`
		kit.same("set override", "PUT", browser+"/override", agent+"/override", body, body, "", 200)
		kit.domainEvent(fleetMetaTaxonomyPut, "package.taxonomy.override.changed", "")
		var overrides int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM package_taxonomy_overrides`).Scan(&overrides); err != nil || overrides != 2 {
			t.Fatalf("overrides after both sets: %d (%v), want 2", overrides, err)
		}
		kit.same("clear override", "DELETE", browser+"/override", agent+"/override", "", "", "", 200)
		kit.domainEvent(fleetMetaTaxonomyDelete, "package.taxonomy.override.changed", "")
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM package_taxonomy_overrides`).Scan(&overrides); err != nil || overrides != 0 {
			t.Fatalf("overrides after both clears: %d (%v), want 0", overrides, err)
		}
	})

	t.Run("note redaction", func(t *testing.T) {
		device := kit.device()
		note := func() string {
			receipt, err := s.meta.CreateNote(ctx, kit.owner, device, "note-"+uuid.NewString(), devicemeta.NoteCreateInput{Body: "internal repair context"})
			if err != nil {
				t.Fatal(err)
			}
			return receipt.SubjectID
		}
		browser, agent := note(), note()
		kit.same("redact note", "POST", "/api/v1/devices/"+device+"/notes/"+browser+"/redact", "/api/v1/devices/"+device+"/notes/"+agent+"/redact", "", "", "redact-key-0000001", 200)
		for _, check := range []struct {
			note string
			want any
		}{{agent, kit.lastUse(fleetMetaRedact)}, {browser, nil}} {
			var use *uuid.UUID
			if err := pool.QueryRow(ctx, `SELECT agent_use_id FROM device_metadata_mutation_receipts WHERE subject_id=$1 AND action='note.redact'`, check.note).Scan(&use); err != nil {
				t.Fatal(err)
			}
			if check.want == nil && use != nil || check.want != nil && (use == nil || *use != check.want) {
				t.Fatalf("redaction receipt of %s carries use %v, want %v", check.note, use, check.want)
			}
		}
		var bodies int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM device_operator_note_revisions WHERE entry_id=ANY($1) AND body IS NOT NULL`, []string{browser, agent}).Scan(&bodies); err != nil || bodies != 0 {
			t.Fatalf("note bodies left after both redactions: %d (%v)", bodies, err)
		}
	})

	t.Run("retention and exact-Owner analytics control writes are attributed", func(t *testing.T) {
		governance, err := s.governance.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		runtime, err := s.runtime.ReadForOwner(ctx, kit.owner.UserID, kit.owner.ID)
		if err != nil {
			t.Fatal(err)
		}
		governanceBody := func(revision, days uint64) string {
			return fmt.Sprintf(`{"expectedRevision":%d,"reason":"fleet metadata fixture","confirmShortening":true,"changes":{"command-output":%d}}`, revision, days)
		}
		runtimeBody := func(revision, days uint64) string {
			return fmt.Sprintf(`{"expectedRevision":%d,"rawEvidenceRetentionDays":%d,"historyRetentionDays":%d,"maintenanceCadenceSeconds":%d,"maintenanceBatchSize":%d}`,
				revision, days, runtime.HistoryRetentionDays, runtime.MaintenanceCadenceSeconds, runtime.MaintenanceBatchSize)
		}
		const governancePath, runtimePath = "/api/v1/governance/retention-policy", "/api/v1/retention/policy"
		fleetMetaStatus(t, "browser Owner governance change", kit.console("PUT", governancePath, governanceBody(governance.Revision, 100), "browser-gov-key-00001"), 200)
		fleetMetaStatus(t, "browser Owner runtime update", kit.console("POST", runtimePath, runtimeBody(runtime.Revision, runtime.RawEvidenceRetentionDays+1), "browser-ret-key-00001"), 200)
		fleetMetaStatus(t, "agent governance change", kit.bearer(kit.grant.Secret, "PUT", governancePath, governanceBody(governance.Revision+1, 99), "agent-gov-key-000001"), 200)
		kit.domainEvent(fleetMetaGovernancePut, string(audit.RetentionPolicyChanged), "")
		fleetMetaStatus(t, "agent runtime update", kit.bearer(kit.grant.Secret, "POST", runtimePath, runtimeBody(runtime.Revision+1, runtime.RawEvidenceRetentionDays+2), "agent-ret-key-000001"), 200)
		kit.domainEvent(fleetMetaRetentionPost, string(audit.RetentionPolicyChanged), "")
		effective, err := s.governance.Current(ctx)
		if days := effective.Item("command-output").RetentionDays; err != nil || effective.Revision != governance.Revision+2 || days == nil || *days != 99 {
			t.Fatalf("agent governance update: %+v (%v), want the new revision and 99 days", effective, err)
		}
		scheduled, err := s.runtime.ReadForOwner(ctx, kit.owner.UserID, kit.owner.ID)
		if err != nil || scheduled.Revision != runtime.Revision+2 || scheduled.RawEvidenceRetentionDays != runtime.RawEvidenceRetentionDays+2 {
			t.Fatalf("agent runtime update: %+v (%v), want the new revision and raw evidence window", scheduled, err)
		}

		enabled, err := s.control.UserOriginEnabled(ctx, kit.owner.UserID, kit.owner.ID)
		if err != nil {
			t.Fatal(err)
		}
		const controlPath = "/api/v1/command-analytics/user-origin/control"
		fleetMetaStatus(t, "browser Owner control change", kit.console("PUT", controlPath, fmt.Sprintf(`{"enabled":%t}`, !enabled), ""), 204)
		fleetMetaStatus(t, "issuing Owner control change", kit.bearer(kit.grant.Secret, "PUT", controlPath, fmt.Sprintf(`{"enabled":%t}`, enabled), ""), 204)
		kit.domainEvent(fleetMetaControlPut, string(audit.UserOriginControlUpdated), "")
		// Reading the control stays delegated.
		fleetMetaSameBody(t, kit, "read control", fleetMetaControlGet, "/api/v1/command-analytics/user-origin/control")
	})

	t.Run("assigned items never show an agent endpoint secrets", func(t *testing.T) {
		group := kit.group("Fleet metadata group")
		secret, err := s.secrets.Set(ctx, kit.owner, endpointsecret.SetInput{DisplayName: "Fleet metadata secret", EnvironmentVariableName: "FLEET_META_TOKEN", Value: "synthetic-fleet-meta-value", Targets: endpointsecret.Target{GroupIDs: []string{group}}})
		if err != nil {
			t.Fatalf("seed endpoint secret targeting the group: %v", err)
		}
		path := "/api/v1/device-groups/" + group + "/assigned-items"
		browser := kit.console("GET", path, "", "")
		fleetMetaStatus(t, "browser Owner read", browser, 200)
		var seen groups.AssignedItems
		kit.decode(browser, &seen)
		if seen.Restricted || len(seen.Items) != 1 || seen.Items[0].Kind != "endpoint-secret" || seen.Items[0].ID != secret.ID {
			t.Fatalf("the browser Owner sees %+v, want the endpoint secret unrestricted", seen)
		}
		agent := kit.bearer(kit.grant.Secret, "GET", path, "", "")
		fleetMetaStatus(t, "agent read", agent, 200)
		var restricted groups.AssignedItems
		kit.decode(agent, &restricted)
		if !restricted.Restricted || restricted.GroupID != group {
			t.Fatalf("the agent sees %+v, want a restricted list", restricted)
		}
		for _, item := range restricted.Items {
			if item.Kind == "endpoint-secret" {
				t.Fatalf("the agent sees endpoint secret metadata %+v", item)
			}
		}
		for _, leaked := range []string{secret.ID, "Fleet metadata secret", "FLEET_META_TOKEN", "synthetic-fleet-meta-value"} {
			if strings.Contains(agent.Body.String(), leaked) {
				t.Fatalf("the agent response carries endpoint secret detail %q", leaked)
			}
		}
		kit.lastUse(fleetMetaAssigned)
	})

	t.Run("ADE minimum OS refusals", func(t *testing.T) {
		if _, err := s.refusals.Record(ctx, aderefusal.Input{Reason: aderefusal.OSVersionUnavailable, MinimumOS: "27.1"}); err != nil {
			t.Fatal(err)
		}
		if body := fleetMetaSameBody(t, kit, "read refusals", fleetMetaADE, "/api/v1/mdm/ade/minimum-os-refusals"); !strings.Contains(body, "27.1") {
			t.Fatalf("refusals body %s lacks the recorded refusal", body)
		}
	})

	t.Run("lock readiness", func(t *testing.T) {
		enrolment := fleetMetaEnrolment(kit)
		if body := fleetMetaSameBody(t, kit, "read lock readiness", fleetMetaLock, "/api/v1/mdm/enrolments/"+enrolment+"/lock-readiness"); strings.Contains(body, "secret") {
			t.Fatalf("lock readiness body %s", body)
		}
	})

	t.Run("onboarding dismissal", func(t *testing.T) {
		// Dismissal happens once, so each twin starts from an undismissed checklist.
		const path = "/api/v1/onboarding/dismiss"
		fleetMetaExec(kit, `DELETE FROM onboarding_checklist_state`)
		fleetMetaStatus(t, "browser Owner dismissal", kit.console("POST", path, "", ""), 204)
		fleetMetaExec(kit, `DELETE FROM onboarding_checklist_state`)
		fleetMetaStatus(t, "agent dismissal", kit.bearer(kit.grant.Secret, "POST", path, "", ""), 204)
		kit.domainEvent(fleetMetaDismiss, "", "")
		// Dismissing again is the same result for both.
		fleetMetaStatus(t, "browser Owner repeat", kit.console("POST", path, "", ""), 204)
		fleetMetaStatus(t, "agent repeat", kit.bearer(kit.grant.Secret, "POST", path, "", ""), 204)
	})

	t.Run("report schedules", func(t *testing.T) {
		recipient := fleetMetaEmailIdentity(kit)
		input := func(cadence uint64, expected string) string {
			updated := ""
			if expected != "" {
				updated = `,"expectedUpdatedAt":"` + expected + `"`
			}
			return fmt.Sprintf(`{"types":["compliance-posture"],"windowSeconds":3600,"cadenceSeconds":%d,"recipientEmailIdentityIds":["%s"]%s}`, cadence, recipient, updated)
		}
		type view struct{ ID, UpdatedAt string }
		create := func(secret, key string) view {
			var w *httptest.ResponseRecorder
			if secret == "" {
				w = kit.console("POST", "/api/v1/report-schedules", input(3600, ""), key)
			} else {
				w = kit.bearer(secret, "POST", "/api/v1/report-schedules", input(3600, ""), key)
			}
			if w.Code != 200 && w.Code != 201 {
				t.Fatalf("create schedule: %d %s", w.Code, w.Body)
			}
			var created struct {
				ID        string `json:"id"`
				UpdatedAt string `json:"updatedAt"`
			}
			kit.decode(w, &created)
			return view{created.ID, created.UpdatedAt}
		}
		browser, agent := create("", "browser-create-key-001"), create(kit.grant.Secret, "agent-create-key-0001")
		kit.attributed(fleetMetaScheduleCreate, agent.ID)
		update := func(secret, key string, v view) {
			path := "/api/v1/report-schedules/" + v.ID
			w := (func() *httptest.ResponseRecorder {
				if secret == "" {
					return kit.console("PUT", path, input(7200, v.UpdatedAt), key)
				}
				return kit.bearer(secret, "PUT", path, input(7200, v.UpdatedAt), key)
			})()
			fleetMetaStatus(t, "update schedule", w, 200)
		}
		update("", "browser-update-key-001", browser)
		update(kit.grant.Secret, "agent-update-key-0001", agent)
		kit.attributed(fleetMetaScheduleUpdate, agent.ID)
		kit.same("delete schedule", "DELETE", "/api/v1/report-schedules/"+browser.ID, "/api/v1/report-schedules/"+agent.ID, "", "", "delete-key-00000001", 204)
		kit.attributed(fleetMetaScheduleDelete, agent.ID)
		var live int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM report_schedules WHERE deleted_at IS NULL`).Scan(&live); err != nil || live != 0 {
			t.Fatalf("schedules left after both deletes: %d (%v)", live, err)
		}
	})

	t.Run("OIDC connection read", func(t *testing.T) {
		fleetMetaOIDCConnection(kit, s)
		body := fleetMetaSameBody(t, kit, "read connection", fleetMetaOIDCGet, "/api/v1/oidc/connection")
		for _, leaked := range []string{"secret://", "version/1", "clientSecret"} {
			if strings.Contains(body, leaked) {
				t.Fatalf("connection body %s carries %q", body, leaked)
			}
		}
		if !strings.Contains(body, "secretReferenceConfigured") {
			t.Fatalf("connection body %s", body)
		}
	})

	// Each service rechecks the grant in its own transaction: an admitted use
	// succeeds before revocation and is refused after it, changing nothing.
	owner := kit.owner.UserID
	reportInput := func() report.ScheduleInput {
		return report.ScheduleInput{Types: []report.Type{report.CompliancePosture}, WindowSeconds: 3600, CadenceSeconds: 3600, RecipientEmailIdentityIDs: []string{fleetMetaEmailIdentity(kit)}}
	}
	seedSchedule := func() report.ScheduleView {
		view, err := s.schedules.Create(ctx, owner, kit.owner.ID, "seed-"+uuid.NewString(), reportInput())
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	seedOverride := func() packagetaxonomy.PackageRef {
		token := "svc-" + uuid.NewString()[:8]
		fleetMetaPackage(kit, s, token)
		return packagetaxonomy.PackageRef{Kind: "formula", TapKey: "homebrew/core", Token: token}
	}
	uses := []fleetMetaUse{
		{name: "set override", route: fleetMetaTaxonomyPut, capability: packagetaxonomy.OverrideCapability, refused: packagetaxonomy.ErrForbidden,
			tables: []string{"package_taxonomy_overrides", "audit_events", "api_agent_domain_events"},
			method: "PUT", path: fleetMetaTaxonomyBase + "browser-client/override", body: `{"tags":["security"]}`,
			prepare: func() func(context.Context, auth.Session) error {
				ref := seedOverride()
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.taxonomy.SetOverrideForOwner(ctx, session, ref, []string{"security"})
					return err
				}
			}},
		{name: "clear override", route: fleetMetaTaxonomyDelete, capability: packagetaxonomy.OverrideCapability, refused: packagetaxonomy.ErrForbidden,
			tables: []string{"package_taxonomy_overrides", "audit_events", "api_agent_domain_events"},
			method: "DELETE", path: fleetMetaTaxonomyBase + "browser-client/override",
			prepare: func() func(context.Context, auth.Session) error {
				ref := seedOverride()
				if _, err := s.taxonomy.SetOverrideForOwner(ctx, kit.owner, ref, []string{"security"}); err != nil {
					t.Fatal(err)
				}
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.taxonomy.ClearOverrideForOwner(ctx, session, ref)
					return err
				}
			}},
		{name: "redact note", route: fleetMetaRedact, capability: authz.FleetMetadataRedact, refused: devicemeta.ErrForbidden,
			tables: []string{"device_operator_note_entries", "device_operator_note_revisions", "device_metadata_mutation_receipts"},
			method: "POST", path: "/api/v1/devices/" + uuid.NewString() + "/notes/" + uuid.NewString() + "/redact", key: "redact-key-0000002",
			prepare: func() func(context.Context, auth.Session) error {
				device := kit.device()
				receipt, err := s.meta.CreateNote(ctx, kit.owner, device, "note-"+uuid.NewString(), devicemeta.NoteCreateInput{Body: "internal repair context"})
				if err != nil {
					t.Fatal(err)
				}
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.meta.RedactNote(ctx, session, device, receipt.SubjectID, "redact-"+uuid.NewString())
					return err
				}
			}},
		{name: "control read", route: fleetMetaControlGet, capability: commandanalyticscontrol.ReadCapability, refused: auth.ErrOwnerSessionForbidden,
			tables: []string{"command_analytics_user_origin_control"}, method: "GET", path: "/api/v1/command-analytics/user-origin/control",
			prepare: func() func(context.Context, auth.Session) error {
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.control.UserOriginEnabled(ctx, session.UserID, "")
					return err
				}
			}},
		{name: "assigned items", route: fleetMetaAssigned, capability: authz.DeviceGroupsRead, refused: groups.ErrForbidden,
			tables: []string{"audit_events", "device_groups"}, method: "GET", path: "/api/v1/device-groups/" + uuid.NewString() + "/assigned-items",
			prepare: func() func(context.Context, auth.Session) error {
				group := kit.group("Service group " + uuid.NewString()[:8])
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.assigned.ReadAssignedItems(ctx, session, group, groups.AssignmentRuntimes{}, s.assignedBytes)
					return err
				}
			}},
		{name: "ADE refusals", route: fleetMetaADE, capability: authz.FleetRead, refused: aderefusal.ErrForbidden,
			tables: []string{"audit_events"}, method: "GET", path: "/api/v1/mdm/ade/minimum-os-refusals",
			prepare: func() func(context.Context, auth.Session) error {
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.ade.List(ctx, session)
					return err
				}
			}},
		{name: "lock readiness", route: fleetMetaLock, capability: authz.FleetRead, refused: recoverylock.ErrForbidden,
			tables: []string{"audit_events"}, method: "GET", path: "/api/v1/mdm/enrolments/" + uuid.NewString() + "/lock-readiness",
			prepare: func() func(context.Context, auth.Session) error {
				enrolment := uuid.MustParse(fleetMetaEnrolment(kit))
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.lock.Readiness(ctx, session, enrolment)
					return err
				}
			}},
		{name: "onboarding dismissal", route: fleetMetaDismiss, capability: onboarding.DismissCapability, refused: onboarding.ErrForbidden,
			tables: []string{"onboarding_checklist_state", "audit_events", "api_agent_domain_events"}, method: "POST", path: "/api/v1/onboarding/dismiss",
			prepare: func() func(context.Context, auth.Session) error {
				fleetMetaExec(kit, `DELETE FROM onboarding_checklist_state`)
				return func(ctx context.Context, session auth.Session) error { return s.onboarding.Dismiss(ctx, session) }
			}},
		{name: "create schedule", route: fleetMetaScheduleCreate, capability: authz.ReportsManage, refused: report.ErrForbidden,
			tables: []string{"report_schedules", "report_schedule_types", "report_schedule_recipients", "report_schedule_mutation_receipts", "api_agent_resource_effects"},
			method: "POST", path: "/api/v1/report-schedules", key: "schedule-key-00000002",
			body: `{"types":["compliance-posture"],"windowSeconds":3600,"cadenceSeconds":3600,"recipientEmailIdentityIds":["` + uuid.NewString() + `"]}`,
			prepare: func() func(context.Context, auth.Session) error {
				in := reportInput()
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.schedules.Create(ctx, session.UserID, "", "svc-"+uuid.NewString(), in)
					return err
				}
			}},
		{name: "update schedule", route: fleetMetaScheduleUpdate, capability: authz.ReportsManage, refused: report.ErrForbidden,
			tables: []string{"report_schedules", "report_schedule_types", "report_schedule_recipients", "report_schedule_mutation_receipts", "api_agent_resource_effects"},
			method: "PUT", path: "/api/v1/report-schedules/" + uuid.NewString(), key: "schedule-key-00000003",
			body: `{"types":["compliance-posture"],"windowSeconds":3600,"cadenceSeconds":3600,"recipientEmailIdentityIds":["` + uuid.NewString() + `"],"expectedUpdatedAt":"2026-01-01T00:00:00Z"}`,
			prepare: func() func(context.Context, auth.Session) error {
				seeded := seedSchedule()
				in := reportInput()
				in.CadenceSeconds = 7200
				in.ExpectedUpdatedAt = seeded.UpdatedAt.UTC().Format(time.RFC3339Nano)
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.schedules.Update(ctx, session.UserID, "", "svc-"+uuid.NewString(), seeded.ID, in)
					return err
				}
			}},
		{name: "delete schedule", route: fleetMetaScheduleDelete, capability: authz.ReportsManage, refused: report.ErrForbidden,
			tables: []string{"report_schedules", "report_schedule_mutation_receipts", "api_agent_resource_effects"},
			method: "DELETE", path: "/api/v1/report-schedules/" + uuid.NewString(), key: "schedule-key-00000004",
			prepare: func() func(context.Context, auth.Session) error {
				seeded := seedSchedule()
				return func(ctx context.Context, session auth.Session) error {
					return s.schedules.Delete(ctx, session.UserID, "", "svc-"+uuid.NewString(), seeded.ID)
				}
			}},
		{name: "OIDC connection", route: fleetMetaOIDCGet, capability: authz.AccessRead, refused: oidc.ErrHTTPForbidden,
			tables: []string{"oidc_connections", "audit_events"}, method: "GET", path: "/api/v1/oidc/connection",
			prepare: func() func(context.Context, auth.Session) error {
				return func(ctx context.Context, session auth.Session) error {
					_, err := s.oidc.Get(ctx, session)
					return err
				}
			}},
	}
	type admitted struct {
		ctx     context.Context
		session auth.Session
		run     func(context.Context, auth.Session) error
	}
	before := make([]admitted, len(uses))
	for i, use := range uses {
		before[i].run = use.prepare()
		before[i].ctx, before[i].session = kit.admit(use.route, use.capability)
		if err := before[i].run(before[i].ctx, before[i].session); err != nil {
			t.Errorf("%s with an admitted use before revocation: %v", use.name, err)
		}
	}
	kit.revoke()
	for i, use := range uses {
		run := use.prepare()
		snapshot := kit.snapshot(use.tables...)
		if err := run(before[i].ctx, before[i].session); !errors.Is(err, use.refused) {
			t.Errorf("%s with a revoked grant's admitted use: %v, want %v", use.name, err, use.refused)
		}
		kit.unchanged(snapshot)
	}
	// The revoked bearer is refused at every route.
	for _, use := range uses {
		if w := kit.bearer(kit.grant.Secret, use.method, use.path, use.body, use.key); w.Code != 401 {
			t.Errorf("revoked grant %s: %d, want 401", use.route, w.Code)
		}
	}
	// An issuer disabled or demoted from Owner ends the grant: 403, no change.
	var tables []string
	for _, use := range uses {
		tables = append(tables, use.tables...)
	}
	unique := map[string]bool{}
	var distinct []string
	for _, table := range tables {
		if !unique[table] {
			unique[table] = true
			distinct = append(distinct, table)
		}
	}
	snapshot := kit.snapshot(distinct...)
	for _, lost := range kit.lostOwnerGrants() {
		for _, use := range uses {
			if w := kit.bearer(lost.Secret, use.method, use.path, use.body, use.key); w.Code != 403 {
				t.Errorf("%s with a grant whose issuer lost the Owner role: %d %s, want 403", use.route, w.Code, w.Body)
			}
		}
	}
	kit.unchanged(snapshot)
}
