package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

type failingPostureSweeper struct {
	calls  atomic.Int32
	cancel context.CancelFunc
}

func (sweeper *failingPostureSweeper) Sweep(context.Context) (int, error) {
	if sweeper.calls.Add(1) == 3 {
		sweeper.cancel()
	}
	return 0, errors.New("row value 11111111-1111-4111-8111-111111111111")
}

// A failing sweep never stops the maintenance runtime and never logs the
// error text; it retries on the next tick until the context ends.
func TestPostureSweepRunnerRetriesAFailureWithoutLoggingIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sweeper := &failingPostureSweeper{cancel: cancel}
	var logs bytes.Buffer
	runner := postureSweepRunner{sweeper: sweeper, cadence: time.Millisecond, logger: slog.New(slog.NewTextHandler(&logs, nil))}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("Run = %v", err)
	}
	if sweeper.calls.Load() < 3 {
		t.Fatalf("sweeps = %d", sweeper.calls.Load())
	}
	if strings.Contains(logs.String(), "11111111") || !strings.Contains(logs.String(), "posture sweep failed") {
		t.Fatalf("logs = %s", logs.String())
	}
	if err := (postureSweepRunner{}).Run(context.Background()); err == nil {
		t.Fatal("a runner without a sweeper ran")
	}
}

func TestPosturePoliciesAreServedWithoutMDM(t *testing.T) {
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	transport := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	pool := harness.ApplicationPool()
	routes, _, err := newPostureRuntime(config.Config{PublicOrigin: firstOwnerOrigin}, pool, auth.NewStore(pool), adminapi.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(router *httpapi.RouterConfig) { router.Posture = routes })
	owner := console.signIn(oidcOnlySubject)
	var policies posture.CheckPolicyList
	if status := console.call(owner, http.MethodGet, "/api/v1/posture/check-policies", "", &policies); status != http.StatusOK {
		t.Fatalf("check policies without MDM = %d", status)
	}
	for _, platform := range policies.Platforms {
		if platform.Platform == "macos" && len(platform.Checks) != 0 {
			return
		}
	}
	t.Fatal("the check policies route provided no macOS checks")
}

// A shipped security benchmark that no longer matches the product is not a
// reason to stop: on main's own constructors, router and HTTP server, the server
// starts, posture and its sweep work, and the catalogue names the refusal.
func TestADriftedBenchmarkReleaseDoesNotStopTheServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	transport := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })

	reviewed := posture.MacOSPolicy.Version
	posture.MacOSPolicy.Version++
	t.Cleanup(func() { posture.MacOSPolicy.Version = reviewed })
	var logs bytes.Buffer
	pool := harness.ApplicationPool()
	process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}}
	routes, sweep, err := newPostureRuntime(process, pool, auth.NewStore(pool), adminapi.Limits{}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil || routes == nil || routes.Benchmarks == nil {
		t.Fatalf("newPostureRuntime = %+v, %v", routes, err)
	}
	wantRefusals := []benchmark.RefusedRelease{
		{Name: "800-53r5_moderate_macos_27.0", Code: benchmark.RefusedPostureBinding},
		{Name: "800-171_macos_27.0", Code: benchmark.RefusedPostureBinding},
		{Name: "disa_stig_macos_27.0", Code: benchmark.RefusedPostureBinding},
	}
	for _, want := range wantRefusals {
		if !strings.Contains(logs.String(), "release="+want.Name+" code="+want.Code) {
			t.Errorf("logs = %s, missing refusal for %s", logs.String(), want.Name)
		}
	}

	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(router *httpapi.RouterConfig) { router.Posture = routes })
	owner := console.signIn(oidcOnlySubject)
	if status := console.call(owner, http.MethodGet, "/api/v1/posture/devices", "", nil); status != http.StatusOK {
		t.Errorf("posture = %d", status)
	}
	var catalogue struct {
		Releases        []json.RawMessage          `json:"releases"`
		RefusedReleases []benchmark.RefusedRelease `json:"refusedReleases"`
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/posture/benchmarks", "", &catalogue); status != http.StatusOK {
		t.Fatalf("benchmarks = %d", status)
	}
	if len(catalogue.Releases) != 0 || !slices.Equal(catalogue.RefusedReleases, wantRefusals) {
		t.Errorf("catalogue = %+v", catalogue)
	}
	runner, ok := sweep.(postureSweepRunner)
	if !ok {
		t.Fatalf("sweep = %T", sweep)
	}
	if _, err := runner.sweeper.Sweep(ctx); err != nil {
		t.Errorf("Sweep = %v", err)
	}
}

func TestPostureRemediationSweepRunsWithoutMDM(t *testing.T) {
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	transport := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	pool := harness.ApplicationPool()
	routes, sweep, err := newPostureRuntime(config.Config{PublicOrigin: firstOwnerOrigin}, pool, auth.NewStore(pool), adminapi.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if routes.Benchmarks != nil {
		t.Fatalf("routes.Benchmarks = %v, want nil without MDM", routes.Benchmarks)
	}
	runner, ok := sweep.(postureSweepRunner)
	if !ok {
		t.Fatalf("sweep without MDM = %T, want postureSweepRunner", sweep)
	}
	if runner.cadence <= 0 || runner.logger == nil {
		t.Fatalf("postureSweepRunner missing cadence or logger: %+v", runner)
	}

	scripts := managedscript.NewService(pool)
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(router *httpapi.RouterConfig) {
		router.Posture = routes
		router.ManagedScripts = &httpapi.ManagedScriptRoutesConfig{
			Sessions:       auth.NewStore(pool),
			Service:        scripts,
			ExpectedOrigin: firstOwnerOrigin,
			RequestBytes:   managedscript.RequestBytes(),
		}
	})
	owner := console.signIn(oidcOnlySubject)

	var ownerUserID, ownerSessionID string
	if err := pool.QueryRow(ctx, `SELECT user_id::text, id::text FROM sessions ORDER BY created_at DESC LIMIT 1`).Scan(&ownerUserID, &ownerSessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO runtime_settings(key, value, revision, updated_by_user_id, updated_by_session_id, updated_at)
		VALUES('notifications.endpointStoppedReportingSeconds', '86400'::jsonb, 1, $1, $2, clock_timestamp())
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=runtime_settings.revision+1, updated_by_user_id=EXCLUDED.updated_by_user_id, updated_by_session_id=EXCLUDED.updated_by_session_id, updated_at=EXCLUDED.updated_at`,
		ownerUserID, ownerSessionID); err != nil {
		t.Fatal(err)
	}

	macID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix, first_authoritative_activity_at, last_seen_at)
		VALUES($1, 'Agent-only Mac', 'test', 'active', $2, now()-interval '3 days', 'macos', '/opt/homebrew', now()-interval '2 days', now()-interval '2 days')`,
		macID, ownerUserID); err != nil {
		t.Fatal(err)
	}
	groupID := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `WITH created AS (
		INSERT INTO device_groups(id, name, current_revision, created_by_user_id, created_at, updated_at)
		VALUES($1, 'Agent-only Macs', 1, $2, clock_timestamp(), clock_timestamp()) RETURNING id
	) INSERT INTO device_group_revisions(group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at)
	SELECT id, 1, 'Agent-only Macs', $3, $2, clock_timestamp() FROM created`, groupID, ownerUserID, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id, added_revision, endpoint_id) VALUES($1, 1, $2)`, groupID, macID); err != nil {
		t.Fatal(err)
	}

	var createdScript struct {
		ID             string `json:"id"`
		LatestRevision int64  `json:"latestRevision"`
	}
	createResp := console.browserRequest(owner, http.MethodPost, "/api/v1/scripts", `{"name":"Fix agent","interpreter":"zsh","executionContext":"root","body":"echo fix","parameters":[],"timeoutMilliseconds":10000,"outputBytesPerStream":4096}`)
	if createResp.Code != http.StatusCreated {
		t.Fatalf("create script = %d %s", createResp.Code, createResp.Body.String())
	}
	if err := json.Unmarshal(createResp.Body.Bytes(), &createdScript); err != nil {
		t.Fatal(err)
	}
	assignBody, err := json.Marshal(map[string]any{
		"assignments": []map[string]any{{
			"groupId":          groupID.String(),
			"frequency":        "on-demand",
			"retryCount":       0,
			"approvedRevision": createdScript.LatestRevision,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if status := console.call(owner, http.MethodPut, "/api/v1/scripts/"+createdScript.ID+"/assignments", string(assignBody), nil); status != http.StatusOK {
		t.Fatalf("approve script = %d", status)
	}
	var approvalID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM managed_script_assignments WHERE script_id=$1 AND removed_at IS NULL AND approved_revision=$2 LIMIT 1`, createdScript.ID, createdScript.LatestRevision).Scan(&approvalID); err != nil {
		t.Fatal(err)
	}

	policyBody, err := json.Marshal(map[string]any{
		"name":      "Agent-only remediation policy",
		"platform":  "macos",
		"ruleIds":   []string{"agent-reporting"},
		"groupIds":  []string{groupID.String()},
		"graceDays": 0,
		"remediationScript": map[string]any{
			"scriptId":             createdScript.ID,
			"scriptRevision":       createdScript.LatestRevision,
			"approvalAssignmentId": approvalID,
			"retryCap":             1,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var createdPolicy struct {
		Policy posture.CheckPolicy `json:"policy"`
	}
	if status := console.call(owner, http.MethodPost, "/api/v1/posture/check-policies", string(policyBody), &createdPolicy); status != http.StatusOK {
		t.Fatalf("create check policy = %d", status)
	}

	// Run the returned production serviceRunner until it queues the remediation request.
	runCtx, stopRunner := context.WithCancel(ctx)
	runErr := make(chan error, 1)
	go func() {
		runErr <- sweep.Run(runCtx)
	}()
	deadline := time.Now().Add(15 * time.Second)
	var queued int
	for time.Now().Before(deadline) {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM managed_script_run_requests WHERE remediation_policy_id=$1 AND device_id=$2 AND attempt=0 AND completed_at IS NULL`, createdPolicy.Policy.ID, macID).Scan(&queued); err != nil {
			stopRunner()
			t.Fatal(err)
		}
		if queued == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	stopRunner()
	if err := <-runErr; err != nil {
		t.Fatalf("sweep.Run = %v", err)
	}
	if queued != 1 {
		t.Fatalf("queued remediation requests without MDM = %d, want 1", queued)
	}
}
