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

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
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
