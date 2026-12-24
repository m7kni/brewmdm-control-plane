package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func nodeFingerprintConfig() config.Config {
	return config.Config{ // #nosec G101 -- synthetic connection string without a password.
		HTTPAddr:                  "127.0.0.1:8080",
		PublicOrigin:              "https://control.example.test",
		WebAuthnRPID:              "control.example.test",
		DatabaseURL:               "postgres://app@db.example.test/brewmdm",
		ReleaseVersion:            "1.2.3",
		Environment:               config.Environment("production"),
		DEKWrappingKeyVersion:     2,
		OIDCClientSecretReference: "store/oidc/client-secret",
		MDMAssetKeyReference:      "store/mdm/asset-key",
		MDM: &config.MDMConfig{
			AssetOrigin:  "https://assets.example.test",
			DeviceOrigin: "https://devices.example.test",
		},
	}
}

func TestNodeConfigFingerprintCoversSharedSettingsAndNothingOfTheHost(t *testing.T) {
	t.Parallel()
	base := nodeConfigFingerprint(nodeFingerprintConfig())
	if again := nodeConfigFingerprint(nodeFingerprintConfig()); again != base {
		t.Fatal("the fingerprint of one configuration is not stable")
	}
	// Two nodes of one deployment differ in these, and still match.
	for name, change := range map[string]func(*config.Config){
		"listen address":   func(process *config.Config) { process.HTTPAddr = "127.0.0.1:9090" },
		"database address": func(process *config.Config) { process.DatabaseURL = "postgres://app@other.example.test/brewmdm" },
		"release":          func(process *config.Config) { process.ReleaseVersion = "1.2.4" },
		"package root":     func(process *config.Config) { process.EndpointUpdatePackageRoot = "/mnt/packages" },
	} {
		process := nodeFingerprintConfig()
		change(&process)
		if nodeConfigFingerprint(process) != base {
			t.Errorf("a different %s changed the fingerprint", name)
		}
	}
	// These must be the same on every node.
	for name, change := range map[string]func(*config.Config){
		"public origin":         func(process *config.Config) { process.PublicOrigin = "https://other.example.test" },
		"relying party":         func(process *config.Config) { process.WebAuthnRPID = "other.example.test" },
		"environment":           func(process *config.Config) { process.Environment = config.Environment("staging") },
		"wrapping key version":  func(process *config.Config) { process.DEKWrappingKeyVersion = 3 },
		"secret reference":      func(process *config.Config) { process.OIDCClientSecretReference = "store/oidc/client-secret-2" },
		"asset key reference":   func(process *config.Config) { process.MDMAssetKeyReference = "store/mdm/asset-key-2" },
		"device origin":         func(process *config.Config) { process.MDM.DeviceOrigin = "https://mdm.example.test" },
		"device management off": func(process *config.Config) { process.MDM = nil },
		"a value moved one name": func(process *config.Config) {
			process.MDM.AssetOrigin, process.MDM.DeviceOrigin = "", process.MDM.AssetOrigin
		},
	} {
		process := nodeFingerprintConfig()
		change(&process)
		if nodeConfigFingerprint(process) == base {
			t.Errorf("a different %s left the fingerprint unchanged", name)
		}
	}
	if versions := nodeKeyVersions(nodeFingerprintConfig()); len(versions) != 1 || versions[0] != 2 {
		t.Fatalf("key versions = %v, want the current version alone when no rotation is staged", versions)
	}
}

func TestConfiguredPoolSizeFollowsTheConnectionStringThenTheRoleDefault(t *testing.T) {
	t.Parallel()
	if got := configuredPoolSize("postgres://app@db.example.test/brewmdm?pool_max_conns=7", obs.DatabaseApplication); got != 7 {
		t.Errorf("named pool size = %d, want 7", got)
	}
	if got, want := configuredPoolSize("postgres://app@db.example.test/brewmdm", obs.DatabaseApplication), defaultPoolSize(obs.DatabaseApplication, runtime.NumCPU()); got != want {
		t.Errorf("default application pool size = %d, want %d", got, want)
	}
	if got := configuredPoolSize("postgres://app@db.example.test/brewmdm", obs.DatabaseReceiptMaintenance); got != 4 {
		t.Errorf("default receipt maintenance pool size = %d, want 4", got)
	}
	if got := configuredPoolSize("postgres://app@db.example.test/brewmdm?pool_max_conns=many", obs.DatabaseApplication); got != 0 {
		t.Errorf("pool size of a string that does not parse = %d, want 0", got)
	}
}

func TestNodeLogsItsTotalConfiguredConnectionsWithoutTheConnectionStrings(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	process := config.Config{
		DatabaseURL:                   "postgres://app@db.example.test/brewmdm?pool_max_conns=20",
		ReceiptMaintenanceDatabaseURL: "postgres://receipts@db.example.test/brewmdm?pool_max_conns=3",
		MigrationDatabaseURL:          "postgres://migrate@db.example.test/brewmdm?pool_max_conns=2",
	}
	logConfiguredConnections(context.Background(), process, slog.New(slog.NewJSONHandler(&logs, nil)))
	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("one log line expected, got %q: %v", logs.String(), err)
	}
	for key, want := range map[string]float64{"db.pool.application.max": 20, "db.pool.receipt_maintenance.max": 3, "db.pool.migration.max": 2, "db.connections.total": 25} {
		if line[key] != want {
			t.Errorf("%s = %v, want %v", key, line[key], want)
		}
	}
	if text := logs.String(); strings.Contains(text, "postgres://") || strings.Contains(text, "db.example.test") {
		t.Fatalf("the log line carries a connection string: %s", text)
	}
}

type servingStub struct {
	mu     sync.Mutex
	marks  int
	err    error
	marked chan struct{}
}

func (stub *servingStub) MarkServing(context.Context) error {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.marks++
	if stub.marked != nil && stub.marks == 1 {
		close(stub.marked)
	}
	return stub.err
}

func (stub *servingStub) count() int {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return stub.marks
}

func TestListeningNodeServerMarksTheNodeServingOnceItListens(t *testing.T) {
	t.Parallel()
	node := &servingStub{marked: make(chan struct{})}
	server := listeningNodeServer{server: &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Second}, node: node}
	result := make(chan error, 1)
	go func() { result <- server.ListenAndServe() }()
	select {
	case <-node.marked:
	case err := <-result:
		t.Fatalf("ListenAndServe() returned %v before the node was marked serving", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the node was not marked serving")
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	if err := <-result; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("ListenAndServe() = %v, want http.ErrServerClosed", err)
	}
	if node.count() != 1 {
		t.Fatalf("the node was marked serving %d times, want once", node.count())
	}
}

func TestListeningNodeServerDoesNotServeWhenItCannotListenOrRecordIt(t *testing.T) {
	t.Parallel()
	var configuration net.ListenConfig
	taken, err := configuration.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	node := &servingStub{}
	busy := listeningNodeServer{server: &http.Server{Addr: taken.Addr().String(), ReadHeaderTimeout: time.Second}, node: node}
	if err := busy.ListenAndServe(); err == nil || errors.Is(err, http.ErrServerClosed) || node.count() != 0 {
		t.Fatalf("ListenAndServe() on a taken address = %v with %d marks, want a listen failure and no mark", err, node.count())
	}

	refused := &servingStub{err: errors.New("registry unavailable")}
	unrecorded := listeningNodeServer{server: &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: time.Second}, node: refused}
	if err := unrecorded.ListenAndServe(); err == nil || errors.Is(err, http.ErrServerClosed) || refused.count() != 1 {
		t.Fatalf("ListenAndServe() with a registry that refuses = %v with %d marks, want a failure after one attempt", err, refused.count())
	}
}

type drainStub struct {
	mu        sync.Mutex
	other     bool
	otherErr  error
	drainErr  error
	drains    []nodes.DrainReason
	handovers []nodes.DrainReason
	successor chan struct{} // closed when a newer release serves; nil for never
}

func (stub *drainStub) SuccessorServing() <-chan struct{} { return stub.successor }

func (stub *drainStub) BeginDrain(_ context.Context, reason nodes.DrainReason) error {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.drains = append(stub.drains, reason)
	return stub.drainErr
}

func (stub *drainStub) OtherLiveServing(context.Context) (bool, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return stub.other, stub.otherErr
}

func (stub *drainStub) RecordHandover(_ context.Context, reason nodes.DrainReason) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.handovers = append(stub.handovers, reason)
}

func (stub *drainStub) seen() (drains, handovers int) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return len(stub.drains), len(stub.handovers)
}

func TestAStoppingNodeKeepsServingForTheDrainWindowOnlyWhileAnotherNodeServes(t *testing.T) {
	t.Parallel()
	const window = 5 * time.Second
	for name, testCase := range map[string]struct {
		node      *drainStub
		window    time.Duration
		waits     bool
		handovers int
	}{
		"another node serves":                    {&drainStub{other: true}, window, true, 1},
		"another node serves, drain not written": {&drainStub{other: true, drainErr: errors.New("unavailable")}, window, true, 1},
		"single node":                            {&drainStub{}, window, false, 0},
		"registry cannot say":                    {&drainStub{other: true, otherErr: errors.New("unavailable")}, window, false, 0},
		"window set to zero":                     {&drainStub{other: true}, 0, false, 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			process, stopProcess := context.WithCancel(context.Background())
			defer stopProcess()
			serving, stop := drainBeforeStop(process, testCase.node, func(context.Context) time.Duration { return testCase.window }, discardLogger())
			defer stop()
			synctest.Wait()
			if drains, _ := testCase.node.seen(); serving.Err() != nil || drains != 0 {
				t.Fatalf("%s: before the stop signal the stack is stopped (%v) or draining (%d)", name, serving.Err(), drains)
			}

			stopProcess()
			synctest.Wait()
			drains, handovers := testCase.node.seen()
			if drains != 1 || testCase.node.drains[0] != nodes.DrainShutdown || handovers != testCase.handovers {
				t.Fatalf("%s: drains = %v, handovers = %v; want one shutdown drain and %d handovers", name, testCase.node.drains, testCase.node.handovers, testCase.handovers)
			}
			if !testCase.waits {
				if serving.Err() == nil {
					t.Fatalf("%s: the stack kept serving after the stop signal", name)
				}
				return
			}
			if serving.Err() != nil {
				t.Fatalf("%s: the stack stopped at the stop signal, before the drain window", name)
			}
			time.Sleep(window - time.Millisecond)
			synctest.Wait()
			if serving.Err() != nil {
				t.Fatalf("%s: the stack stopped before the drain window ended", name)
			}
			time.Sleep(time.Millisecond)
			synctest.Wait()
			if serving.Err() == nil {
				t.Fatalf("%s: the stack kept serving after the drain window", name)
			}
		})
	}
}

// A proxy can have checked the new backend just before it started serving.
// The next check of the old backend can happen almost a whole poll earlier.
func TestProxyAlwaysHasAReadyBackendDuringHandover(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		window := func(context.Context) time.Duration { return 0 }
		old := &drainStub{other: true, successor: make(chan struct{})}
		oldServing, stopOld := drainBeforeStop(t.Context(), old, window, discardLogger())
		defer stopOld()
		newServing, stopNew := drainBeforeStop(t.Context(), &drainStub{other: true}, window, discardLogger())
		defer stopNew()
		oldUp, newUp := true, false
		close(old.successor)
		synctest.Wait()
		for tick := 1; tick <= 12; tick++ {
			time.Sleep(250 * time.Millisecond)
			synctest.Wait()
			switch tick % 4 {
			case 1:
				drains, _ := old.seen()
				oldUp = drains == 0 && oldServing.Err() == nil
			case 0:
				newUp = newServing.Err() == nil
			}
			if !oldUp && !newUp {
				t.Fatalf("proxy had no ready backend at tick %d", tick)
			}
		}
		if oldUp || !newUp {
			t.Fatal("the proxy did not switch to the new server")
		}
	})
}

// A node whose successor serves drains like a stopping one, and then stops
// with a fixed failure so its supervisor replaces it. A node that was told to
// stop first is a clean stop whatever happens later.
func TestASupersededNodeDrainsForTheWindowThenStopsWithAFixedFailure(t *testing.T) {
	t.Parallel()
	const superseded = "a newer release is serving this deployment; this node has stopped"
	for name, testCase := range map[string]struct {
		window      time.Duration
		stopFirst   bool
		reason      nodes.DrainReason
		wantFailure string
	}{
		"successor serves":                     {5 * time.Second, false, nodes.DrainSuperseded, superseded},
		"successor serves, no drain window":    {0, false, nodes.DrainSuperseded, superseded},
		"told to stop, then a successor shows": {5 * time.Second, true, nodes.DrainShutdown, ""},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				process, stopProcess := context.WithCancel(t.Context())
				defer stopProcess()
				node := &drainStub{other: true, successor: make(chan struct{})}
				serving, release := drainBeforeStop(process, node, func(context.Context) time.Duration { return testCase.window }, discardLogger())
				defer release()
				idle := serviceRunnerFunc(func(ctx context.Context) error { <-ctx.Done(); return nil })
				result := make(chan error, 1)
				go func() {
					result <- superviseServicesWithTimeout(serving, newBlockingHTTPServer(), idle, idle, idle, time.Second)
				}()
				synctest.Wait()

				began := time.Now()
				if testCase.stopFirst {
					stopProcess()
					synctest.Wait()
				}
				close(node.successor)
				synctest.Wait()
				if !testCase.stopFirst {
					time.Sleep(2*time.Second - time.Millisecond)
					synctest.Wait()
					if drains, _ := node.seen(); drains != 0 || serving.Err() != nil {
						t.Fatal("the old server drained before the proxy could see its successor")
					}
					time.Sleep(time.Millisecond)
					synctest.Wait()
					began = time.Now()
				}
				if drains, _ := node.seen(); drains != 1 || node.drains[0] != testCase.reason {
					t.Fatalf("drains = %v, want one for %s", node.drains, testCase.reason)
				}
				err := <-result
				if waited := time.Since(began); waited != testCase.window {
					t.Fatalf("the stack stopped after %s, want the %s drain window", waited, testCase.window)
				}
				if _, handovers := node.seen(); handovers != 1 || node.handovers[0] != testCase.reason {
					t.Fatalf("handovers = %v, want one for %s", node.handovers, testCase.reason)
				}
				switch {
				case testCase.wantFailure == "" && err != nil:
					t.Fatalf("a clean stop returned %v", err)
				case testCase.wantFailure != "" && (err == nil || err.Error() != testCase.wantFailure):
					t.Fatalf("the superseded node stopped with %v, want %q", err, testCase.wantFailure)
				}
			})
		})
	}
}

func TestTheServingContextKeepsTheProcessValuesAndEndsWhenReleased(t *testing.T) {
	t.Parallel()
	type key struct{}
	synctest.Test(t, func(t *testing.T) {
		process := context.WithValue(context.Background(), key{}, "kept")
		node := &drainStub{other: true}
		serving, stop := drainBeforeStop(process, node, func(context.Context) time.Duration { return time.Hour }, discardLogger())
		if serving.Value(key{}) != "kept" {
			t.Fatal("the serving context lost the process context's values")
		}
		// The server failed on its own: nothing drains, and nothing is left running.
		stop()
		synctest.Wait()
		if drains, handovers := node.seen(); serving.Err() == nil || drains != 0 || handovers != 0 {
			t.Fatalf("released context: err = %v, drains = %d, handovers = %d", serving.Err(), drains, handovers)
		}
	})
}

type settingSourceStub struct {
	value json.RawMessage
	found bool
	err   error
}

func (stub settingSourceStub) Lookup(context.Context, string) (json.RawMessage, bool, error) {
	return stub.value, stub.found, stub.err
}

func TestShutdownDrainWindowReadsTheSettingAndFallsBackToItsDefault(t *testing.T) {
	t.Parallel()
	for name, testCase := range map[string]struct {
		source runtimesettings.Source
		want   time.Duration
	}{
		"nothing saved":     {settingSourceStub{}, 5 * time.Second},
		"an Owner saved 12": {settingSourceStub{value: json.RawMessage("12"), found: true}, 12 * time.Second},
		"an Owner saved 0":  {settingSourceStub{value: json.RawMessage("0"), found: true}, 0},
		"over the bound":    {settingSourceStub{value: json.RawMessage("61"), found: true}, 5 * time.Second},
		"cannot be read":    {settingSourceStub{err: errors.New("unavailable")}, 5 * time.Second},
	} {
		if got := shutdownDrainWindow(testCase.source)(context.Background()); got != testCase.want {
			t.Errorf("%s: drain window = %s, want %s", name, got, testCase.want)
		}
	}
}

// The registry, the drain and the clean stop together, against a database: a
// node told to stop while another serves fails readiness at once, keeps its
// stack up for the window, and leaves no row behind.
func TestAStoppingNodeDrainsAgainstTheRegistryAndRemovesItsRow(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	ctx := context.Background()
	serve := func(host string) *nodes.Registry {
		t.Helper()
		process := nodeFingerprintConfig()
		registry, err := nodes.NewRegistry(pool, nodes.Identity{
			NodeID: uuid.New(), HostLabel: host, ReleaseVersion: process.ReleaseVersion, SchemaDigest: source.HexDigest(),
			ConfigFingerprint: nodeConfigFingerprint(process), DEKKeyVersions: nodeKeyVersions(process),
		}, discardLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.Register(ctx); err != nil {
			t.Fatal(err)
		}
		if err := registry.MarkServing(ctx); err != nil {
			t.Fatal(err)
		}
		return registry
	}
	stopping, staying := serve("node-a"), serve("node-b")
	const window = 2 * time.Second

	process, stopProcess := context.WithCancel(ctx)
	serving, stop := drainBeforeStop(process, stopping, func(context.Context) time.Duration { return window }, discardLogger())
	defer stop()
	if err := stopping.Ready(ctx); err != nil {
		t.Fatalf("Ready() before the stop signal = %v", err)
	}
	signalled := time.Now()
	stopProcess()
	deadline := time.Now().Add(30 * time.Second)
	for stopping.State() != nodes.StateDraining {
		if time.Now().After(deadline) {
			t.Fatal("the node did not start draining")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := stopping.Ready(ctx); !errors.Is(err, nodes.ErrNotServing) {
		t.Fatalf("Ready() while draining = %v, want ErrNotServing", err)
	}
	if err := staying.Ready(ctx); err != nil {
		t.Fatalf("the other node's Ready() = %v", err)
	}
	select {
	case <-serving.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("the stack did not stop after the drain window")
	}
	if waited := time.Since(signalled); waited < window {
		t.Fatalf("the stack stopped %s after the stop signal, before the %s drain window", waited, window)
	}
	var state, reason string
	if err := pool.QueryRow(ctx, `SELECT state, drain_reason FROM control_plane_nodes WHERE node_id = $1`, stopping.NodeID()).Scan(&state, &reason); err != nil || state != "draining" || reason != "shutdown" {
		t.Fatalf("stopping node row = %q for %q, %v; want draining for shutdown", state, reason, err)
	}

	deregisterNode(stopping, discardLogger())
	var remaining int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM control_plane_nodes`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("rows after the clean stop = %d, %v; want the other node alone", remaining, err)
	}

	// The node left alone stops at once.
	alone, stopAlone := context.WithCancel(ctx)
	lastServing, release := drainBeforeStop(alone, staying, func(context.Context) time.Duration { return time.Hour }, discardLogger())
	defer release()
	stopAlone()
	select {
	case <-lastServing.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("a single node waited on stop")
	}
}
