package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// AC1, AC2, AC5 (#1606): the production composition, with no environment
// variable, admits into its storage directory under Apple's built-in trust:
// the catalogue reads as available with the shipped titles' publishers and the
// Owner's list from Settings, an item for a shipped publisher is created, and
// an upload is verified for real, so a package from any other authority is
// refused as untrusted and audited, with nothing stored. Delivery is on.
func TestPackageCatalogueAdmitsUnderProductionComposition(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	owner, _ := catalogueOwnerSession(ctx, t, h.ApplicationPool())
	dir := filepath.Join(t.TempDir(), "data", "package-catalogue")
	process := config.Config{MDM: &config.MDMConfig{DeviceOrigin: "https://devices.example.test"}, PublicOrigin: "https://control.example.test"}
	service, err := newMDMPackageCatalogueRuntime(process, h.ApplicationPool(), new(brewcrypto.InstanceDEKManager), dir, admitAllSelfService{})
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("storage directory = %v, %v; want a private directory created by composition", info, err)
	}

	// The Owner adds a publisher in Settings; admission reads it without a restart.
	if _, err := runtimeSettingsSource(h.ApplicationPool()).Update(ctx, owner, runtimesettings.ApprovedPublisherTeams.Definition().Key, []byte(`["OWNERTEAM1"]`), 0); err != nil {
		t.Fatalf("Owner sets approved publishers: %v", err)
	}
	catalogue, err := service.ReadCatalogue(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	shipped, err := titles.Shipped()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"OWNERTEAM1"}
	for _, title := range shipped {
		want = append(want, title.PublisherTeamID)
	}
	slices.Sort(want)
	if catalogue.Admission.State != "available" || !slices.Equal(catalogue.Admission.PublisherTeams, slices.Compact(want)) {
		t.Fatalf("admission = %+v; want available with %v", catalogue.Admission, want)
	}

	team := shipped[0].PublisherTeamID
	item, created, err := service.CreateItem(ctx, owner, pkgcatalogue.ItemInput{DisplayName: "Example Tool", InstallerIdentifier: "com.example.tool.pkg",
		PublisherTeamID: team, TargetBundleIdentifier: "com.example.tool", TargetVersionField: "CFBundleShortVersionString"})
	if err != nil || !created {
		t.Fatalf("create item for a shipped publisher: %v created=%t", err, created)
	}
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: team})
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := authority.Build(flatpkgtest.Default())
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	_, _, err = service.AdmitRevision(ctx, owner, uuid.MustParse(item.ID), bytes.NewReader(raw), int64(len(raw)), &digest)
	var refused pkgcatalogue.RefusedError
	if !errors.As(err, &refused) || refused.Reason != "trust" {
		t.Fatalf("upload signed by a non-Apple authority = %v; want a trust refusal", err)
	}
	if i := slices.IndexFunc(catalogue.CuratedTitles, func(title titles.Title) bool { return title.ReleaseSource != nil }); i < 0 {
		t.Fatal("production catalogue publishes no reviewed release source")
	} else {
		assertCuratedImportUsesAppleTrust(ctx, t, service.Service, owner, catalogue.CuratedTitles[i])
	}
	var audits int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND data->>'reason'='trust'`).Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("refusal audits = %d, %v; want 2", audits, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("storage after a refusal = %v, %v; want empty", entries, err)
	}
	status, err := service.ReadAssignmentStatus(ctx, owner, uuid.MustParse(item.ID), "")
	if err != nil || status.Delivery != "available" {
		t.Fatalf("delivery = %+v, %v; want available", status, err)
	}

	// Unknown deliveries must be refused by the private fetch handler, not
	// passed on to the normal router (including its SPA fallback).
	router := chi.NewRouter()
	router.NotFound(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	server, err := newHTTPServer(process, "", router, httpapi.DeviceHostGateObservability{}, service)
	if err != nil {
		t.Fatal(err)
	}
	path := "/mdm/v1/package-catalogue/7b0f2a52-6a0c-4f52-9d1e-0c5a6f4b1d2e/1796045400/" + strings.Repeat("A", 43) + "/manifest.plist"
	for _, origin := range []string{process.PublicOrigin, process.MDMDeviceOrigin()} {
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, origin+path, nil))
		if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("catalogue fetch on %s: status = %d; want uncacheable 404", origin, response.Code)
		}
	}
}

// Exercise the real command materialiser, signed reader and final HTTP mapping
// together. A synthetic publisher and enrolment make no requests outside the fixture.
func TestHostedPackageFromNativeCommandOnDeviceOrigin(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool, seed := h.ApplicationPool(), h.MigrationPool()
	owner, _ := catalogueOwnerSession(ctx, t, pool)
	process := config.Config{
		Environment: config.EnvironmentProduction, PublicOrigin: "https://control.example.test",
		MDM: &config.MDMConfig{DeviceOrigin: "https://devices.example.test", AssetOrigin: "https://assets.example.test"},
	}
	root := t.TempDir()
	// No deployment file names the origin: the configured device origin is enough.
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	storeDir := filepath.Join(root, "packages")
	catalogue, err := newMDMPackageCatalogueRuntime(process, pool, custody, storeDir, admitAllSelfService{})
	if err != nil {
		t.Fatal(err)
	}
	payload := stageHostedPackageRevision(ctx, t, catalogue, owner, storeDir)
	enrolment, channel := uuid.New(), "fixture-"+uuid.NewString()
	for _, s := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, []any{enrolment, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{enrolment}},
	} {
		if _, err := seed.Exec(ctx, s.query, s.args...); err != nil {
			t.Fatal(err)
		}
	}
	queue := command.NewPostgresQueue(pool).WithSecretMaterialiser(mdmSecretMaterialisers(nil, nil, nil, nil, catalogue.Service)[0])
	answer := func(kind string, key string, value any) {
		t.Helper()
		reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.RequestType != kind {
			t.Fatalf("fixture was not sent %s", kind)
		}
		id := reply.Command.UUID
		raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Status": "Acknowledged", "UDID": channel, key: value})
		if err != nil {
			t.Fatal("encode synthetic inventory response")
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, command.Result{Status: "Acknowledged", CommandUUID: id, Raw: raw}); err != nil {
			t.Fatal("record synthetic inventory response")
		}
	}
	if _, err := inventory.NewService(pool).Enqueue(ctx, owner, enrolment.String(), "DeviceInformation"); err != nil {
		t.Fatal(err)
	}
	answer("DeviceInformation", "QueryResponses", map[string]any{"ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true})
	assignment, _, err := catalogue.SetAssignment(ctx, owner, payload.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: enrolment.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: payload.revision,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := catalogue.Reconcile(ctx, owner, payload.item, ""); err != nil || result.InventoryRequested != 1 {
		t.Fatal("catalogue did not request inventory")
	}
	answer("InstalledApplicationList", "InstalledApplicationList", []any{map[string]any{"Identifier": "com.example.unrelated", "ShortVersion": "4.0", "Version": "40", "Installing": false}})
	if result, err := catalogue.Reconcile(ctx, owner, payload.item, ""); err != nil || result.Queued != 1 {
		t.Fatal("catalogue did not queue the fixed revision")
	}
	reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{Status: "Idle"})
	var install struct{ Command struct{ ManifestURL string } }
	if err != nil || reply.Command == nil || reply.Command.RequestType != "InstallEnterpriseApplication" || plist.Unmarshal(reply.Body, &install) != nil {
		t.Fatal("fixture did not receive a native package install command")
	}
	manifest := stageHostedTestURL(t, process.MDM.DeviceOrigin, install.Command.ManifestURL)

	signals := &stageHostedSignals{t: t}
	logger := slog.New(slog.NewJSONHandler(signals, &slog.HandlerOptions{Level: slog.LevelDebug}))
	reader := sdkmetric.NewManualReader()
	meters := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder := tracetest.NewSpanRecorder()
	traces := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = meters.Shutdown(context.Background()); _ = traces.Shutdown(context.Background()) })
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, meters, traces)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/console/fixture", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	router.NotFound(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	server, err := newHTTPServer(process, process.MDMDeviceOrigin(), router, httpapi.DeviceHostGateObservability{Logger: logger, Observe: gateway}, catalogue)
	if err != nil {
		t.Fatal(err)
	}
	// The client uses one connection per request. Wait for the first handler
	// to finish, even if the client has already read the manifest body.
	firstClosed := make(chan struct{})
	var firstClose sync.Once
	server.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			firstClose.Do(func() { close(firstClosed) })
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("could not bind the fixture listener")
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		if !errors.Is(<-done, http.ErrServerClosed) {
			t.Error("fixture listener exited unexpectedly")
		}
	})
	// Dial only the fixture listener. Keep the original Host and request target
	// on the wire, without proxying to the URL's named origin or following redirects.
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	type wireResponse struct {
		code   int
		header http.Header
		body   []byte
	}
	exchange := func(target url.URL, method, byteRange, body string) wireResponse {
		t.Helper()
		signals.watch(target, body)
		request, err := http.NewRequestWithContext(ctx, method, "http://"+listener.Addr().String()+target.RequestURI(), strings.NewReader(body))
		if err != nil {
			t.Fatal("could not construct fixture request")
		}
		request.Host = target.Host
		request.Header.Set("X-Forwarded-Host", manifest.Host)
		if byteRange != "" {
			request.Header.Set("Range", byteRange)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("fixture request did not complete")
		}
		defer func() { _ = response.Body.Close() }()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal("could not read fixture response")
		}
		return wireResponse{response.StatusCode, response.Header, raw}
	}
	serve := func(target url.URL, method, byteRange string) wireResponse {
		t.Helper()
		return exchange(target, method, byteRange, "")
	}
	assertStatus := func(response wireResponse, status int) {
		t.Helper()
		if response.code != status || response.header.Get("Cache-Control") != "no-store" || response.header.Get("Referrer-Policy") != "no-referrer" || response.header.Get("Location") != "" {
			t.Fatalf("hosted response = %d, want %d with no-store, no-referrer and no redirect", response.code, status)
		}
		if response.header.Get("X-Request-ID") != "" {
			t.Fatal("hosted response was stamped by the HTTP request logger")
		}
		if status == http.StatusNotFound && string(response.body) != "Not Found\n" {
			t.Fatal("hosted refusal is not generic")
		}
	}
	assertStoreRefusal := func(target url.URL, byteRange string) {
		t.Helper()
		before := signals.counts().transactions
		assertStatus(serve(target, http.MethodGet, byteRange), http.StatusNotFound)
		if signals.counts().transactions != before {
			t.Fatal("hosted store refusal was logged as a failed transaction")
		}
	}
	response := serve(manifest, http.MethodGet, "")
	assertStatus(response, http.StatusOK)
	firstRequest, cancelFirstRequest := context.WithTimeout(ctx, 10*time.Second)
	defer cancelFirstRequest()
	select {
	case <-firstClosed:
	case <-firstRequest.Done():
		t.Fatal("fixture did not finish the initial manifest request")
	}
	// The package target is not known to the sink yet. Require silence here
	// rather than retaining any log record to check against the manifest later.
	if signals.counts() != (stageHostedSignalCounts{}) {
		t.Fatal("initial manifest request emitted a log record")
	}
	var hosted struct {
		Items []struct {
			Assets []struct {
				URL    string `plist:"url"`
				SHA256 string `plist:"sha256"`
			} `plist:"assets"`
		} `plist:"items"`
	}
	if err := plist.Unmarshal(response.body, &hosted); err != nil || len(hosted.Items) != 1 || len(hosted.Items[0].Assets) != 1 {
		t.Fatal("expected one package in the manifest")
	}
	asset := hosted.Items[0].Assets[0]
	digest := sha256.Sum256(payload.bytes)
	if asset.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatal("manifest did not name the approved digest")
	}
	pkg := stageHostedTestURL(t, process.MDM.DeviceOrigin, asset.URL)
	whole := serve(pkg, http.MethodGet, "")
	assertStatus(whole, http.StatusOK)
	if !bytes.Equal(whole.body, payload.bytes) {
		t.Fatal("download did not serve the approved bytes")
	}
	part := serve(pkg, http.MethodGet, "bytes=0-15")
	assertStatus(part, http.StatusPartialContent)
	if !bytes.Equal(part.body, payload.bytes[:16]) || part.header.Get("Content-Range") != fmt.Sprintf("bytes 0-15/%d", len(payload.bytes)) {
		t.Fatal("range retry did not serve the original bytes and range")
	}
	unsatisfied := serve(pkg, http.MethodGet, "bytes=99999999-")
	assertStatus(unsatisfied, http.StatusRequestedRangeNotSatisfiable)
	if unsatisfied.header.Get("Content-Range") != fmt.Sprintf("bytes */%d", len(payload.bytes)) {
		t.Fatal("unsatisfied range did not report the original length")
	}
	for _, valid := range []url.URL{manifest, pkg} {
		for _, wrongHost := range []string{"control.example.test", "assets.example.test", "foreign.example.test"} {
			target := valid
			target.Host = wrongHost
			assertStatus(serve(target, http.MethodGet, ""), http.StatusNotFound)
		}
		assertStatus(serve(valid, http.MethodPost, ""), http.StatusNotFound)
		assertStatus(exchange(valid, http.MethodGet, "", "synthetic-hosted-body-marker"), http.StatusNotFound)
		valid.RawQuery = "token=synthetic-query-marker"
		assertStatus(serve(valid, http.MethodGet, ""), http.StatusNotFound)
	}
	wrongScope := manifest
	wrongScope.Path = strings.TrimSuffix(manifest.Path, "manifest.plist") + "package.pkg"
	assertStoreRefusal(wrongScope, "")
	var generation uuid.UUID
	if err := seed.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	for _, change := range []uuid.UUID{uuid.New(), generation} {
		if _, err := seed.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, change); err != nil {
			t.Fatal(err)
		}
		if change != generation {
			assertStoreRefusal(manifest, "")
			assertStoreRefusal(pkg, "bytes=0-15")
		}
	}
	assertStatus(serve(manifest, http.MethodGet, ""), http.StatusOK)
	if _, err := catalogue.WithdrawAssignment(ctx, owner, payload.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}
	assertStoreRefusal(manifest, "")
	assertStoreRefusal(pkg, "bytes=0-15")
	// A real database fault on the same path is still reported, once.
	if _, err := seed.Exec(ctx, `ALTER TABLE mdm_enrolments RENAME TO mdm_enrolments_absent`); err != nil {
		t.Fatal(err)
	}
	assertStatus(serve(manifest, http.MethodGet, ""), http.StatusServiceUnavailable)
	got := signals.counts()
	if got.access != 0 || got.started != 0 || got.completed != 0 {
		t.Error("hosted traffic reached the HTTP request logger or gateway observer")
	}
	if got.transactions != 1 {
		t.Error("transaction events did not match the one hosted database fault")
	}
	if got.unexpected != 0 {
		t.Error("hosted traffic emitted an unclassified log record")
	}
	if len(recorder.Started()) != 0 || len(recorder.Ended()) != 0 {
		t.Error("hosted traffic started or ended a request span")
	}
	var hostedMetrics metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &hostedMetrics); err != nil {
		t.Fatal("could not collect hosted request metrics")
	}
	signals.inspectJSON("metrics", hostedMetrics)
	if len(hostedMetrics.ScopeMetrics) != 0 {
		t.Error("hosted traffic reached the HTTP metrics observer")
	}

	console := url.URL{Scheme: "https", Host: "control.example.test", Path: "/console/fixture"}
	ordinary := serve(console, http.MethodGet, "")
	if ordinary.code != http.StatusNoContent || ordinary.header.Get("X-Request-ID") == "" {
		t.Fatal("ordinary console traffic did not use the observed router")
	}
	console.Host = manifest.Host
	refused := serve(console, http.MethodGet, "")
	if refused.code != http.StatusNotFound || refused.header.Get("X-Request-ID") == "" {
		t.Fatal("the device host did not use the observed console refusal")
	}
	// Wait for request completion hooks before counting the control signals.
	shutdown, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		t.Fatal("fixture server did not shut down cleanly")
	}
	if got := signals.counts(); got != (stageHostedSignalCounts{transactions: 1, access: 2, started: 2, completed: 2}) {
		t.Error("HTTP logs did not match the two console control requests only")
	}
	started, ended := recorder.Started(), recorder.Ended()
	for _, span := range started {
		signals.inspectJSON("span", tracetest.SpanStubFromReadOnlySpan(span))
	}
	signals.inspectJSON("spans", tracetest.SpanStubsFromReadOnlySpans(ended))
	if len(started) != 2 || len(ended) != 2 {
		t.Error("request spans did not match the two console control requests only")
	}
	var controlMetrics metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &controlMetrics); err != nil {
		t.Fatal("could not collect console control metrics")
	}
	signals.inspectJSON("metrics", controlMetrics)
	var requests int64
	var durations uint64
	for _, scope := range controlMetrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			switch data := metric.Data.(type) {
			case metricdata.Sum[int64]:
				if metric.Name == "brewmdm.http.server.requests" {
					for _, point := range data.DataPoints {
						requests += point.Value
					}
				}
			case metricdata.Histogram[float64]:
				if metric.Name == "http.server.request.duration" {
					for _, point := range data.DataPoints {
						durations += point.Count
					}
				}
			}
		}
	}
	if requests != 2 || durations != 2 {
		t.Error("HTTP metrics did not match the two console control requests only")
	}
}

// Scan every record at the sink, including operational events, but keep only
// bounded counts. Neither assertion failures nor a retained buffer contain
// arbitrary log content.
type stageHostedSignals struct {
	t       *testing.T
	mu      sync.Mutex
	markers []string
	seen    stageHostedSignalCounts
}

type stageHostedSignalCounts struct{ transactions, access, started, completed, unexpected int }

func (s *stageHostedSignals) watch(target url.URL, body string) {
	const prefix = "/mdm/v1/package-catalogue/"
	path, hosted := strings.CutPrefix(target.Path, prefix)
	if !hosted {
		return
	}
	parts := strings.Split(path, "/")
	if len(parts) != 4 {
		s.t.Fatal("unexpected signed fixture path shape")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Track the full target and also catch a signal that emits the delivery,
	// signature, query value or body on its own.
	markers := []string{target.RequestURI(), target.Path, parts[0], parts[2], target.RawQuery, body}
	for _, values := range target.Query() {
		markers = append(markers, values...)
	}
	for _, marker := range markers {
		if marker != "" && !slices.Contains(s.markers, marker) {
			s.markers = append(s.markers, marker)
		}
	}
}

func (s *stageHostedSignals) inspect(raw []byte, source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, marker := range s.markers {
		if bytes.Contains(raw, []byte(marker)) {
			s.t.Errorf("synthetic hosted target, query or body reached %s", source)
			return
		}
	}
}

func (s *stageHostedSignals) inspectJSON(source string, signal any) {
	raw, err := json.Marshal(signal)
	if err != nil {
		s.t.Errorf("could not inspect captured %s", source)
		return
	}
	s.inspect(raw, source)
}

func (s *stageHostedSignals) counts() stageHostedSignalCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen
}

func (s *stageHostedSignals) Write(raw []byte) (int, error) {
	s.inspect(raw, "a log")
	var entry map[string]any
	err := json.Unmarshal(raw, &entry)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.t.Error("could not inspect captured log")
		s.seen.unexpected++
		return len(raw), nil
	}
	switch entry["msg"] {
	case "brewmdm.http.request.completed":
		s.seen.access++
	case "brewmdm.request.started":
		s.seen.started++
	case "brewmdm.request.completed":
		s.seen.completed++
	case "brewmdm.store.transaction.failed":
		if len(entry) != 9 || entry["code.function.name"] == "" || entry["level"] != "ERROR" || entry["event.kind"] != string(obs.EventTransactionFailed) ||
			entry["error.type"] != "unavailable" || entry["error.stage"] != "transaction" ||
			entry["store.transaction.domain"] != string(obs.TransactionDomainApplication) ||
			entry["store.transaction.phase"] != string(obs.TransactionOperation) {
			s.t.Error("transaction event did not have only bounded operation-failure fields")
			s.seen.unexpected++
			break
		}
		s.seen.transactions++
	default:
		s.seen.unexpected++
	}
	return len(raw), nil
}

type stageHostedRevision struct {
	item     uuid.UUID
	revision string
	bytes    []byte
}

func stageHostedPackageRevision(ctx context.Context, t *testing.T, catalogue *hostedPackageCatalogue, owner auth.Session, storeDir string) stageHostedRevision {
	t.Helper()
	shipped, err := titles.Shipped()
	if err != nil || len(shipped) == 0 {
		t.Fatal("load shipped package publishers")
	}
	team := shipped[0].PublisherTeamID
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: team})
	if err != nil {
		t.Fatal(err)
	}
	store, err := pkgcatalogue.NewStore(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := catalogue.EnableAdmission(store, authority.Policy(team)); err != nil {
		t.Fatal(err)
	}
	fixture := flatpkgtest.Default()
	item, _, err := catalogue.CreateItem(ctx, owner, pkgcatalogue.ItemInput{DisplayName: "Example Tool", InstallerIdentifier: fixture.Identifier,
		PublisherTeamID: team, TargetBundleIdentifier: fixture.BundleID, TargetVersionField: "CFBundleShortVersionString"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := authority.Build(fixture)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	itemID := uuid.MustParse(item.ID)
	revision, _, err := catalogue.AdmitRevision(ctx, owner, itemID, bytes.NewReader(raw), int64(len(raw)), &digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalogue.ApproveRevision(ctx, owner, itemID, uuid.MustParse(revision.ID), digest); err != nil {
		t.Fatal(err)
	}
	return stageHostedRevision{item: itemID, revision: revision.ID, bytes: raw}
}

func stageHostedTestURL(t *testing.T, origin, raw string) url.URL {
	t.Helper()
	target, err := url.Parse(raw)
	if err != nil || target.Scheme+"://"+target.Host != origin || target.RawQuery != "" || target.ForceQuery || !strings.HasPrefix(target.Path, "/mdm/v1/package-catalogue/") {
		t.Fatal("native delivery did not emit a package URL on the stage device origin")
	}
	return *target
}

// Stand in for the two upstream HTTP responses, not Apple trust. The fixture
// signs the right package and version with the reviewed team in its certificate,
// but its non-Apple root must still make the production import fail.
func assertCuratedImportUsesAppleTrust(ctx context.Context, t *testing.T, service *pkgcatalogue.Service, owner auth.Session, title titles.Title) {
	t.Helper()
	item, created, err := service.CreateItem(ctx, owner, pkgcatalogue.ItemInput{
		DisplayName: title.DisplayName, InstallerIdentifier: title.InstallerIdentifier, PublisherTeamID: title.PublisherTeamID,
		TargetBundleIdentifier: title.TargetBundleIdentifier, TargetVersionField: title.TargetVersionField,
	})
	if err != nil || !created {
		t.Fatalf("create curated item: %v created=%t", err, created)
	}
	authority, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: title.PublisherTeamID})
	if err != nil {
		t.Fatal(err)
	}
	const version = "10.2.3"
	p := flatpkgtest.Default()
	p.Identifier, p.BundleID, p.ShortVersion, p.BundleVersion = title.InstallerIdentifier, title.TargetBundleIdentifier, version, version
	raw, _, err := authority.Build(p)
	if err != nil {
		t.Fatal(err)
	}
	source := title.ReleaseSource
	service.WithSourceClient(&http.Client{Transport: catalogueFixtureTransport(func(req *http.Request) (*http.Response, error) {
		var body io.Reader
		switch req.URL.String() {
		case source.DiscoveryURL:
			body = strings.NewReader(fmt.Sprintf(`{"token":%q,"version":%q}`, source.Token, version))
		case strings.ReplaceAll(source.InstallerURL, "{version}", version):
			body = bytes.NewReader(raw)
		default:
			return nil, errors.New("unexpected curated fixture request")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body), Request: req}, nil
	})})
	itemID := uuid.MustParse(item.ID)
	_, _, err = service.ImportCuratedRevision(ctx, owner, itemID, title.ID)
	var refused pkgcatalogue.RefusedError
	if !errors.As(err, &refused) || refused.Reason != "trust" {
		t.Fatalf("curated import signed by a non-Apple authority = %v; want a trust refusal", err)
	}
	detail, err := service.ReadItem(ctx, owner, itemID, nil)
	if err != nil || detail.Item.ActiveRevision != nil || len(detail.Revisions) != 0 {
		t.Fatalf("catalogue after refused import = %+v, %v; want no revision", detail, err)
	}
}

type catalogueFixtureTransport func(*http.Request) (*http.Response, error)

func (f catalogueFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// Storage the server cannot use stops composition rather than leaving the
// catalogue silently unable to admit.
func TestPackageCatalogueRefusesUnusableStorage(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	blocker := filepath.Join(parent, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(parent, "shared")
	// #nosec G301 -- deliberately group-writable negative control.
	if err := os.Mkdir(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil { // #nosec G302 -- deliberately group-writable negative control.
		t.Fatal(err)
	}
	process := config.Config{MDM: &config.MDMConfig{}, PublicOrigin: "https://control.example.test"}
	h := startLedgerSchemaHarness(t)
	for _, dir := range []string{filepath.Join(blocker, "package-catalogue"), shared} {
		if _, err := newMDMPackageCatalogueRuntime(process, h.ApplicationPool(), new(brewcrypto.InstanceDEKManager), dir, admitAllSelfService{}); err == nil {
			t.Errorf("%s: composition accepted unusable storage", dir)
		}
	}
}

// The image creates the default storage directory for the server's user.
func TestImageCreatesThePackageCatalogueDirectory(t *testing.T) {
	raw, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "--chown=65532:65532 --chmod=0700 /out/package-catalogue "+packageCatalogueDirectory+"\n") {
		t.Fatalf("Dockerfile does not create %s 0700 for the server user", packageCatalogueDirectory)
	}
}

// catalogueOwnerSession seeds an Owner with a fresh general session.
func catalogueOwnerSession(ctx context.Context, t *testing.T, pool *pgxpool.Pool) (auth.Session, uuid.UUID) {
	t.Helper()
	user, session := uuid.New(), uuid.New()
	token := sha256.Sum256([]byte("token:" + session.String()))
	csrf := sha256.Sum256([]byte("csrf:" + session.String()))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{insertFixtureAssignment, []any{user, "owner"}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{session, user, token[:], csrf[:]}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, pool, session)
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}, user
}

// admitAllSelfService stands in for the catalogue request quota: these tests
// prove storage and trust wiring, not the quota.
type admitAllSelfService struct{}

func (admitAllSelfService) AdmitCatalogueRequest(context.Context, pgx.Tx, string, uint64) error {
	return nil
}
