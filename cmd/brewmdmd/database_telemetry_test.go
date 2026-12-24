package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store/systemdb"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	tracespb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

// The actual command dispatcher must construct providers before its pool, and
// flush query spans without adding anything to successful report stdout.
func TestDatabaseReportCommandStartsAndFlushesTelemetry(t *testing.T) {
	h, _ := receiptRuntimeFixture(t)
	var mu sync.Mutex
	var queryNames []string
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/traces" {
			return
		}
		reader, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error("decode trace compression")
			return
		}
		raw, err := io.ReadAll(reader)
		if closeErr := reader.Close(); closeErr != nil {
			t.Error("close compressed trace body")
		}
		if err != nil {
			t.Error("read traces")
			return
		}
		var export tracespb.ExportTraceServiceRequest
		if err := proto.Unmarshal(raw, &export); err != nil {
			t.Error("decode trace request")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, resource := range export.ResourceSpans {
			for _, scope := range resource.ScopeSpans {
				for _, span := range scope.Spans {
					for _, a := range span.Attributes {
						if a.Key == "db.query.summary" {
							queryNames = append(queryNames, a.Value.GetStringValue())
						}
					}
				}
			}
		}
	}))
	defer collector.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	environment := absentOIDCTestConfiguration()
	cfg := h.ApplicationPool().Config().ConnConfig
	authority, err := url.Parse(cfg.ConnString())
	if err != nil {
		t.Fatal("parse fixture authority")
	}
	authority.User = url.UserPassword(cfg.User, cfg.Password)
	environment["BREWMDM_DATABASE_URL"] = authority.String()
	environment["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	for key, value := range environment {
		t.Setenv(key, value)
	}
	var stdout bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := run(ctx, []string{nestedKeyReportCommand}, &stdout); err != nil {
		t.Fatal("real report command failed")
	}
	if stdout.Len() != 0 {
		t.Fatal("telemetry changed empty report stdout")
	}
	mu.Lock()
	defer mu.Unlock()
	// This report deliberately uses handwritten SQL: role verification,
	// transaction begin, report SELECT and commit. The role check and the report
	// SELECT must be exported, under the command's root span; transaction control
	// is never a span. Both statements are constant literals, named for their
	// package and function by the generated registry, never for an invented sqlc
	// declaration. Real named sqlc calls are proved
	// independently by TestDatabaseQueriesParentPrivacyAndPoolLifecycle.
	if len(queryNames) != 2 {
		t.Fatalf("real report query spans=%d, want role check and report", len(queryNames))
	}
	slices.Sort(queryNames)
	if queryNames[0] != "declarative.PostgresEngine.ReportNestedKeyRefusals" || queryNames[1] != "main.verifyDatabaseRole" {
		t.Fatalf("handwritten report SQL span names = %q, want each statement named for its package and function", queryNames)
	}
}

// All four production pool roles share the same installation and cleanup path.
// Observe real sqlc work and independent gauge streams, not constructor flags.
func TestDatabaseConstructorsKeepFourRolesAndUnregister(t *testing.T) {
	h, process := receiptRuntimeFixture(t)
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = mp.Shutdown(context.Background()) }()
	oldTP, oldMP := otel.GetTracerProvider(), otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	defer func() { otel.SetTracerProvider(oldTP); otel.SetMeterProvider(oldMP) }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var applicationPool *pgxpool.Pool
	roles := []struct {
		role obs.DatabasePoolRole
		pool *pgxpool.Pool
	}{
		{obs.DatabaseApplication, h.ApplicationPool()},
		{obs.DatabaseDelivery, h.DeliveryPool()},
		{obs.DatabaseMigration, h.MigrationPool()},
	}
	for _, item := range roles {
		cfg := item.pool.Config().ConnConfig
		authority, err := url.Parse(cfg.ConnString())
		if err != nil {
			t.Fatal("fixture authority")
		}
		authority.User = url.UserPassword(cfg.User, cfg.Password)
		pool, closePool, err := openPool(ctx, authority.String(), item.role)
		if err != nil {
			t.Fatal("instrumented constructor failed")
		}
		defer closePool()
		if item.role == obs.DatabaseApplication {
			applicationPool = pool
		}
		if _, err := systemdb.New(pool).DatabaseNow(ctx); err != nil {
			t.Fatal("sqlc role fixture failed")
		}
	}
	runner, closeReceipt, err := newReceiptMaintenanceRuntime(ctx, process, nil)
	if err != nil {
		t.Fatal("production maintenance constructor failed")
	}
	defer closeReceipt()
	if _, err := systemdb.New(runner.(*receiptMaintenanceRunner).pool).DatabaseNow(ctx); err != nil {
		t.Fatal("maintenance query fixture failed")
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &metrics); err != nil {
		t.Fatal("collect role gauges")
	}
	seen := map[string]bool{}
	for _, scope := range metrics.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "brewmdm_db_pool_max" {
				continue
			}
			data, ok := m.Data.(metricdata.Gauge[int64])
			if !ok {
				t.Fatal("pool max is not observable gauge")
			}
			for _, p := range data.DataPoints {
				role, _ := p.Attributes.Value("db.pool.role")
				if p.Value <= 0 || p.Attributes.Len() != 1 {
					t.Fatal("invalid role gauge")
				}
				seen[role.AsString()] = true
			}
		}
	}
	for _, role := range []string{"application", "delivery", "migration", "receipt-maintenance"} {
		if !seen[role] {
			t.Fatalf("missing independent %s pool", role)
		}
	}
	if len(seen) != 4 {
		t.Fatal("unbounded pool role")
	}
	if _, _, err := openPool(ctx, h.ApplicationPool().Config().ConnString(), obs.DatabasePoolRole("untrusted")); err == nil {
		t.Fatal("unknown pool role accepted")
	}
	// Preserve ordinary pgx transaction execution through the installed tracer.
	closeReceipt()
	if err := reader.Collect(ctx, &metrics); err != nil {
		t.Fatal("collect after receipt cleanup")
	}
	for _, scope := range metrics.ScopeMetrics {
		for _, m := range scope.Metrics {
			if data, ok := m.Data.(metricdata.Gauge[int64]); ok {
				for _, point := range data.DataPoints {
					role, _ := point.Attributes.Value("db.pool.role")
					if role.AsString() == "receipt-maintenance" {
						t.Fatal("receipt gauges survived cleanup")
					}
				}
			}
		}
	}
	tx, err := applicationPool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal("begin instrumented transaction")
	}
	if _, err := systemdb.New(tx).DatabaseNow(ctx); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal("transaction sqlc fixture")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit instrumented transaction")
	}
}

// The pool size is an operator-visible default: a connection string that
// names pool_max_conns keeps its size for every role, and one that does not
// gets the role default (application 16 to 32 by CPU count, others 4).
func TestOpenPoolDefaultsPoolSizeUnlessAuthorityNamesIt(t *testing.T) {
	t.Run("authority naming", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			authority string
			want      bool
		}{
			{"url query", "postgres://u:p@h/db?pool_max_conns=7", true},
			{"url query among others", "postgresql://u@h/db?sslmode=disable&pool_max_conns=7", true},
			{"url without it", "postgres://u:p@h/db?sslmode=disable", false},
			{"url password text", "postgres://u:pool_max_conns=1@h/db", false},
			{"url longer key", "postgres://u@h/db?pool_max_conns_extra=3", false},
			{"url other value text", "postgres://u@h/db?application_name=pool_max_conns", false},
			{"keyword", "host=h user=u pool_max_conns=7", true},
			{"keyword spaced equals", "host=h pool_max_conns = 7 user=u", true},
			{"keyword without it", "host=h user=u dbname=d", false},
			{"keyword quoted value text", "host=h password='a pool_max_conns=9 b' user=u", false},
			{"keyword escaped quote", "host=h password='it\\'s pool_max_conns=1' user=u", false},
			{"keyword after quoted value", "host=h password='a b' pool_max_conns=4", true},
			{"empty", "", false},
		} {
			if got := authorityNamesPoolSize(tc.authority); got != tc.want {
				t.Errorf("%s: authorityNamesPoolSize = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("role defaults", func(t *testing.T) {
		for _, tc := range []struct {
			role obs.DatabasePoolRole
			cpus int
			want int32
		}{
			{obs.DatabaseApplication, 1, 16},
			{obs.DatabaseApplication, 2, 16},
			{obs.DatabaseApplication, 4, 16},
			{obs.DatabaseApplication, 8, 32},
			{obs.DatabaseApplication, 64, 32},
			{obs.DatabaseDelivery, 1, 4},
			{obs.DatabaseDelivery, 64, 4},
			{obs.DatabaseMigration, 8, 4},
			{obs.DatabaseReceiptMaintenance, 8, 4},
		} {
			if got := defaultPoolSize(tc.role, tc.cpus); got != tc.want {
				t.Errorf("defaultPoolSize(%s, %d) = %d, want %d", tc.role, tc.cpus, got, tc.want)
			}
		}
	})

	t.Run("opened pools", func(t *testing.T) {
		h, _ := receiptRuntimeFixture(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cfg := h.ApplicationPool().Config().ConnConfig
		base, err := url.Parse(cfg.ConnString())
		if err != nil {
			t.Fatal("fixture authority")
		}
		base.User = url.UserPassword(cfg.User, cfg.Password)
		named := *base
		query := named.Query()
		query.Set("pool_max_conns", "7")
		named.RawQuery = query.Encode()
		for _, role := range []obs.DatabasePoolRole{obs.DatabaseApplication, obs.DatabaseDelivery, obs.DatabaseMigration, obs.DatabaseReceiptMaintenance} {
			pool, closePool, err := openPool(ctx, named.String(), role)
			if err != nil {
				t.Fatalf("%s: open pool with a named size failed", role)
			}
			if got := pool.Config().MaxConns; got != 7 {
				t.Errorf("%s: named pool size = %d, want 7", role, got)
			}
			closePool()
			pool, closePool, err = openPool(ctx, base.String(), role)
			if err != nil {
				t.Fatalf("%s: open pool with the default size failed", role)
			}
			if got, want := pool.Config().MaxConns, defaultPoolSize(role, runtime.NumCPU()); got != want {
				t.Errorf("%s: default pool size = %d, want %d", role, got, want)
			}
			closePool()
		}
	})
}
