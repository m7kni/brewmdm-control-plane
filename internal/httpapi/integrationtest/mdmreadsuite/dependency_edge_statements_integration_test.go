package mdmreadsuite

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/dependencyedge"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// The statement count of a dependency report must not depend on how many edges
// it carries. The test also logs the count and the transaction time of a small
// report and of the largest one the protocol limits admit.
func TestDependencyEdgeReportStatementCountDoesNotGrowWithEdges(t *testing.T) {
	t.Parallel()
	harness := startQ1SchemaHarness(t)
	ctx := context.Background()
	tracer := &edgeReportTracer{}
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	// Open the connection first, so that its set-up is not counted as a report.
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	service := dependencyedge.NewService(pool)

	small := edgeReport("2026-08-14T10:00:00Z", edgePackage(0, 1))
	largeDocument, largeEdges := largestEdgeReport("2026-08-14T10:00:00Z")
	counts := map[string]int{}
	devices := map[string]string{}
	for _, report := range []struct {
		name  string
		raw   []byte
		edges int
	}{{"small", small, 2}, {"large", largeDocument, largeEdges}} {
		deviceID, _ := q1SeedAgent(ctx, t, harness, "active")
		devices[report.name] = deviceID
		tracer.reset()
		if _, err := service.Report(ctx, deviceID, report.raw); err != nil {
			t.Fatalf("%s report: %v", report.name, err)
		}
		statements, elapsed := tracer.take()
		counts[report.name] = statements
		t.Logf("%s report: edges=%d bytes=%d statements=%d transaction=%s", report.name, report.edges, len(report.raw), statements, elapsed)
		var rows, declared int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE family='declared') FROM device_homebrew_dependency_edge_current WHERE device_id=$1`, deviceID).Scan(&rows, &declared); err != nil {
			t.Fatal(err)
		}
		if rows != report.edges || declared != report.edges/2 {
			t.Fatalf("%s report stored %d rows, %d declared; want %d and %d", report.name, rows, declared, report.edges, report.edges/2)
		}
	}
	if counts["small"] != counts["large"] {
		t.Errorf("statement count grows with edges: small=%d large=%d", counts["small"], counts["large"])
	}

	stored := func() {
		t.Helper()
		var tapKey, token, dependencyTapKey, dependencyToken string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT dependent_tap_key, dependent_token, dependency_tap_key, dependency_token FROM device_homebrew_dependency_edge_current WHERE device_id=$1 AND family='installed'`, devices["small"]).Scan(&tapKey, &token, &dependencyTapKey, &dependencyToken); err != nil {
			t.Fatal(err)
		}
		if tapKey != "" || token != "p0" || dependencyTapKey != "" || dependencyToken != "0" {
			t.Fatalf("installed edge=%q %q %q %q", tapKey, token, dependencyTapKey, dependencyToken)
		}
	}
	stored()
	// The decoder refuses a repeated edge. An edge the database refuses fails
	// the whole report and leaves the previous projection in place.
	edge := `{"tap":null,"token":"a"}`
	for _, refused := range []struct {
		name  string
		edges string
		want  error
	}{
		{"duplicate", edge + "," + edge, dependencyedge.ErrInvalidInput},
		{"unstorable", edge + `,{"tap":null,"token":"b\u0000c"}`, dependencyedge.ErrUnavailable},
	} {
		raw := edgeReport("2026-08-14T11:00:00Z", `{"identity":{"tap":null,"token":"p1"},"declaredDependencies":[`+refused.edges+`],"installedDependencies":[]}`)
		if _, err := service.Report(ctx, devices["small"], raw); !errors.Is(err, refused.want) {
			t.Fatalf("%s edge error=%v, want %v", refused.name, err, refused.want)
		}
		stored()
		var observations int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM homebrew_dependency_edge_observations WHERE device_id=$1`, devices["small"]).Scan(&observations); err != nil || observations != 1 {
			t.Fatalf("%s edge left observations=%d err=%v", refused.name, observations, err)
		}
	}
}

func edgeReport(collectedAt string, packages ...string) []byte {
	return []byte(`{"hashRevision":"brewmdm.homebrew-dependency-edges/v1","collectedAt":"` + collectedAt + `","packages":[` + strings.Join(packages, ",") + `]}`)
}

// edgePackage has the same number of edges in each family.
func edgePackage(index, edges int) string {
	list := make([]string, edges)
	for i := range list {
		list[i] = `{"tap":null,"token":"` + strconv.FormatInt(int64(i), 36) + `"}`
	}
	joined := strings.Join(list, ",")
	return `{"identity":{"tap":null,"token":"p` + strconv.Itoa(index) + `"},"declaredDependencies":[` + joined + `],"installedDependencies":[` + joined + `]}`
}

// largestEdgeReport adds full packages until the next one would pass the byte
// limit, which short tokens reach before the package and node limits.
func largestEdgeReport(collectedAt string) ([]byte, int) {
	perPackage := int(protocol.HomebrewDependencyEdgesV1MaximumEdgesPerPackage)
	size := uint64(len(edgeReport(collectedAt)))
	var packages []string
	for index := range int(protocol.HomebrewDependencyEdgesV1MaximumPackageRecords) {
		next := edgePackage(index, perPackage)
		if size+uint64(len(next))+1 > protocol.HomebrewDependencyEdgesV1OuterIngressBytes {
			break
		}
		size += uint64(len(next)) + 1
		packages = append(packages, next)
	}
	return edgeReport(collectedAt, packages...), 2 * perPackage * len(packages)
}

// edgeReportTracer counts statements and times the span from BEGIN to the end
// of COMMIT. It never records arguments.
type edgeReportTracer struct {
	mu           sync.Mutex
	statements   int
	began, ended time.Time
}

type edgeReportCommit struct{}

func (tracer *edgeReportTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	tracer.mu.Lock()
	defer tracer.mu.Unlock()
	tracer.statements++
	if strings.HasPrefix(data.SQL, "begin") {
		tracer.began = time.Now()
	}
	return context.WithValue(ctx, edgeReportCommit{}, data.SQL == "commit")
}

func (tracer *edgeReportTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(edgeReportCommit{}) == true {
		tracer.mu.Lock()
		defer tracer.mu.Unlock()
		tracer.ended = time.Now()
	}
}

func (tracer *edgeReportTracer) reset() {
	tracer.mu.Lock()
	defer tracer.mu.Unlock()
	tracer.statements, tracer.began, tracer.ended = 0, time.Time{}, time.Time{}
}

func (tracer *edgeReportTracer) take() (int, time.Duration) {
	tracer.mu.Lock()
	defer tracer.mu.Unlock()
	return tracer.statements, tracer.ended.Sub(tracer.began)
}
