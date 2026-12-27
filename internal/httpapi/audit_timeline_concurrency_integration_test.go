package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// concurrentAuditSessions is a race-free session stub for parallel requests.
type concurrentAuditSessions struct{}

func (concurrentAuditSessions) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return auth.Session{ID: "760bc28a-74c1-44ae-98c0-5b345fa8c56e", UserID: "7fa55824-4251-4bd9-99a8-e087c293e474", Scope: auth.GeneralSession}, nil
}

type lockedLogBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedLogBuffer) records(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var records []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(b.buffer.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("log line is not JSON: %v", err)
		}
		records = append(records, record)
	}
	return records
}

// The stage console proof runs four Playwright projects against one process. Each opens
// the audit viewer at the same moment, and one of them aborts a superseded read. A
// third concurrent read must queue for the bounded timeline admission, not fail with
// 503, and an aborted read must neither be reported as 503 nor disturb its neighbours.
func TestAuditTimelineConcurrentReadersAndAbortsPostgres(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startQ1SchemaHarness(t)
	actor := uuid.NewString()
	at := time.Date(2026, 10, 25, 3, 41, 0, 0, time.UTC)
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data)
		SELECT 'user.authenticated',$1::uuid,$1::uuid,$2::timestamptz + n * interval '1 millisecond','{}'::jsonb FROM generate_series(1,180) AS n`, actor, at); err != nil {
		t.Fatal(err)
	}
	service, err := auditexport.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	logs := &lockedLogBuffer{}
	router := chi.NewRouter()
	router.Use(RequestLoggingMiddleware(slog.New(slog.NewJSONHandler(logs, nil))))
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: concurrentAuditSessions{}, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	read := func(requestCtx context.Context, query string) int {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/audit-events/timeline"+query, nil).WithContext(requestCtx)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response.Code
	}
	queries := []string{"", "?q=authenticated", "?category=user&q=authenticated", "?category=user&q=authenticated&actor=" + actor}

	type outcome struct {
		label  string
		status int
	}
	var mu sync.Mutex
	var failures []outcome
	record := func(label string, status int) {
		if status != http.StatusOK {
			mu.Lock()
			failures = append(failures, outcome{label, status})
			mu.Unlock()
		}
	}

	// Phase 1: a slow read holds the pool's attention (an exclusive lock taken by the
	// table owner stands in for any read slower than its neighbours). Four projects
	// arrive together, two readers each, and two further reads are aborted by the client.
	lockTx, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockTx.Exec(ctx, `LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	start := make(chan struct{})
	for project := range 4 {
		for reader := range 2 {
			group.Add(1)
			go func() {
				defer group.Done()
				<-start
				record(fmt.Sprintf("held project=%d reader=%d", project, reader), read(ctx, queries[project]))
			}()
		}
	}
	for abort := range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			abortCtx, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
			defer cancel()
			_ = read(abortCtx, queries[abort])
		}()
	}
	close(start)
	time.Sleep(300 * time.Millisecond)
	if err := lockTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	group.Wait()

	// Phase 2: an unblocked storm; every fourth read in each project is aborted mid-flight.
	start = make(chan struct{})
	for project := range 4 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			for step := range 12 {
				if step%4 == 3 {
					abortCtx, cancel := context.WithTimeout(ctx, time.Duration(step)*time.Millisecond)
					_ = read(abortCtx, queries[(project+step)%len(queries)])
					cancel()
					continue
				}
				record(fmt.Sprintf("storm project=%d step=%d", project, step), read(ctx, queries[(project+step)%len(queries)]))
			}
		}()
	}
	close(start)
	group.Wait()

	if len(failures) != 0 {
		t.Fatalf("concurrent timeline reads failed: %+v", failures)
	}
	for _, entry := range logs.records(t) {
		if entry["msg"] == "brewmdm.http.request.completed" && entry["http.response.status_code"] == float64(http.StatusServiceUnavailable) {
			t.Fatalf("a timeline read was logged as 503 (an aborted read must be 499 and a live one must succeed): %+v", entry)
		}
	}
}
