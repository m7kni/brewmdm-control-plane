package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type b0221Observer struct {
	mu     sync.Mutex
	events []obs.RequestEvent
}

func (o *b0221Observer) RequestCompleted(_ context.Context, event obs.RequestEvent) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, event)
}

// A browser-abandoned read must not be counted as a store failure or a
// completed 503. The real pool makes cancellation hit pgx inside a tx.
func TestB0221CancelledReadDoesNotReportStoreFailureOrCompleted503(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	observer := &b0221Observer{}
	entered := make(chan struct{})
	router := chi.NewRouter()
	router.Use(RequestLoggingMiddleware(logger))
	vocabulary := obs.NewRouteVocabulary([]string{"/api/v1/operations"})
	router.Use(observabilityMiddleware(observer, &vocabulary))
	router.Get("/api/v1/operations", func(w http.ResponseWriter, r *http.Request) {
		err := store.WithTx(r.Context(), harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			close(entered)
			_, err := tx.Exec(r.Context(), "SELECT pg_sleep(10)")
			return err
		})
		if err != nil {
			writeFailure(w, FailureSet{Dependency: err})
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/operations", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); router.ServeHTTP(response, request) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("transaction did not begin")
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled query did not return")
	}
	var accessStatus float64
	var storeFailures int
	for _, line := range bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte{'\n'}) {
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatalf("decode event: %v", err)
		}
		if event["event.kind"] == string(obs.EventTransactionFailed) {
			storeFailures++
		}
		if strings.Contains(string(line), "brewmdm.http.request.completed") {
			accessStatus, _ = event["http.response.status_code"].(float64)
		}
	}
	observer.mu.Lock()
	defer observer.mu.Unlock()
	var observedStatus int
	if len(observer.events) == 1 {
		observedStatus = observer.events[0].StatusCode
	}
	t.Logf("cancelled read: store_failures=%d access_status=%.0f observer_status=%d client_status=%d", storeFailures, accessStatus, observedStatus, response.Code)
	if storeFailures != 0 || accessStatus != 499 || observedStatus != 499 {
		t.Fatalf("cancelled read misclassified: store_failures=%d access_status=%.0f observer_status=%d", storeFailures, accessStatus, observedStatus)
	}
}

func TestB0221CompletedFailureRemainsObservedAfterLateCancellation(t *testing.T) {
	observer := &b0221Observer{}
	router := chi.NewRouter()
	router.Use(RequestLoggingMiddleware(nil))
	vocabulary := obs.NewRouteVocabulary([]string{"/api/v1/operations"})
	router.Use(observabilityMiddleware(observer, &vocabulary))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	router.Get("/api/v1/operations", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		cancel()
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/operations", nil).WithContext(ctx))
	observer.mu.Lock()
	defer observer.mu.Unlock()
	if response.Code != http.StatusServiceUnavailable || len(observer.events) != 1 || observer.events[0].StatusCode != http.StatusServiceUnavailable || observer.events[0].ErrorType != obs.ErrorUnexpected {
		t.Fatalf("completed failure: response=%d events=%+v", response.Code, observer.events)
	}
}
