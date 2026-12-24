package endpoint_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestReaderPairContention(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "contention")
}

func proveReaderContention(t *testing.T, m *projectionMac) {
	policies, _ := mountProjectionAgent(t, m)
	activateOpenPolicy(t, m.f, policies)
	token := m.session(t, "combined", combinedCandidateSchema, combinedReaders)
	body := m.candidate(t, combinedCandidateSchema, combinedReaders)
	pool := m.f.harness.ApplicationPool()
	ctx := t.Context()
	// A lifecycle writer holds the channel. Waiting would invert the lock order.
	lock, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(ctx) }()
	if err := mdm.LockDeviceChannel(ctx, lock, "pair-test"); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		t.Run(method, func(t *testing.T) {
			var logs bytes.Buffer
			h := httpapi.RequestLoggingMiddleware(slog.New(slog.NewJSONHandler(&logs, nil)))(m.router)
			req := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/challenges", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if method == http.MethodGet {
				req = httptest.NewRequest(http.MethodGet, "/agent/v1/policy/effective", nil)
				req.Header.Set("Authorization", "Bearer "+token)
			}
			bounded, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			response := httptest.NewRecorder()
			h.ServeHTTP(response, req.WithContext(bounded))
			if response.Code != 503 || !bytes.Contains(response.Body.Bytes(), []byte(`"retryable":true`)) || bytes.Contains(response.Body.Bytes(), []byte("reader-pair-busy")) {
				t.Fatalf("busy response status %d, want generic retryable 503", response.Code)
			}
			if bytes.Contains(logs.Bytes(), []byte("brewmdm.store.transaction.failed")) || !bytes.Contains(logs.Bytes(), []byte(`"error.type":"reader-pair-busy"`)) {
				t.Errorf("busy reader logged a store failure = %v, received a busy cause = %v", bytes.Contains(logs.Bytes(), []byte("brewmdm.store.transaction.failed")), bytes.Contains(logs.Bytes(), []byte("reader-pair-busy")))
			}
		})
	}
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if response := m.send(http.MethodPost, "/agent/v1/authentication/challenges", "", "", body); response.Code != http.StatusOK {
		t.Fatalf("challenge after release: %d", response.Code)
	}

	m.fetch(t, token, http.StatusOK)
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	issue := device.NewAuthenticationChallengeService(pool, nil)
	// Cancel only once PostgreSQL confirms each operation is inside its first query.
	for name, call := range map[string]func(context.Context) error{
		"challenge": func(ctx context.Context) error {
			_, err := issue.Issue(ctx, device.AuthenticationChallengeRequest{UnsignedBody: body})
			return err
		},
		"policy": func(ctx context.Context) error { _, err := policies.EffectiveForDelivery(ctx, digest[:]); return err },
	} {
		t.Run("cancel "+name, func(t *testing.T) {
			admin := m.f.harness.AdminPool()
			ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			tx, err := admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err = tx.Exec(ctx, "LOCK TABLE brewmdm_instance_identity IN ACCESS EXCLUSIVE MODE"); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			request, cancel := context.WithCancel(obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil))))
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- call(request) }()
			for {
				var waiting bool
				if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))").Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case early := <-done:
					t.Fatalf("operation returned before reaching the lock (error type %T)", early)
				case <-time.After(10 * time.Millisecond):
				}
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) || bytes.Contains(logs.Bytes(), []byte("brewmdm.store.transaction.failed")) {
					t.Errorf("cancelled %s matched cancellation = %v, logged a database failure = %v", name, errors.Is(err, context.Canceled), bytes.Contains(logs.Bytes(), []byte("brewmdm.store.transaction.failed")))
				}
			case <-ctx.Done():
				t.Fatal("operation ignored cancellation")
			}
		})
	}
}
