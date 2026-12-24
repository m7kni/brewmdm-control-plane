package softwareupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }
func updateHarness(_ context.Context, t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	paths, err := filepath.Glob("../../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		raw, err := fs.ReadFile(os.DirFS("../../../db/schema"), filepath.Base(path))
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(path)] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	return h
}
func TestSoftwareUpdatePollingReservesBeforeHTTPAndAcrossRestart(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	transport := transportFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != CatalogueURL || request.Method != http.MethodGet {
			t.Error("production origin/method changed")
		}
		calls.Add(1)
		close(entered)
		select {
		case <-release:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}, Body: io.NopCloser(bytes.NewReader(raw)), Request: request}, nil
	})
	first := NewPoller(h.ApplicationPool(), transport)
	var wg sync.WaitGroup
	wg.Add(1)
	var firstResult PollResult
	var firstErr error
	go func() { defer wg.Done(); firstResult, firstErr = first.PollIfDue(ctx) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	restarted := NewPoller(h.ApplicationPool(), transport)
	second, err := restarted.PollIfDue(ctx)
	close(release)
	wg.Wait()
	if err != nil || second.Attempted || firstErr != nil || !firstResult.Attempted || firstResult.SnapshotID == nil || calls.Load() != 1 {
		t.Fatalf("slot not durable across process instances: first=%+v/%v second=%+v/%v calls=%d", firstResult, firstErr, second, err, calls.Load())
	}
	var stored []byte
	var storedDigest []byte
	var success, received time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT snapshot.body,snapshot.body_sha256,state.last_success_at,snapshot.fetched_at FROM mdm_software_update_catalogue_state state JOIN mdm_software_update_catalogue_snapshots snapshot ON snapshot.id=state.current_snapshot_id WHERE state.singleton`).Scan(&stored, &storedDigest, &success, &received); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if !bytes.Equal(raw, stored) || !bytes.Equal(digest[:], storedDigest) || !success.Equal(received) {
		t.Fatal("successful catalogue did not retain exact bytes/digest/receipt")
	}
	// Advance only the disposable process-edge database clock state, not the
	// production cadence. Failure must consume the next slot and retain success.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET last_attempt_at=statement_timestamp()-interval '25 hours',next_attempt_at=statement_timestamp()-interval '1 hour'+interval '1 second'`); err == nil {
		t.Fatal("mismatched reservation interval accepted")
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET last_attempt_at=statement_timestamp()-interval '25 hours',next_attempt_at=statement_timestamp()-interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	failed := NewPoller(h.ApplicationPool(), transportFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("network edge unavailable")
	}))
	failure, err := failed.PollIfDue(ctx)
	if err != nil || !failure.Attempted || failure.ErrorCode == nil || *failure.ErrorCode != "transport" {
		t.Fatalf("failed attempt not recorded: %+v %v", failure, err)
	}
	var retained uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT current_snapshot_id FROM mdm_software_update_catalogue_state WHERE singleton`).Scan(&retained); err != nil {
		t.Fatal(err)
	}
	if retained != *firstResult.SnapshotID {
		t.Fatal("transport failure erased last successful snapshot")
	}
	again, err := NewPoller(h.ApplicationPool(), failed.client.Transport).PollIfDue(ctx)
	if err != nil || again.Attempted || calls.Load() != 2 {
		t.Fatalf("failed slot retried across restart: %+v %v calls=%d", again, err, calls.Load())
	}
}
func TestSoftwareUpdateRollbackAfterCancellationReleasesTransaction(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	requestCtx, cancelRequest := context.WithCancel(ctx)
	tx, err := h.ApplicationPool().Begin(requestCtx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPollTransaction(tx)
	if _, err := tx.Exec(requestCtx, `SELECT singleton FROM mdm_software_update_catalogue_state WHERE singleton FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(requestCtx, `UPDATE mdm_software_update_catalogue_state SET last_error_code='transport' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	cancelRequest()
	rollbackPollTransaction(tx)
	// Independently acquire the same lock and read state. A no-op cleanup would
	// either retain the row lock or expose the uncommitted write on a reused tx.
	witness, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPollTransaction(witness)
	if _, err := witness.Exec(ctx, `SET LOCAL lock_timeout='500ms'`); err != nil {
		t.Fatal(err)
	}
	var code *string
	if err := witness.QueryRow(ctx, `SELECT last_error_code FROM mdm_software_update_catalogue_state WHERE singleton FOR UPDATE`).Scan(&code); err != nil {
		t.Fatalf("cancelled transaction retained catalogue lock: %v", err)
	}
	if code != nil {
		t.Fatal("cancelled transaction did not roll back its state update")
	}
	if err := witness.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	rollbackPollTransaction(witness) // Already committed transactions are harmless.
}

func TestSoftwareUpdatePollingRejectsRedirectWithoutFollowing(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	var calls atomic.Int32
	poller := NewPoller(h.ApplicationPool(), transportFunc(func(request *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://example.invalid/redirect"}}, Body: io.NopCloser(bytes.NewReader(nil)), Request: request}, nil
	}))
	result, err := poller.PollIfDue(ctx)
	if err != nil || result.ErrorCode == nil || *result.ErrorCode != "http-status" || calls.Load() != 1 {
		t.Fatalf("redirect policy bypassed: %+v %v calls=%d", result, err, calls.Load())
	}
}
