package endpoint_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestReaderPairReconciliation(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "reconcile")
}

func TestReaderPairManualRebind(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "rebind")
}

func TestReaderPairWithdrawalOrder(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "order")
}

func TestReaderPairRetention(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "retention")
}

func TestReaderPairQueueContract(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "contract")
}

type readerReady struct{}

func (readerReady) Ready(context.Context) error { return nil }

func readerQueue(t *testing.T, f *preauthorizedEnrollmentFixture, validate bool) httpapi.EnrollmentClaimQueuePage {
	t.Helper()
	const origin = "https://control.example.test"
	pool := f.harness.ApplicationPool()
	store := auth.NewStore(pool)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readerReady{}, BrowserSessions: store, BrowserOrigin: origin, OIDC: oidc.NewUnavailableHTTPRoutesConfig(store, origin), EnrollmentClaimQueue: &httpapi.EnrollmentClaimQueueRoutesConfig{Sessions: readerBrowser{f.session}, Reads: httpapi.NewEnrollmentClaimQueueService(pool, 50), ExpectedOrigin: origin, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) []byte {
		r := httptest.NewRequest(http.MethodGet, origin+path, nil)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w.Body.Bytes()
	}
	body := get("/api/v1/device-enrollment/claims")
	var page httpapi.EnrollmentClaimQueuePage
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatal(err)
	}
	if validate {
		var document, instance map[string]any
		if err := json.Unmarshal(get("/api/v1/openapi.json"), &document); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(body, &instance); err != nil {
			t.Fatal(err)
		}
		compiler := jsonschema.NewCompiler()
		const location = origin + "/api/v1/openapi.json"
		if err := compiler.AddResource(location, document); err != nil {
			t.Fatal(err)
		}
		schema, err := compiler.Compile(location + "#/paths/~1api~1v1~1device-enrollment~1claims/get/responses/200/content/application~1json/schema")
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(instance); err != nil {
			t.Fatalf("populated reader queue violates served schema: %v", err)
		}
		for _, key := range []string{"readerChoices", "readerConfirmations"} {
			if rows, ok := instance[key].([]any); ok && len(rows) > 0 {
				row := rows[0].(map[string]any)
				row["unexpected"] = true
				if schema.Validate(instance) == nil {
					t.Fatalf("open reader row: %s", key)
				}
				delete(row, "unexpected")
			}
		}
	}
	return page
}

func sweepReaderClaim(t *testing.T, f *preauthorizedEnrollmentFixture) {
	t.Helper()
	n, err := retentiondb.New(f.harness.ApplicationPool()).TombstoneExpiredReferencedEnrollmentClaims(t.Context(), retentiondb.TombstoneExpiredReferencedEnrollmentClaimsParams{CutoffAt: pgtype.Timestamptz{Time: time.Now().Add(2 * time.Hour), Valid: true}, BatchSize: 10})
	if err != nil || n != 1 {
		t.Fatalf("expired claim sweep: %d, %v", n, err)
	}
}

// resolveReader records an Owner's manual bind of the endpoint to the paired
// Mac's channel, or a manual unbind when device is nil.
func resolveReader(t *testing.T, f *preauthorizedEnrollmentFixture, actor auth.Session, device *uuid.UUID) {
	t.Helper()
	service, err := deviceread.NewService(f.harness.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.example.test", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResolveCorrelation(t.Context(), actor, "pair-test", device, uuid.NewString()); err != nil {
		t.Fatalf("manual resolution: %v", err)
	}
}

// reconcileManualBind checks that an acknowledged manual bind survives
// repeated automatic passes as an ordinary link, not as the pairing.
func reconcileManualBind(t *testing.T, f *preauthorizedEnrollmentFixture, device uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	pool := f.harness.ApplicationPool()
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.example.test", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := service.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if err := pool.QueryRow(ctx, `SELECT agent_device_id IS NOT DISTINCT FROM $1 AND status='verified' AND NOT evidence ? 'readerOccurrenceId' FROM mdm_agent_device_correlations WHERE device_channel_id='pair-test'`, device).Scan(&ok); err != nil || !ok {
			t.Fatalf("reconciliation cleared an explicit manual bind: %v", err)
		}
	}
}

// holdReaderEndpoint holds the endpoint lock as a manual bind does until the
// withdrawal waits for it, then commits. The result waits for that commit and
// returns the last clock reading the lock holder could have recorded.
func holdReaderEndpoint(t *testing.T, f *preauthorizedEnrollmentFixture, device uuid.UUID) func() time.Time {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	tx, err := f.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR NO KEY UPDATE`, device); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	type outcome struct {
		at  time.Time
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		var result outcome
		for waiting := false; !waiting && result.err == nil; {
			select {
			case <-ctx.Done():
				result.err = ctx.Err()
			case <-time.After(10 * time.Millisecond):
				result.err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
			}
		}
		if result.err == nil {
			result.err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&result.at)
		}
		if result.err == nil {
			result.err = tx.Commit(ctx)
		}
		done <- result
	}()
	return func() time.Time {
		t.Helper()
		result := <-done
		if result.err != nil {
			t.Fatalf("withdrawal never waited for the endpoint: %v", result.err)
		}
		return result.at
	}
}

func reconcileReader(t *testing.T, f *preauthorizedEnrollmentFixture, device uuid.UUID, occurrence string, linked, checkRead bool) {
	t.Helper()
	ctx := t.Context()
	pool := f.harness.ApplicationPool()
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.example.test", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT CASE WHEN $3::boolean THEN agent_device_id=$1 AND status='verified' AND evidence->>'readerOccurrenceId'=$2 ELSE agent_device_id IS NULL AND status='uncorrelated' END FROM mdm_agent_device_correlations WHERE device_channel_id='pair-test'`, device, occurrence, linked).Scan(&ok); err != nil || !ok {
		t.Fatalf("reconciliation changed the Owner decision: %v", err)
	}
	if checkRead {
		result, err := service.Device(ctx, f.session, device.String())
		if err != nil || result.MDM.Correlation == nil || result.MDM.Correlation.Status != "verified" {
			t.Fatalf("confirmed device projection: %v", err)
		}
	}
}
