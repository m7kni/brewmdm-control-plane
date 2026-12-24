//go:build brewmdm_ade_fixture

// Requires the external synthetic CMS directory and trust-root overlay; the gate compiles this file but does not run its tests.
package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

type runtimeIssuerResponse struct {
	status int
	body   []byte
	err    error
}

func runtimeIssuerPost(server string, body []byte) runtimeIssuerResponse {
	r, err := http.Post(server+"/mdm/v1/ade/enroll", "", bytes.NewReader(body))
	if err != nil {
		return runtimeIssuerResponse{err: err}
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(r.Body)
	return runtimeIssuerResponse{r.StatusCode, raw, err}
}
func waitRuntimePushBlock(t *testing.T, f *runtimeADEFixture, pid int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("production issuer did not reach the real held push-row wait")
		case <-tick.C:
			var waiting bool
			if err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				return
			}
		}
	}
}

func TestMDMADEProductionPushCurrentnessFixture(t *testing.T) {
	for _, kind := range []string{"selector-topic", "custody-leaf", "earlier-deadline"} {
		t.Run(kind, func(t *testing.T) {
			f := newRuntimeADEFixture(t)
			ctx := t.Context()
			blocker, err := f.h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Rollback(ctx)
			var pid int
			if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			statement := `UPDATE mdm_instance_credentials SET push_topic='com.apple.mgmt.changed' WHERE credential_kind='push-certificate'`
			if kind == "custody-leaf" {
				statement = `UPDATE mdm_push_custody SET certificate_tag=set_byte(certificate_tag,0,get_byte(certificate_tag,0)#1) WHERE custody_id=(SELECT replace(secret_reference,'postgres:mdm-push-custody:','')::uuid FROM mdm_instance_credentials WHERE credential_kind='push-certificate')`
			}
			if kind == "earlier-deadline" {
				statement = `UPDATE mdm_instance_credentials SET updated_at=updated_at WHERE credential_kind='push-certificate'`
			}
			if _, err := blocker.Exec(ctx, statement); err != nil {
				t.Fatal(err)
			}
			done := make(chan runtimeIssuerResponse, 1)
			raw := runtimeCMS(t)
			var earlier context.Context
			if kind == "earlier-deadline" {
				var cancel context.CancelFunc
				earlier, cancel = context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				request := httptest.NewRequest(http.MethodPost, "/mdm/v1/ade/enroll", bytes.NewReader(raw)).WithContext(earlier)
				go func() {
					out := httptest.NewRecorder()
					f.router.ServeHTTP(out, request)
					done <- runtimeIssuerResponse{out.Code, bytes.Clone(out.Body.Bytes()), nil}
				}()
			} else {
				go func() { done <- runtimeIssuerPost(f.server.URL, raw) }()
			}
			waitRuntimePushBlock(t, f, pid)
			if kind != "earlier-deadline" {
				if err := blocker.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case result := <-done:
				// The existing outer request logger suppresses all late writes when
				// its ORIGINAL caller context has expired (499 attribution, zero wire
				// bytes). The operation-budget child timeout still maps to 503.
				expectedStatus := 503
				if earlier != nil {
					expectedStatus = 200
				}
				if result.err != nil || result.status != expectedStatus || len(result.body) != 0 {
					t.Fatalf("changed/expired prepared push escaped: status=%d bytes=%d err=%v", result.status, len(result.body), result.err)
				}
				if earlier != nil && earlier.Err() != context.DeadlineExceeded {
					t.Fatal("earlier original deadline did not expire")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("issuer lost original deadline or held-row progress")
			}
			var count int
			if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_profile_provenance`).Scan(&count); err != nil || count != 0 {
				t.Fatalf("failed push check left reservation count=%d err=%v", count, err)
			}
		})
	}
}

func TestMDMADEProductionPushTailFixture(t *testing.T) {
	f := newRuntimeADEFixture(t)
	// Real deferred same-transaction movement after the initial lock/compare.
	// Only the held ORIGINAL-image tail can distinguish it from valid input.
	if _, err := f.h.MigrationPool().Exec(t.Context(), `CREATE FUNCTION runtime_move_selected_push() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE mdm_instance_credentials SET expires_at=expires_at+interval '1 second' WHERE credential_kind='push-certificate'; RETURN NEW; END $$;
 CREATE CONSTRAINT TRIGGER runtime_move_selected_push AFTER INSERT ON mdm_ade_profile_provenance DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION runtime_move_selected_push()`); err != nil {
		t.Fatal(err)
	}
	result := runtimeIssuerPost(f.server.URL, runtimeCMS(t))
	if result.err != nil || result.status != 503 || len(result.body) != 0 {
		t.Fatalf("held push tail missed deferred movement: status=%d bytes=%d err=%v", result.status, len(result.body), result.err)
	}
	var count int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_profile_provenance`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("deferred movement was not rolled back: %d %v", count, err)
	}
}

func TestMDMADEProductionIssuerCommitFixture(t *testing.T) {
	for _, lostACK := range []bool{false, true} {
		t.Run(map[bool]string{false: "failed-before-send", true: "server-committed-ACK-lost"}[lostACK], func(t *testing.T) {
			f := newRuntimeADEFixture(t)
			cfg := f.pool.Config().Copy()
			var observed atomic.Bool
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &runtimeCommitSocket{Conn: conn, reader: bufio.NewReader(conn), lostACK: lostACK, observed: &observed}, nil
			}
			pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			prep, err := newMDMPreparations(f.process, pool, f.factory)
			if err != nil {
				t.Fatal(err)
			}
			routes, err := newMDMRuntime(f.process, pool, f.manager, prep.core, prep.credentials, prep.escrow, prep.verifier, nil)
			if err != nil {
				t.Fatal(err)
			}
			router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: databaseReadiness{pool: pool}, MDM: routes})
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(router)
			defer server.Close()
			result := runtimeIssuerPost(server.URL, runtimeCMS(t))
			if !observed.Load() || result.err != nil || result.status != 503 || len(result.body) != 0 {
				t.Fatalf("production issuer COMMIT suppression observed=%t status=%d bytes=%d err=%v", observed.Load(), result.status, len(result.body), result.err)
			}
			var provenance, challenges int
			if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_ade_profile_provenance),(SELECT count(*) FROM mdm_scep_challenges)`).Scan(&provenance, &challenges); err != nil {
				t.Fatal(err)
			}
			expected := 0
			if lostACK {
				expected = 1
			}
			if provenance != expected || challenges != expected {
				t.Fatalf("actual server commit outcome provenance=%d challenges=%d want=%d", provenance, challenges, expected)
			}
		})
	}
}

func TestMDMADEProductionIngressRefusalsFixture(t *testing.T) {
	f := newRuntimeADEFixture(t)
	maximum, err := f.prep.verifier.MaximumBodyBytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path string
		body []byte
	}{
		{"/mdm/v1/ade/enroll", []byte("not CMS")},
		{"/mdm/v1/ade/enroll?profile=caller-selected", runtimeCMS(t)},
		{"/mdm/v1/ade/enroll", []byte(strings.Repeat("x", maximum+1))},
	} {
		response, err := http.Post(f.server.URL+test.path, "application/json", bytes.NewReader(test.body))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 400 || len(raw) != 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("ingress refusal status=%d bytes=%d err=%v", response.StatusCode, len(raw), err)
		}
	}
	var count int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_profile_provenance`).Scan(&count); err != nil || count != 0 {
		t.Fatal("refused ingress published reservation")
	}
}
