package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func adeCommandEnvironment(t *testing.T, h *testdb.Harness) {
	t.Helper()
	values := absentOIDCTestConfiguration()
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	connectionURL := func(pool *pgxpool.Pool) string {
		cfg := pool.Config().ConnConfig
		u, err := url.Parse(cfg.ConnString())
		if err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(cfg.User, cfg.Password)
		return u.String()
	}
	values["BREWMDM_DATABASE_URL"] = connectionURL(h.ApplicationPool())
	values["BREWMDM_MIGRATION_DATABASE_URL"] = connectionURL(h.MigrationPool())
	values["BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL"] = connectionURL(h.DeliveryPool())
	values["BREWMDM_MDM_ENABLED"] = "true"
	values["BREWMDM_MDM_TOPIC"] = "com.apple.mgmt.fixture"
	values["BREWMDM_MDM_PUSH_SECRET_REFERENCE"] = "fixture:push"
	values["BREWMDM_MDM_PUSH_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE"] = "fixture:scep"
	values["BREWMDM_MDM_SCEP_CA_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_ASSET_ORIGIN"] = "https://assets.example.test"
	for k, v := range values {
		t.Setenv(k, v)
	}
}

// This crosses the public run dispatcher and actual host-command handler, role
// check, envelope manager, canonical source, transaction and custody-backed
// product client. A missing command registration must fail the silent import.
func TestADEHostCommandsEncryptedCustody(t *testing.T) {
	_, _, _ = commandTelemetryCollector(t)
	// Prepared custody needs the actual current schema and ledger, not a
	// pre-onboarding fragment subset missing its authenticated projections.
	h := startLedgerSchemaHarness(t)
	adeCommandEnvironment(t, h)
	var calls, accountCalls atomic.Int64
	serverID := "synthetic-opaque-server"
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Host != "mdmenrollment.apple.com" || r.Method != "GET" {
			t.Error("provider fixed-origin read boundary violated")
			w.WriteHeader(400)
			return
		}
		switch r.URL.Path {
		case "/session":
			_, _ = io.WriteString(w, `{"auth_session_token":"private-session-marker"}`)
		case "/account":
			accountCalls.Add(1)
			_, _ = io.WriteString(w, `{"server_uuid":"`+serverID+`","server_name":"synthetic server","admin_id":"private-account-hint"}`)
		default:
			t.Error("unexpected provider endpoint")
			w.WriteHeader(400)
		}
	}))
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	dialer := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}}
	transport := &http.Transport{DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "mdmenrollment.apple.com:443" {
			return nil, errors.New("fixture refuses unexpected origin")
		}
		return dialer.DialContext(ctx, network, strings.TrimPrefix(fixture.URL, "https://"))
	}}
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous; transport.CloseIdleConnections() })
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "private-token-marker")
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	raw := []byte(`{"consumer_key":"private-consumer-marker","consumer_secret":"private-secret-marker","access_token":"private-access-marker","access_secret":"private-access-secret-marker","access_token_expiry":"` + expiry.Format(time.RFC3339Nano) + `"}`)
	defer clear(raw)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(args []string) (string, error) {
		var output bytes.Buffer
		err := run(t.Context(), args, &output)
		var logged bytes.Buffer
		if err != nil {
			newStartupFailureLogger("development")(&logged, err)
		}
		for _, secret := range []string{"private-", "consumer_key", "consumer_secret", "access_token", "access_secret"} {
			if strings.Contains(output.String(), secret) || strings.Contains(logged.String(), secret) {
				t.Fatal("command leaked private input")
			}
		}
		return output.String(), err
	}
	if output, err := invoke([]string{"mdm-import-ade", path}); err != nil || output != "" {
		t.Fatalf("silent import failed: %v", err)
	}
	expected := `{"server_uuid":"synthetic-opaque-server","server_name":"synthetic server","expires_at":"` + expiry.Format(time.RFC3339Nano) + `"}` + "\n"
	if output, err := invoke([]string{"mdm-ade-account"}); err != nil || output != expected {
		t.Fatalf("custody account projection failed: %v", err)
	}
	serverID = "different-opaque-server"
	if output, err := invoke([]string{"mdm-import-ade", path}); !errors.Is(err, ade.ErrServerChanged) || output != "" {
		t.Fatalf("unconfirmed server switch accepted: %v", err)
	}
	if output, err := invoke([]string{"mdm-import-ade", path, "--confirm-server-change=" + serverID}); err != nil || output != "" {
		t.Fatalf("exact confirmed switch refused: %v", err)
	}
	expected = strings.Replace(expected, "synthetic-opaque-server", serverID, 1)
	if output, err := invoke([]string{"mdm-ade-account"}); err != nil || output != expected {
		t.Fatalf("replacement account unavailable: %v", err)
	}
	var auditCount int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events`).Scan(&auditCount); err != nil || auditCount != 0 {
		t.Fatal("unexpected audit fields")
	}
	t.Run("anchored-mail-quota", func(t *testing.T) {
		t.Chdir(directory)
		// Keep the retired delivery key out of both arms so the wrong key is
		// rejected by the persisted anchor, not by an environment comparison.
		for _, key := range []string{"BREWMDM_MAGIC_LINK_DELIVERY_KEY", "BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION"} {
			t.Setenv(key, "")
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv(config.MailQuotaKeyVersionKey, "1")
		t.Setenv(config.MailQuotaKeyKey, recoveryFixtureKey(0x37))
		configurePreauthorizedEnrollmentKeys(t)
		process, err := config.LoadOperational(os.LookupEnv)
		if err != nil {
			t.Fatal(err)
		}
		// Establish the fixture independently of either dispatcher entry so a
		// missing command preflight cannot silently leave it unanchored.
		if err := preflightCommandWrite(t.Context(), h.ApplicationPool(), process); err != nil {
			t.Fatalf("record fixture key checks: %v", err)
		}
		var anchored bool
		if err := h.AdminPool().QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM public.instance_key_checks WHERE domain = 'mail-quota' AND key_version = 1)`).Scan(&anchored); err != nil || !anchored {
			t.Fatalf("fixture has no mail quota anchor: %v", err)
		}

		for _, test := range []struct {
			args       []string
			wantOutput string
		}{
			{[]string{"mdm-ade-account"}, expected},
			{[]string{"mdm-import-ade", path}, ""},
		} {
			t.Run(test.args[0], func(t *testing.T) {
				beforeRows := recoveryRowDigests(t, h)
				beforeCalls := calls.Load()
				t.Run("wrong-key", func(t *testing.T) {
					t.Setenv(config.MailQuotaKeyKey, recoveryFixtureKey(0x71))
					var output bytes.Buffer
					assertRecoveryWrongKey(t, run(t.Context(), test.args, &output), config.MailQuotaKeyKey)
					if !maps.Equal(beforeRows, recoveryRowDigests(t, h)) {
						t.Error("wrong mail quota key changed persisted rows")
					}
					if calls.Load() != beforeCalls {
						t.Error("wrong mail quota key reached the provider")
					}
					if output.Len() != 0 {
						t.Error("wrong mail quota key wrote to stdout")
					}
					entries, err := os.ReadDir(directory)
					if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
						t.Errorf("wrong mail quota key did not leave only the input file: %v", err)
					}
				})
				t.Run("wrong-data-and-lookup-keys", func(t *testing.T) {
					refuseWrongDurableKeys(t, h, []string{dekWrappingKeySetting, lookupKeySetting}, func(t *testing.T) (string, error) {
						var output bytes.Buffer
						err := run(t.Context(), test.args, &output)
						if calls.Load() != beforeCalls {
							t.Error("wrong durable key reached the provider")
						}
						return output.String(), err
					})
				})
				t.Run("matching-key", func(t *testing.T) {
					beforeAccountCalls := accountCalls.Load()
					var output bytes.Buffer
					if err := run(t.Context(), test.args, &output); err != nil || output.String() != test.wantOutput {
						t.Fatalf("matching mail quota key did not complete the command: %v", err)
					}
					if accountCalls.Load() == beforeAccountCalls {
						t.Error("matching mail quota key did not reach the local account endpoint")
					}
				})
			})
		}
	})

	// These refusals prove the handler stays off before source or provider access.
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if strings.HasPrefix(key, "BREWMDM_MDM_") && key != "BREWMDM_MDM_ENABLED" {
			t.Setenv(key, "")
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("BREWMDM_MDM_ENABLED", "false")
	before := calls.Load()
	if output, err := invoke([]string{"mdm-import-ade", "/nonexistent-never-opened"}); err == nil || err.Error() != "MDM is disabled" || output != "" || calls.Load() != before {
		t.Fatalf("default-off ordering failed: %v", err)
	}
}

func TestADEHostFlagBoundary(t *testing.T) {
	for _, flags := range [][]string{{"--yes"}, {"--confirm-server-change="}, {"--confirm-server-change=bad\nidentifier"}, {"--confirm-server-change=" + strings.Repeat("a", 256)}, {"--acknowledge-account-hint-change", "--acknowledge-account-hint-change"}, {"--confirm-server-change=one", "--confirm-server-change=two"}} {
		args := append([]string{"mdm-import-ade", "/missing-token"}, flags...)
		var output bytes.Buffer
		if err := run(t.Context(), args, &output); err == nil || err.Error() != "ADE import confirmation invalid" || output.Len() != 0 {
			t.Fatalf("host confirmation boundary failed: %v", err)
		}
	}
}
