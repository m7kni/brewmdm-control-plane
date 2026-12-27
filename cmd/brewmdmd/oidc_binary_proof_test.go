//go:build console_bundle && oidc_binary_proof

package main

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// TestServingBinaryOIDCJourney is a focused hosted check. It needs the built
// console, provisioned SBOM tools, Chromium and the ordinary testdb runtime.
// The child is the release-shaped, no-argument command, not the Go test binary.
func TestServingBinaryOIDCJourney(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Minute)
	defer cancel()
	work := t.TempDir()
	validators := filepath.Join(os.Getenv("RUNNER_TEMP"), "sbom-validators")
	browsers := os.Getenv("PLAYWRIGHT_BROWSERS_PATH")
	if !filepath.IsAbs(validators) || !filepath.IsAbs(browsers) {
		t.Fatal("the hosted proof needs provisioned SBOM tools and PLAYWRIGHT_BROWSERS_PATH")
	}

	binary := filepath.Join(work, "brewmdmd")
	build := exec.CommandContext(ctx, "go", "build", "-tags=http2legacy,console_bundle", "-o", binary, ".") // #nosec G204 -- fixed package and tags; output belongs to this test.
	// This child has release tags, not the test runner's flags or proof tag.
	build.Env = append(slices.DeleteFunc(build.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "GOFLAGS=")
	}), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build serving command: %v\n%s", err, output)
	}

	h := startLedgerSchemaHarness(t)
	databaseAddress := startBinaryProofDatabaseRelay(t, h)
	// brewmdmd binds its own listener. Hand it a freshly allocated port and
	// require the child to stay alive as well as answering readiness.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("reserve a daemon loopback port")
	}
	backend := &url.URL{Scheme: "http", Host: listener.Addr().String()}
	if err := listener.Close(); err != nil {
		t.Fatal("release the daemon loopback port")
	}
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	proxy := httputil.NewSingleHostReverseProxy(backend)
	proxy.Transport = transport
	// Seed after the real first-Owner callback commits, without replacing its
	// response or changing what the browser sends to the list route.
	seedList := sync.OnceValue(func() error {
		return seedBinaryProofPreauthorisations(ctx, h.AdminPool())
	})
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.StatusCode == http.StatusSeeOther && response.Request.URL.Path == "/api/v1/auth/oidc/callback" {
			return seedList()
		}
		return nil
	}
	edge := httptest.NewTLSServer(proxy)
	t.Cleanup(edge.Close)
	// A different site from the IdP's numeric loopback address: the browser
	// must really carry its Lax callback cookies on cross-site navigation.
	origin := strings.Replace(edge.URL, "127.0.0.1", "localhost", 1)
	redirect := origin + "/api/v1/auth/oidc/callback"
	const firstOwnerEmail = "first-owner@example.test"
	idp := startFixtureIdentityProvider(t, redirect, ordinaryOIDCOwnerSubject, map[string]map[string]any{
		ordinaryOIDCOwnerSubject: {"email": firstOwnerEmail, "email_verified": true},
	})
	roots := filepath.Join(work, "idp-ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.server.Certificate().Raw})
	if err := os.WriteFile(roots, cert, 0o600); err != nil {
		t.Fatal("write the fixture trust root")
	}

	// No telemetry leaves the test. The same listener refuses any non-loopback
	// outbound HTTP proxy attempt instead of forwarding it.
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && !r.URL.IsAbs() && strings.HasPrefix(r.URL.Path, "/v1/") {
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(sink.Close)
	values := servingEnvironment(idp.server.URL)
	values[config.OIDCRedirectURIKey] = redirect
	values[config.OIDCInitialOwnerEmailKey] = firstOwnerEmail
	values["BREWMDM_PUBLIC_ORIGIN"] = origin
	values["BREWMDM_HTTP_ADDR"] = backend.Host
	// This label permits only the fixture's loopback PostgreSQL without TLS.
	// No development sign-in inputs, accounts, sessions or seeds are installed.
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	values["BREWMDM_DATABASE_URL"] = binaryProofDatabaseURL(h.ApplicationPool(), databaseAddress)
	values["BREWMDM_MIGRATION_DATABASE_URL"] = binaryProofDatabaseURL(h.MigrationPool(), databaseAddress)
	values["BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL"] = binaryProofDatabaseURL(h.ReceiptMaintenancePool(), databaseAddress)
	values["BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT"] = t.TempDir()
	// The normal serving composition needs the synthetic lookup key pair to
	// mount the Owner list. The proof does not mint.
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "1"
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = recoveryFixtureKey(0x23)
	values["BREWMDM_JAVA_EXECUTABLE_PATH"] = filepath.Join(validators, "jdk/bin/java")
	values["BREWMDM_JENA_SHACL_PATH"] = filepath.Join(validators, "jena/bin/shacl")
	values["BREWMDM_SPDX_TOOLS_JAR_PATH"] = filepath.Join(validators, "tools-java/tools-java-2.0.4-jar-with-dependencies.jar")

	daemon := exec.CommandContext(ctx, binary) // #nosec G204 -- the executable just built above; no arguments.
	daemon.Dir = work
	daemon.Env = []string{"HOME=" + work, "PATH=" + os.Getenv("PATH"), "SSL_CERT_FILE=" + roots,
		"OTEL_EXPORTER_OTLP_ENDPOINT=" + sink.URL,
		"HTTP_PROXY=" + sink.URL, "HTTPS_PROXY=" + sink.URL}
	for key, value := range values {
		daemon.Env = append(daemon.Env, key+"="+value)
	}
	daemon.Cancel = func() error { return daemon.Process.Signal(syscall.SIGTERM) }
	daemon.WaitDelay = 12 * time.Second
	if err := daemon.Start(); err != nil {
		t.Fatalf("start serving command: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		_ = daemon.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		cancel()
		<-exited
	})
	waitForBinaryProofReadiness(ctx, t, backend, transport, exited)

	pool := h.AdminPool()
	var empty bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM users)
		AND NOT EXISTS (SELECT 1 FROM oidc_identities)
		AND NOT EXISTS (SELECT 1 FROM sessions)`).Scan(&empty); err != nil {
		t.Fatal("read pre-callback fixture state")
	}
	if !empty {
		t.Fatal("the ready console must have no users, identities or sessions before the first callback")
	}

	browserCtx, stop := context.WithTimeout(ctx, 90*time.Second)
	defer stop()
	browser := exec.CommandContext(browserCtx, "node", "e2e/fixtures/oidc-binary-journey.mjs")
	browser.Dir = "../../web"
	browser.Env = []string{"HOME=" + work, "PATH=" + os.Getenv("PATH"), "PLAYWRIGHT_BROWSERS_PATH=" + browsers,
		"BREWMDM_PROOF_CONSOLE_ORIGIN=" + origin, "BREWMDM_PROOF_PROVIDER_ORIGIN=" + idp.server.URL,
		"BREWMDM_PROOF_DENY_PROXY=" + sink.URL,
		"BREWMDM_PROOF_MAX_AGE=" + strconv.FormatInt(int64(authz.FreshnessWindow/time.Second), 10)}
	browser.Cancel = func() error { return browser.Process.Signal(syscall.SIGTERM) }
	browser.WaitDelay = 10 * time.Second
	output, err := browser.Output()
	// The browser helper reports phase names only, never URLs with parameters,
	// headers, browser state, or subprocess stderr.
	t.Logf("%s", output)
	if err != nil {
		t.Fatalf("compiled console browser journey: %v", err)
	}

	var users, grants int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM users),
		(SELECT count(*) FROM audit_events a JOIN users u ON u.id = a.subject_id
		 JOIN oidc_identities i ON i.user_id = u.id
		 JOIN oidc_connections c ON c.id = i.connection_id AND c.issuer = i.issuer
		 WHERE a.event_type = 'oidc.first-owner.granted' AND a.actor_user_id = u.id
		 AND u.state = 'active' AND EXISTS (SELECT FROM access_assignments WHERE user_id=u.id AND role='owner' AND role_source='local')
		 AND i.subject = $1 AND i.issuer = $2 AND i.state = 'active' AND c.state = 'active')`,
		ordinaryOIDCOwnerSubject, idp.server.URL).Scan(&users, &grants); err != nil {
		t.Fatal("read post-callback fixture state")
	}
	if users != 1 || grants != 1 {
		t.Fatal("the browser must establish exactly one ordinary Owner for the fixture subject and audit the first grant once")
	}
	select {
	case <-exited:
		t.Fatal("serving command exited during the browser journey")
	default:
	}
	t.Log("compiled console: first ordinary Owner established and audited from an empty database")

	// The other three authentications are the first Owner sign-in, the
	// action-driven confirmation and the saved-link sign-in. The manual
	// confirmation adds exactly one for that same Owner, not another sign-in.
	var authentications, admissionChanges, manualSaves int
	if err := pool.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE a.event_type = 'user.authenticated'),
		count(*) FILTER (WHERE a.event_type = 'oidc.admission.changed'),
		count(*) FILTER (WHERE a.event_type = 'oidc.admission.changed'
			AND a.data = '{"jitEnabled":false,"revision":3}'::jsonb)
		FROM audit_events a JOIN users u ON a.actor_user_id = u.id AND a.subject_id = u.id
		JOIN access_assignments r ON r.user_id=u.id WHERE r.role = 'owner' AND u.state = 'active'`).Scan(&authentications, &admissionChanges, &manualSaves); err != nil {
		t.Fatal("read authentication and admission audit counts for the fixture Owner")
	}
	if authentications != 4 || admissionChanges != 2 || manualSaves != 1 {
		t.Fatalf("want one manual authentication and one manual admission save audit in addition to the pre-existing journey: got %d authentications, %d admission changes and %d revision-3 saves", authentications, admissionChanges, manualSaves)
	}
	t.Log("compiled console: one additional ordinary authentication and one deliberate admission save audited")

	var listAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events
		WHERE event_type = 'device.enrollment.preauthorization.listed' AND data->>'resultCount' = '2'`).Scan(&listAudits); err != nil || listAudits != 1 {
		t.Fatal("the list retry must commit one two-row audit event")
	}
	t.Run("EmployeePortalBundle", func(t *testing.T) {
		proveServingEmployeePortalBundle(ctx, t, browsers, sink.URL)
	})
}

var errBinaryProofPreauthorisationSeed = errors.New("seed synthetic pre-authorisation rows and audit fault")

// Seed retained list rows only. No device or mint capability is created, and
// the session used as mint provenance comes from the real OIDC callback.
func seedBinaryProofPreauthorisations(ctx context.Context, pool *pgxpool.Pool) error {
	// nextval survives the failed list transaction. The retry uses the same
	// route, session and rows, with the audit dependency now accepting writes.
	_, err := pool.Exec(ctx, `
		WITH fixture_groups AS (
			INSERT INTO device_groups (id, name, current_revision, created_by_user_id, created_at, updated_at)
			SELECT gen_random_uuid(), names.name, 1, users.id, now(), now()
			FROM users CROSS JOIN (VALUES ('Fixture group'), (' ')) AS names(name)
			WHERE users.state = 'active' AND EXISTS (SELECT FROM access_assignments WHERE user_id=users.id AND role='owner')
			RETURNING id, name, created_by_user_id, created_at
		)
		INSERT INTO device_group_revisions (group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at)
		SELECT id, 1, name, sha256(''::bytea), created_by_user_id, created_at FROM fixture_groups;

		INSERT INTO preauthorized_enrollment_authorizations
			(id, mint_batch_id, instance_id, lookup_key_version, lookup_mac,
			 minted_by_user_id, minted_by_session_id, endpoint_update_variant, target_group_id,
			 state, generation, revoked_at, revoked_by_user_id, created_at, expires_at)
		SELECT gen_random_uuid(), gen_random_uuid(), i.instance_id, 1, sha256(convert_to(g.id::text, 'UTF8')),
		       s.user_id, s.id, 'test', g.id,
		       CASE WHEN g.name = ' ' THEN 'revoked' ELSE 'active' END,
		       CASE WHEN g.name = ' ' THEN 2 ELSE 1 END,
		       CASE WHEN g.name = ' ' THEN date_trunc('second', now()) END,
		       CASE WHEN g.name = ' ' THEN s.user_id END,
		       date_trunc('second', now()) - CASE WHEN g.name = ' ' THEN interval '1 minute' ELSE interval '0' END,
		       date_trunc('second', now()) + interval '1 hour'
		FROM device_groups g JOIN sessions s ON s.user_id = g.created_by_user_id
		CROSS JOIN brewmdm_instance_identity i;

		CREATE SEQUENCE public.fixture_preauthorisation_list_attempt;
		GRANT USAGE ON SEQUENCE public.fixture_preauthorisation_list_attempt TO brewmdm_app;
		CREATE FUNCTION fixture_fail_first_preauthorisation_list() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF nextval('public.fixture_preauthorisation_list_attempt') = 1 THEN
				RAISE EXCEPTION 'synthetic list audit dependency failure';
			END IF;
			RETURN NEW;
		END;
		$$;
		CREATE TRIGGER fixture_fail_first_preauthorisation_list BEFORE INSERT ON audit_events
		FOR EACH ROW WHEN (NEW.event_type = 'device.enrollment.preauthorization.listed')
		EXECUTE FUNCTION fixture_fail_first_preauthorisation_list();`)
	if err != nil {
		// ReverseProxy logs this error. Do not include SQL or row details.
		return errBinaryProofPreauthorisationSeed
	}
	return nil
}

func waitForBinaryProofReadiness(ctx context.Context, t *testing.T, backend *url.URL, transport *http.Transport, exited <-chan struct{}) {
	t.Helper()
	readyCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tick := time.NewTicker(125 * time.Millisecond)
	defer tick.Stop()
	client := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		select {
		case <-exited:
			t.Fatal("serving command exited before readiness")
		case <-readyCtx.Done():
			t.Fatal("serving command did not become ready")
		case <-tick.C:
		}
		req, err := http.NewRequestWithContext(readyCtx, http.MethodGet, backend.String()+"/readyz", nil)
		if err != nil {
			t.Fatal("construct daemon readiness request")
		}
		response, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK {
			return
		}
	}
}
