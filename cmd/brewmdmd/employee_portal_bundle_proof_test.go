//go:build console_bundle && oidc_binary_proof

package main

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/webui"
)

// Use the real embedded bundle, serving composition, OIDC ceremony and portal
// persistence. Only the provider and MDM profile issuer are synthetic; the
// latter reserves a real challenge but does not use Apple or signing material.
func proveServingEmployeePortalBundle(ctx context.Context, t *testing.T, browsers, denyProxy string) {
	t.Helper()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	edge := httptest.NewUnstartedServer(nil)
	t.Cleanup(edge.Close)
	origin := "https://" + strings.Replace(edge.Listener.Addr().String(), "127.0.0.1", "localhost", 1)
	redirect := origin + "/api/v1/auth/oidc/callback"
	idp := startFixtureIdentityProvider(t, redirect, portalFixtureSubject, nil)
	environment := servingEnvironment(idp.server.URL)
	environment["BREWMDM_PUBLIC_ORIGIN"] = origin
	environment[config.OIDCRedirectURIKey] = redirect
	fixture := startFirstOwnerConsole(ctx, t, h, idp, environment)
	linkPortalFixtureAccount(t, pool)

	ui, err := webui.Handler()
	if err != nil {
		t.Fatal(err)
	}
	process := servingOriginFixtureConfig(t, h.MigrationPool(), "")
	process.PublicOrigin, process.MDM = origin, nil
	routes := httpapi.RouterConfig{
		ReleaseVersion: "fixture", Ready: readyStub{}, UI: ui,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		BrowserSessions: auth.NewStore(pool, audit.NewPostgresAppender()),
	}
	server, _, err := bindAndAssembleServingServer(ctx, process, pool, routes, fixture.waveFour.oidcOnlyServices, servingPortalSources{profiles: portalFixtureProfiles{}}, nil)
	if err != nil {
		t.Fatal("compose the embedded portal:", err)
	}
	edge.Config.Handler = server.Handler
	edge.StartTLS()

	runBrowser := func(outcome string) {
		t.Helper()
		work := t.TempDir()
		browserCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		browser := exec.CommandContext(browserCtx, "node", "e2e/fixtures/employee-portal-bundle-journey.mjs")
		browser.Dir = "../../web"
		browser.Env = []string{"HOME=" + work, "PATH=" + os.Getenv("PATH"), "PLAYWRIGHT_BROWSERS_PATH=" + browsers,
			"BREWMDM_PROOF_CONSOLE_ORIGIN=" + origin, "BREWMDM_PROOF_PROVIDER_ORIGIN=" + idp.server.URL,
			"BREWMDM_PROOF_DENY_PROXY=" + denyProxy, "BREWMDM_PROOF_PORTAL_OUTCOME=" + outcome}
		browser.Cancel = func() error { return browser.Process.Signal(syscall.SIGTERM) }
		browser.WaitDelay = 10 * time.Second
		output, err := browser.Output()
		// The helper reports phase names only, never callback URLs or cookies.
		t.Logf("%s", output)
		if err != nil {
			t.Fatalf("composed employee portal browser journey: %v", err)
		}
	}
	runBrowser("allowed")
	assertSessions := func() {
		t.Helper()
		var portalSessions, consoleSessions int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM user_enrolment_sign_ins), (SELECT count(*) FROM sessions)`).Scan(&portalSessions, &consoleSessions); err != nil {
			t.Fatal("could not read fixture session counts")
		}
		if portalSessions != 1 || consoleSessions != 0 {
			t.Fatal("the employee browser journey did not create only a portal session")
		}
	}
	assertSessions()
	t.Log("employee portal: dedicated callback completed with a portal session only")

	// Keep the same active employee and provider. Only the saved group limit
	// changes. A fresh browser must not inherit the first portal session.
	saveRuntimeSetting(ctx, t, pool, runtimesettings.EnrolmentPageSCIMGroups.Key(), `["mac-enrolment-fixture"]`)
	runBrowser("refused")
	assertSessions()
	var refusals int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events
		WHERE event_type=$1 AND data->>'reason'='group-not-allowed'`, string(audit.UserEnrolmentRefused)).Scan(&refusals); err != nil || refusals != 1 {
		t.Fatal("expected one audited group refusal for the second employee sign-in")
	}
}
