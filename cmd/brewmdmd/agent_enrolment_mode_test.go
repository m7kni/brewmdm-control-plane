package main

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func TestServingMacAgentEnrolmentMode(t *testing.T) {
	const (
		modeHeader  = "BrewMDM-Agent-Enrolment-Mode"
		claimsPath  = "/api/v1/device-enrollment/claims"
		preauthPath = "/api/v1/device-enrollment/preauthorizations"
		reader      = "fixture-enrolment-reader"
	)
	for _, tc := range []struct {
		name, firstOrigin, wantMode string
		preauthorisations           bool
		wantInitiation              int
	}{
		{"split", splitDeviceOrigin, "pre-authorisation-required", true, http.StatusNotFound},
		{"console-bound with separate MDM origin", firstOwnerOrigin, "interactive", true, http.StatusCreated},
		{"split without pre-authorisations", splitDeviceOrigin, "pre-authorisation-unavailable", false, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h := startLedgerSchemaHarness(t)
			pool, migration := h.ApplicationPool(), h.MigrationPool()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(appschema.BindPublicOrigin(ctx, migration, firstOwnerOrigin))
			first := config.Config{PublicOrigin: firstOwnerOrigin}
			if tc.firstOrigin != firstOwnerOrigin {
				first.MDM = &config.MDMConfig{DeviceOrigin: tc.firstOrigin}
			}
			_, err := selectServingAgentOrigin(ctx, migration, first, nil)
			must(err)

			appender := audit.NewPostgresAppender()
			keys, err := policy.NewStaticWrappingKeyProvider(1, bytes.Repeat([]byte{1}, sha256.Size))
			must(err)
			agent, err := httpapi.NewAgentRoutesConfig(pool, appender, policy.NewService(pool, keys, appender), firstOwnerOrigin)
			must(err)
			idp := newFixtureIdentityProvider(t)
			idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
			var routes httpapi.RouterConfig
			console := startFirstOwnerConsole(ctx, t, h, idp, servingEnvironment(idp.server.URL), func(r *httpapi.RouterConfig) {
				r.Agent = &agent
				r.EnrollmentClaimQueue = &httpapi.EnrollmentClaimQueueRoutesConfig{
					Sessions: r.BrowserSessions, Reads: httpapi.NewEnrollmentClaimQueueService(pool, 10),
					ExpectedOrigin: firstOwnerOrigin, CursorUTF8Bytes: 1024, ResponseBytes: 4096,
				}
				if tc.preauthorisations {
					lookup := bytes.Repeat([]byte{2}, sha256.Size)
					prepare, err := endpoint.NewPreauthorizedEnrollmentPrepareService(pool, 1, lookup)
					must(err)
					agent.PreauthorizedClaims = prepare
					service, err := endpoint.NewPreauthorizedEnrollmentService(pool, appender, 1, lookup)
					must(err)
					r.PreauthorizedEnrollment = &httpapi.PreauthorizedEnrollmentRoutesConfig{Sessions: r.BrowserSessions, Service: service, ExpectedOrigin: firstOwnerOrigin}
				}
				routes = *r
			})
			owner := console.signIn(oidcOnlySubject)
			if tag, err := pool.Exec(ctx, `WITH person AS (
				INSERT INTO users(state) VALUES ('active') RETURNING id
			), fixture_reader AS (
				INSERT INTO access_assignments(user_id,role,role_source,limited)
				SELECT id,'auditor','local',false FROM person RETURNING user_id AS id
			) INSERT INTO oidc_identities (connection_id,issuer,subject,user_id,state)
			SELECT c.id,c.issuer,$1,u.id,'active' FROM oidc_connections c CROSS JOIN fixture_reader u WHERE c.state='active'`, reader); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("assign the synthetic reader to the startup-bound provider")
			}
			denied := console.signIn(reader)

			// Both startups have the same MDM device origin configured. The earlier
			// binding alone decides where the agent goes.
			process := servingOriginFixtureConfig(t, migration, splitDeviceOrigin)
			server, bound, err := bindAndAssembleServingServer(ctx, process, pool, routes, console.waveFour.oidcOnlyServices, servingPortalSources{}, nil)
			must(err)
			if bound != tc.firstOrigin {
				t.Fatalf("bound origin = %q, want %q", bound, tc.firstOrigin)
			}
			console.handler = server.Handler

			queue := console.browserRequest(owner, http.MethodGet, claimsPath, "")
			var page struct {
				Items      []json.RawMessage
				NextCursor *string
			}
			if queue.Code != http.StatusOK || queue.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(queue.Body.Bytes(), &page) != nil || page.Items == nil || len(page.Items) != 0 || page.NextCursor != nil {
				t.Fatalf("Owner did not receive the empty claim queue: HTTP %d", queue.Code)
			}
			if got := queue.Header().Get(modeHeader); got != tc.wantMode {
				t.Errorf("Owner claim queue mode = %q, want %q", got, tc.wantMode)
			}
			for _, access := range []struct {
				account consoleAccount
				want    int
			}{{consoleAccount{}, http.StatusUnauthorized}, {denied, http.StatusForbidden}} {
				result := console.browserRequest(access.account, http.MethodGet, claimsPath, "")
				if result.Code != access.want || result.Header().Get(modeHeader) != "" {
					t.Errorf("restricted claim queue: HTTP %d, want %d without setup metadata", result.Code, access.want)
				}
			}
			device := console.record(httptest.NewRequest(http.MethodGet, splitDeviceOrigin+claimsPath, nil))
			if device.Code != http.StatusNotFound || device.Header().Get(modeHeader) != "" {
				t.Errorf("device host exposed console claim queue: HTTP %d", device.Code)
			}
			if tc.preauthorisations {
				for _, access := range []struct {
					account consoleAccount
					want    int
				}{{owner, http.StatusOK}, {denied, http.StatusForbidden}} {
					if status := console.call(access.account, http.MethodGet, preauthPath, "", nil); status != access.want {
						t.Errorf("pre-authorisations: HTTP %d, want %d", status, access.want)
					}
				}
			}

			curve := elliptic.P256().Params()
			publicKey := make([]byte, 65)
			publicKey[0] = 4
			curve.Gx.FillBytes(publicKey[1:33])
			curve.Gy.FillBytes(publicKey[33:])
			body := `{"messageType":"interactive-claim-initiation","protocolVersion":2,"proposedDeviceName":"Fixture Mac","proposedPlacement":null,"publicKey":"` + base64.RawURLEncoding.EncodeToString(publicKey) + `","endpointUpdateVariant":"test"}`
			request := httptest.NewRequest(http.MethodPost, bound+"/agent/v1/enrollment/claims", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			if response := console.record(request); response.Code != tc.wantInitiation || response.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("interactive initiation at the bound origin: HTTP %d, want %d with no-store", response.Code, tc.wantInitiation)
			}
			var claims int
			must(pool.QueryRow(ctx, `SELECT count(*) FROM device_enrollment_claims`).Scan(&claims))
			if (tc.wantInitiation == http.StatusNotFound && claims != 0) || (tc.wantInitiation == http.StatusCreated && claims != 1) {
				t.Errorf("interactive initiation left %d claims after HTTP %d", claims, tc.wantInitiation)
			}
		})
	}
}
