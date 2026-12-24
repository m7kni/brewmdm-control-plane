package obs_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestGatewayProjectsOnlyClosedSafeFields(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	gateway, err := obs.NewGateway(logger, obs.Resource{
		ReleaseVersion:        "test-release",
		DeploymentEnvironment: obs.EnvironmentTest,
		RuntimeName:           obs.RuntimeGo,
	})
	if err != nil {
		t.Fatalf("NewGateway() error = %v", err)
	}

	gateway.RequestCompleted(context.Background(), obs.RequestEvent{
		Method:     obs.MethodGet,
		Route:      obs.RouteReady,
		StatusCode: 200,
		ErrorType:  obs.ErrorNone,
	})
	logged := output.String()
	for _, want := range []string{"brewmdm.request.completed", "/readyz", "brewmdm-control-plane"} {
		if !strings.Contains(logged, want) {
			t.Fatalf("log %q does not contain %q", logged, want)
		}
	}
	for _, forbidden := range []string{"authorization", "cookie", "request.body", "stack", "cause"} {
		if strings.Contains(strings.ToLower(logged), forbidden) {
			t.Fatalf("log contained forbidden field %q: %s", forbidden, logged)
		}
	}
}

func TestUnknownErrorsCollapseWithoutFormattingCause(t *testing.T) {
	t.Parallel()

	secret := "attacker-controlled-secret"
	if got := obs.ClassifyError(assertionError(secret)); got != obs.ErrorUnexpected {
		t.Fatalf("ClassifyError() = %q", got)
	}
	if strings.Contains(string(obs.ClassifyError(assertionError(secret))), secret) {
		t.Fatal("ClassifyError() retained arbitrary error text")
	}
}

func TestGatewayAllowsOnlyCanonicalBrowserAuthRoutes(t *testing.T) {
	t.Parallel()

	for _, route := range []obs.Route{
		obs.RouteBrowserSession,
		obs.RouteBrowserSessionRefresh,
		obs.RouteBrowserSessionLogout,
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion:        "test-release",
			DeploymentEnvironment: obs.EnvironmentTest,
			RuntimeName:           obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{
			Method:     obs.MethodPost,
			Route:      route,
			StatusCode: 200,
		})
		if !strings.Contains(output.String(), string(route)) {
			t.Errorf("route %q was not logged", route)
		}
	}

	for _, route := range []obs.Route{
		"/api/v1/authentication/options/",
		"/api/v1/authentication/options?challenge=secret",
		"/api/v1/authentication/options/attacker-controlled",
		"/api/v1/bootstrap/registration/verify/attacker-controlled",
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion:        "test-release",
			DeploymentEnvironment: obs.EnvironmentTest,
			RuntimeName:           obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{
			Method:     obs.MethodPost,
			Route:      route,
			StatusCode: 200,
		})
		if output.Len() != 0 {
			t.Errorf("dynamic route %q was logged: %s", route, output.String())
		}
	}
}

func TestGatewayAllowsOnlyCanonicalWaveOneAuthorityRoutes(t *testing.T) {
	t.Parallel()

	for _, route := range []obs.Route{
		obs.RouteAgentEnrollmentClaims,
		obs.RouteAgentEnrollmentChallenges,
		obs.RouteAgentEnrollmentComplete,
		obs.RouteAgentAuthenticationChallenges,
		obs.RouteAgentAuthenticationSession,
		obs.RouteAgentRotationChallenges,
		obs.RouteAgentRotationComplete,
		obs.RouteOwnerEnrollmentApprove,
		obs.RouteOwnerEnrollmentReject,
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion:        "test-release",
			DeploymentEnvironment: obs.EnvironmentTest,
			RuntimeName:           obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{Method: obs.MethodPost, Route: route, StatusCode: 401})
		if !strings.Contains(output.String(), string(route)) || !strings.Contains(output.String(), `"http.response.status_code":401`) {
			t.Errorf("closed route/status %q was not logged: %s", route, output.String())
		}
	}

	for _, route := range []obs.Route{
		"/agent/v1/enrollment/claims/device-id",
		"/agent/v1/authentication/session?credential=secret",
		"/api/v1/device-enrollment/claims/real-claim-id/approve",
		"/api/v1/device-enrollment/claims/{claimId}/approve?credential=secret",
		"/agent/v1/inventory",
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion:        "test-release",
			DeploymentEnvironment: obs.EnvironmentTest,
			RuntimeName:           obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{Method: obs.MethodPost, Route: route, StatusCode: 401})
		if output.Len() != 0 {
			t.Errorf("dynamic or Wave 2 route %q was logged: %s", route, output.String())
		}
	}
}

func TestGatewayAllowsOnlyCanonicalWaveFourRoutes(t *testing.T) {
	t.Parallel()
	for _, route := range []obs.Route{
		obs.RouteOIDCConnection, obs.RouteOIDCAdmission, obs.RouteOIDCStart,
		obs.RouteOIDCCallback, obs.RouteMagicLinkConfirmation,
		obs.RouteAdmissionQuotas, obs.RouteRetentionPolicy,
		obs.RouteMaintenanceHealth,
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion: "test-release", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{Method: obs.MethodPost, Route: route, StatusCode: 401})
		if !strings.Contains(output.String(), string(route)) {
			t.Errorf("closed Wave 4 route %q was not logged: %s", route, output.String())
		}
	}

	var output bytes.Buffer
	gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
		ReleaseVersion: "test-release", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
	})
	if err != nil {
		t.Fatalf("NewGateway() error = %v", err)
	}
	gateway.RequestCompleted(context.Background(), obs.RequestEvent{Method: obs.MethodPut, Route: obs.RouteOIDCConnection, StatusCode: 204})
	if !strings.Contains(output.String(), string(obs.RouteOIDCConnection)) {
		t.Errorf("PUT route was not logged: %s", output.String())
	}

	for _, route := range []obs.Route{
		"/api/v1/auth/oidc/callback?code=secret",
		"/email/confirm?c=secret",
		"/api/v1/invitations/real-token",
		"/api/v1/admission/quotas/identity",
		"/api/v1/retention/policy/identity",
		"/api/v1/authentication/recovery/real-token",
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion: "test-release", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{Method: obs.MethodGet, Route: route, StatusCode: 401})
		if output.Len() != 0 {
			t.Errorf("dynamic Wave 4 route %q was logged: %s", route, output.String())
		}
	}
}

func TestGatewayAllowsOnlyCanonicalEndpointUpdatePackageRoutes(t *testing.T) {
	t.Parallel()
	for _, event := range []obs.RequestEvent{
		{Method: obs.MethodPut, Route: obs.RouteOwnerEndpointUpdatePackage, StatusCode: 204},
		{Method: obs.MethodGet, Route: obs.RouteAgentEndpointUpdatePackage, StatusCode: 200},
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion: "test-release", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), event)
		if !strings.Contains(output.String(), string(event.Route)) {
			t.Errorf("closed endpoint-update package route %q was not logged: %s", event.Route, output.String())
		}
	}

	for _, route := range []obs.Route{
		"/api/v1/endpoint-update/packages/33333333-3333-4333-8333-333333333333",
		"/agent/v1/endpoint-update/packages/33333333-3333-4333-8333-333333333333?token=secret",
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion: "test-release", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{Method: obs.MethodGet, Route: route, StatusCode: 400})
		if output.Len() != 0 {
			t.Errorf("dynamic endpoint-update package route %q was logged: %s", route, output.String())
		}
	}
}

type assertionError string

func (e assertionError) Error() string { return string(e) }
