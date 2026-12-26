package apitoken

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestAuthorizeRefusesApplyAtServiceBoundary(t *testing.T) {
	service := &Service{pool: &pgxpool.Pool{}}
	if _, err := service.Authorize(context.Background(), "not-reached", FleetConfigApply); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Authorize(apply) error=%v, want forbidden without opening a transaction", err)
	}
}

func TestBoundaryFixedWindowConsumesRefusalsAndResets(t *testing.T) {
	start := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	limiter := fixedWindowLimiter{rate: RateLimit{Requests: 2, Window: time.Minute}}
	if err := limiter.consume(start); err != nil {
		t.Fatalf("first boundary admission = %v", err)
	}
	if err := limiter.consume(start.Add(time.Second)); err != nil {
		t.Fatalf("second boundary admission = %v", err)
	}
	var limited *RateLimitedError
	if err := limiter.consume(start.Add(2 * time.Second)); !errors.As(err, &limited) || limited.RetryAfter != 59 {
		t.Fatalf("exhausted boundary = %#v, want retry-after 59", err)
	}
	if err := limiter.consume(start.Add(time.Minute)); err != nil {
		t.Fatalf("reset boundary admission = %v", err)
	}
}

func TestMintInputPinsMaximumLifetimeWithoutClamping(t *testing.T) {
	now := time.Date(2026, time.August, 28, 12, 0, 0, 0, time.UTC)
	input := MintInput{Name: "quarterly-ci", Scopes: []Scope{FleetConfigApply}, ExpiresAt: now.Add(MaximumLifetime)}
	if err := validMintInput(input, now); err != nil {
		t.Fatalf("validMintInput(at maximum) = %v, want allowed", err)
	}
	input.ExpiresAt = input.ExpiresAt.Add(time.Nanosecond)
	if err := validMintInput(input, now); !errors.Is(err, ErrLifetimeExceeded) {
		t.Fatalf("validMintInput(over maximum) = %v, want named lifetime refusal", err)
	}
}

func TestEveryScopeMapsToACapability(t *testing.T) {
	want := map[Scope]authz.Capability{
		FleetConfigExport:               authz.FleetConfigExport,
		FleetConfigPlan:                 authz.FleetConfigPlan,
		FleetConfigApply:                authz.FleetConfigApply,
		AgentOperations:                 authz.AccessMutate,
		AgentEnrolmentProfiles:          authz.IdentityManage,
		AgentDeviceSecrets:              authz.DeviceSecretsReveal,
		AgentEnrolmentPreauthorizations: authz.ApproveDeviceEnrollment,
		FleetRead:                       authz.FleetRead,
		VulnerabilitiesRead:             authz.VulnerabilitiesRead,
		PolicyRead:                      authz.PolicyRead,
	}
	for _, scope := range knownScopes {
		if !validScope(scope) {
			t.Fatalf("known scope %q is not valid", scope)
		}
		expected, ok := want[scope]
		if !ok {
			t.Fatalf("unexpected or duplicate mintable scope %q", scope)
		}
		if got, mapped := CapabilityForScope(scope); !mapped || got != expected {
			t.Fatalf("scope %q maps to %q (mapped=%t), want %q", scope, got, mapped, expected)
		}
		delete(want, scope)
	}
	if len(want) != 0 {
		t.Fatalf("missing mintable scopes: %v", want)
	}
}

func TestMintAuthorityRefusesScopeWithoutMappedCapability(t *testing.T) {
	// The unmapped scope is refused before any transaction is touched, so a nil
	// transaction proves the refusal does not depend on database state.
	err := authorizeScopeCapabilities(context.Background(), nil, auth.Session{}, time.Now(), []Scope{"fleet-config:future"})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unmapped scope error=%v, want refusal", err)
	}
}

func TestAgentScopeIsExclusiveAndEndsOnLossOfAdminOrOwnerRole(t *testing.T) {
	// Issue #89 (07-credential-lifecycle.md): active Owners and Admins may hold
	// full agent credentials; moving between Owner and Admin preserves them,
	// while Owner-only opt-ins still require Owner until Admin parity.
	scope := Scope("agent:operations")
	input := MintInput{Name: "inventory agent", Scopes: []Scope{scope}, ExpiresAt: time.Now().Add(time.Hour)}
	if !validMintShape(input) || !roleRetainsScopes(authz.Owner, input.Scopes) || !roleRetainsScopes(authz.Admin, input.Scopes) {
		t.Fatal("Owner and Admin must be able to grant and retain agent operations")
	}
	for _, role := range []authz.Role{authz.Operator, authz.Auditor} {
		if roleRetainsScopes(role, input.Scopes) {
			t.Fatalf("%s retained an agent grant", role)
		}
	}
	secrets := []Scope{scope, AgentDeviceSecrets}
	if !roleRetainsScopes(authz.Owner, secrets) || !roleRetainsScopes(authz.Admin, secrets) {
		t.Fatal("Owner and Admin must retain agent:device-secrets")
	}
	for _, role := range []authz.Role{authz.Operator, authz.Auditor} {
		if roleRetainsScopes(role, secrets) {
			t.Fatalf("%s retained agent:device-secrets", role)
		}
	}
	granted := []Scope{scope, AgentEnrolmentProfiles}
	if !roleRetainsScopes(authz.Owner, granted) {
		t.Fatal("Owner must keep a credential that issues enrolment profiles")
	}
	for _, role := range []authz.Role{authz.Admin, authz.Operator, authz.Auditor} {
		if roleRetainsScopes(role, granted) {
			t.Fatalf("%s retained an enrolment profile credential", role)
		}
	}
	input.Scopes = append(input.Scopes, FleetConfigApply)
	if validMintShape(input) {
		t.Fatal("agent grant accepted an independent fleet-apply scope")
	}
}

func TestPreauthorizationGrantMintShapeAndBounds(t *testing.T) {
	groupID := uuid.NewString()
	placement := "lab-rack-1"
	validGrant := &PreauthorizationGrant{
		TargetGroupID:          groupID,
		EndpointUpdateVariant:  "production",
		Placement:              &placement,
		MaximumLifetimeSeconds: 3600,
	}
	base := MintInput{
		Name:                  "enrolment-agent",
		Scopes:                []Scope{AgentOperations, AgentEnrolmentPreauthorizations},
		ExpiresAt:             time.Now().UTC().Add(time.Hour),
		PreauthorizationGrant: validGrant,
	}
	if !validMintShape(base) {
		t.Fatal("valid agent preauthorisation mint input was rejected")
	}
	if !roleRetainsScopes(authz.Owner, base.Scopes) {
		t.Fatal("Owner must retain agent:enrolment-preauthorizations")
	}
	for _, role := range []authz.Role{authz.Admin, authz.Operator, authz.Auditor} {
		if roleRetainsScopes(role, base.Scopes) {
			t.Fatalf("%s retained agent:enrolment-preauthorizations", role)
		}
	}
	// All four agent scopes together are valid when the grant is present.
	allAgent := base
	allAgent.Scopes = []Scope{AgentOperations, AgentEnrolmentProfiles, AgentDeviceSecrets, AgentEnrolmentPreauthorizations}
	if !validMintShape(allAgent) {
		t.Fatal("all four agent scopes with valid grant were rejected")
	}
	emptyPlacement := ""
	controlPlacement := "lab\x07rack"
	overlongPlacement := string(make([]byte, 257))
	for name, mutate := range map[string]func(*MintInput){
		"missing grant":          func(in *MintInput) { in.PreauthorizationGrant = nil },
		"stray grant without it": func(in *MintInput) { in.Scopes = []Scope{AgentOperations} },
		"standalone scope":       func(in *MintInput) { in.Scopes = []Scope{AgentEnrolmentPreauthorizations} },
		"mixed with fleet apply": func(in *MintInput) {
			in.Scopes = []Scope{AgentOperations, AgentEnrolmentPreauthorizations, FleetConfigApply}
		},
		"mixed with read scope": func(in *MintInput) { in.Scopes = []Scope{FleetRead, AgentEnrolmentPreauthorizations} },
		"nil group id": func(in *MintInput) {
			g := *validGrant
			g.TargetGroupID = uuid.Nil.String()
			in.PreauthorizationGrant = &g
		},
		"bad variant": func(in *MintInput) {
			g := *validGrant
			g.EndpointUpdateVariant = "canary"
			in.PreauthorizationGrant = &g
		},
		"empty placement":      func(in *MintInput) { g := *validGrant; g.Placement = &emptyPlacement; in.PreauthorizationGrant = &g },
		"control placement":    func(in *MintInput) { g := *validGrant; g.Placement = &controlPlacement; in.PreauthorizationGrant = &g },
		"overlong placement":   func(in *MintInput) { g := *validGrant; g.Placement = &overlongPlacement; in.PreauthorizationGrant = &g },
		"lifetime below 60":    func(in *MintInput) { g := *validGrant; g.MaximumLifetimeSeconds = 59; in.PreauthorizationGrant = &g },
		"lifetime above 86400": func(in *MintInput) { g := *validGrant; g.MaximumLifetimeSeconds = 86401; in.PreauthorizationGrant = &g },
	} {
		candidate := base
		mutate(&candidate)
		if validMintShape(candidate) {
			t.Errorf("invalid mint input %q was accepted", name)
		}
	}
}
