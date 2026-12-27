package apitoken

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// SelectedAction maps the router's method and pattern (not a request URL)
// to the exact action a selected token must carry. Tools use the pattern of
// the read they invoke. No other operation accepts selected credentials.
func SelectedAction(operation string) string {
	switch operation {
	case "GET /api/v1/devices", "GET /api/v1/devices/{deviceId}",
		"GET /api/v1/mdm/enrolments", "GET /api/v1/mdm/enrolments/{enrolmentId}":
		return "fleet:read"
	case "GET /api/v1/devices/{deviceId}/effective-policy":
		return "policy:read"
	case "GET /api/v1/vulnerabilities", "GET /api/v1/vulnerabilities/packages",
		"GET /api/v1/vulnerabilities/changes", "GET /api/v1/vulnerabilities/trend":
		return "vulnerabilities:read"
	case "GET /api/v1/scripts", "GET /api/v1/scripts/{scriptId}",
		"GET /api/v1/scripts/{scriptId}/runs", "GET /api/v1/devices/{deviceId}/script-runs":
		return "scripts:read"
	case "POST /api/v1/scripts/{scriptId}/runs":
		return "scripts:run"
	case "GET /api/v1/mdm/package-catalogue", "GET /api/v1/mdm/package-catalogue/items/{itemId}",
		"GET /api/v1/mdm/package-catalogue/items/{itemId}/assignment-status":
		return "packages:read"
	case "POST /api/v1/mdm/package-catalogue/items/{itemId}/install":
		return "packages:install"
	default:
		return ""
	}
}

// AdmitSelected admits only a selected credential for this exact operation.
// The service transaction must still resolve the grant and check its targets.
func (service *Service) AdmitSelected(ctx context.Context, presentation, action, operation string) (auth.Session, error) {
	if action == "" || action != SelectedAction(operation) {
		return auth.Session{}, ErrForbidden
	}
	session, _, err := service.admitChoice(ctx, presentation, action, "", "")
	return session, err
}

// AdmitOperation admits a selected token or the route's original credential
// (AgentOperations, or a legacy read scope with its agent alternative) in one
// lookup. Exactly one of session.SelectedGrant and actor.Scope is populated.
func (service *Service) AdmitOperation(ctx context.Context, presentation string, legacy Scope, operation string) (auth.Session, Actor, error) {
	if operation == "" || (legacy != AgentOperations && !IsReadScope(legacy)) {
		return auth.Session{}, Actor{}, ErrForbidden
	}
	action := SelectedAction(operation)
	if legacy != AgentOperations && string(legacy) != action {
		action = ""
	}
	return service.admitChoice(ctx, presentation, action, legacy, operation)
}

// AdmitToolRead admits the masked read only, never an agent. The operation
// is the registered tool's GET pattern. Legacy-only tools remain legacy-only.
func (service *Service) AdmitToolRead(ctx context.Context, presentation string, legacy Scope, operation string) (auth.Session, Actor, error) {
	if !IsReadScope(legacy) || operation == "" {
		return auth.Session{}, Actor{}, ErrForbidden
	}
	action := SelectedAction(operation)
	if string(legacy) != action {
		action = ""
	}
	return service.admitChoice(ctx, presentation, action, legacy, "")
}

func (service *Service) admitChoice(ctx context.Context, presentation, action string, legacy Scope, agentOperation string) (auth.Session, Actor, error) {
	if service == nil || service.pool == nil {
		return auth.Session{}, Actor{}, ErrUnavailable
	}
	if IsReadScope(legacy) && !service.readScopes {
		return auth.Session{}, Actor{}, ErrForbidden
	}
	admission, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return auth.Session{}, Actor{}, err
	}
	actor, err := service.authorizeChoice(ctx, presentation, legacy, agentOperation, action)
	service.settle(admission, err, time.Now().UTC())
	if err != nil || actor.Scope != "" {
		return auth.Session{}, actor, err
	}
	return auth.Session{UserID: actor.MintedByUserID, SelectedGrant: &auth.SelectedGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Action: action}}, Actor{}, nil
}
