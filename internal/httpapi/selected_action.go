package httpapi

import (
	"context"
	"net/http"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type selectedAuthority interface {
	AdmitOperation(context.Context, string, apitoken.Scope, string) (auth.Session, apitoken.Actor, error)
}

type selectedSessionKey struct{}

func selectedSession(ctx context.Context) (auth.Session, bool) {
	session, ok := ctx.Value(selectedSessionKey{}).(auth.Session)
	return session, ok
}

// Pass a selected grant only to the exact handler that admitted it. Do not
// install agent authority, even when the issuer is an Owner.
func serveSelectedUse(w http.ResponseWriter, r *http.Request, session auth.Session, action string, next http.Handler, read *readScopedOperation) {
	grant := session.SelectedGrant
	if action == "" || grant == nil || grant.Action != action || grant.UseID == uuid.Nil || grant.TokenID == uuid.Nil ||
		!canonicalid.Valid(session.UserID) || session.ID != "" || session.Scope != "" || session.AgentGrant != nil || session.ReadGrant != nil {
		writeFailure(w, FailureSet{Dependency: apitoken.ErrUnavailable})
		return
	}
	if r.Method == http.MethodGet && !scopedFraming(r) {
		scopedInvalid(w)
		return
	}
	auth.MarkCallerChecked(r.Context(), session)
	admitted := r.Clone(context.WithValue(r.Context(), selectedSessionKey{}, session))
	admitted.Header.Del("Authorization")
	if read != nil {
		read.scoped(w, admitted, session)
		return
	}
	next.ServeHTTP(w, admitted)
}

// Keep action discovery distinct from the legacy required-token-scope
// extension. These operations already publish bearer security and refusals.
func addSelectedActionsOpenAPI(document map[string]any, actions map[string]string) {
	paths, _ := document["paths"].(map[string]any)
	for route, action := range actions {
		if op := operationPaths(paths).edit(route); op != nil {
			op["x-brewmdm-required-token-action"] = action
		}
	}
	document["x-brewmdm-selected-action-operations"] = actions
}
