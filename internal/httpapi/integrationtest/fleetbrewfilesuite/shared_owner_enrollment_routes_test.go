package fleetbrewfilesuite

import (
	"context"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

const ownerEnrollmentTestOrigin = "https://control.example.test"

type ownerEnrollmentSessionAuthorizerFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn ownerEnrollmentSessionAuthorizerFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}
