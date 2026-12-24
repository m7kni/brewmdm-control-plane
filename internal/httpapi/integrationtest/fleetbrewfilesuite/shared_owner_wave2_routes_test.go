package fleetbrewfilesuite

import (
	"context"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type ownerWaveTwoSessionsStub struct{ session auth.Session }

func (stub ownerWaveTwoSessionsStub) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return stub.session, nil
}
