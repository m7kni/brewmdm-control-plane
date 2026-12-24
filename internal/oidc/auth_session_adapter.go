package oidc

import (
	"context"
	"io"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// AuthGeneralSessionMinter is the production general-session-v1 adapter. Auth
// remains the sole owner of session credentials, SQL, lifetimes, and digests;
// OIDC owns only the provider identity transaction around this call.
type AuthGeneralSessionMinter struct {
	random io.Reader
	mu     sync.Mutex
}

func NewAuthGeneralSessionMinter(random io.Reader) *AuthGeneralSessionMinter {
	return &AuthGeneralSessionMinter{random: random}
}

func (minter *AuthGeneralSessionMinter) MintGeneralSession(ctx context.Context, tx pgx.Tx, userID, identityID uuid.UUID) (GeneralSession, error) {
	if minter == nil || minter.random == nil || identityID == uuid.Nil {
		return GeneralSession{}, ErrUnavailable
	}
	minter.mu.Lock()
	defer minter.mu.Unlock()
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, userID, identityID, minter.random)
	if err != nil {
		return GeneralSession{}, ErrUnavailable
	}
	sessionID, err := canonicalid.Read(minted.Session.ID)
	if err != nil || minted.Session.UserID != userID.String() {
		clear(minted.Credentials.SessionToken)
		clear(minted.Credentials.CSRFToken)
		return GeneralSession{}, ErrUnavailable
	}
	return GeneralSession{
		ID: sessionID, UserID: userID,
		SessionToken: minted.Credentials.SessionToken, CSRFToken: minted.Credentials.CSRFToken,
		AbsoluteExpiresAt: minted.Session.ExpiresAt,
	}, nil
}
