package aderead

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// TokenStatus is the recorded ADE token metadata, not a provider or custody check.
type TokenStatus struct {
	AsOf          time.Time      `json:"asOf"`
	Token         *TokenMetadata `json:"token"`
	BetaCatalogue *BetaCatalogue `json:"betaCatalogue,omitempty"`
}

// BetaCatalogue contains only metadata for display in Owner Setup.
type BetaCatalogue struct {
	Status        string          `json:"status"`
	ObservedAt    *time.Time      `json:"observedAt"`
	LastAttemptAt *time.Time      `json:"lastAttemptAt"`
	Programmes    []BetaProgramme `json:"programmes"`
}

// BetaProgramme omits the programme's internal material identifier.
type BetaProgramme struct {
	OS    string `json:"os"`
	Title string `json:"title"`
}

// TokenMetadata excludes the token, account and custody identifiers.
type TokenMetadata struct {
	ServerName   string                  `json:"serverName"`
	ExpiresAt    time.Time               `json:"expiresAt"`
	ExpiryWindow *credentialalarm.Window `json:"expiryWindow"`
	Sync         *Sync                   `json:"sync,omitempty"`
}

// TokenStatus reads setup status without loading ADE inventory or opening the token.
func (s *Service) TokenStatus(ctx context.Context, session auth.Session) (TokenStatus, error) {
	var out TokenStatus
	if s == nil || ctx == nil {
		return out, ErrForbidden
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.AsOf) != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, out.AsOf, authz.FleetRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		owner, err := setupCatalogueOwner(ctx, tx, session, out.AsOf)
		if err != nil {
			return ErrUnavailable
		}
		if owner {
			out.BetaCatalogue = &BetaCatalogue{Status: "unavailable", Programmes: []BetaProgramme{}}
		}
		var token TokenMetadata
		var expectedReference bool
		var server, version string
		err = tx.QueryRow(ctx, `SELECT server_name,expires_at,secret_reference=$1,server_uuid,secret_version_locator FROM mdm_instance_credentials WHERE credential_kind='ade-token'`, ade.TokenCustodyReference).Scan(&token.ServerName, &token.ExpiresAt, &expectedReference, &server, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || !expectedReference || token.ServerName == "" || token.ExpiresAt.IsZero() {
			return ErrUnavailable
		}
		token.ExpiresAt = token.ExpiresAt.UTC()
		if window, ok := credentialalarm.WindowAt(out.AsOf, token.ExpiresAt); ok {
			token.ExpiryWindow = &window
		}
		token.Sync, err = s.readSetupSync(ctx, snapshot{tx: tx, at: out.AsOf, server: server, version: version, expires: token.ExpiresAt, sync: Sync{Status: "unknown"}})
		if err != nil {
			return err
		}
		out.Token = &token
		if out.BetaCatalogue != nil && token.ExpiresAt.After(out.AsOf) {
			return out.BetaCatalogue.read(ctx, tx, server, version)
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrForbidden) {
		return TokenStatus{}, ErrUnavailable
	}
	out.AsOf = out.AsOf.UTC()
	return out, err
}

// Read the same local receipt as the ADE device views, in the same snapshot
// as the token. A savepoint keeps a failed sync query from aborting the token
// status read. An unavailable observation is not evidence of no prior sync.
func (s *Service) readSetupSync(ctx context.Context, snap snapshot) (*Sync, error) {
	tx, err := snap.tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	snap.tx = tx
	if err := s.readSync(ctx, &snap); err != nil {
		if err := tx.Rollback(ctx); err != nil {
			return nil, err
		}
		return &Sync{Status: "unavailable"}, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	if snap.sync.Status == "unknown" {
		return nil, nil
	}
	return &snap.sync, nil
}

// The caller has already reauthorised FleetRead on the exact credential in
// this transaction. Agent grants admitted to this operation are Owner grants;
// scoped read credentials and ordinary browser fleet readers do not get it.
func setupCatalogueOwner(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) (bool, error) {
	if session.ReadGrant != nil {
		return false, nil
	}
	if session.AgentGrant != nil {
		return true, nil
	}
	userID, err := canonicalid.Read(session.UserID)
	if err != nil {
		return false, err
	}
	sessionID, err := canonicalid.Read(session.ID)
	if err != nil {
		return false, err
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, auth.LockNone)
	return err == nil && principal.HasPreset(authz.StructuralOwnerPresets()), err
}

func (out *BetaCatalogue) read(ctx context.Context, tx pgx.Tx, server, version string) error {
	revision, err := canonicalid.Read(version)
	if err != nil || server == "" {
		return nil
	}
	snapshot, err := betaprogramme.ReadCatalogueSnapshot(ctx, tx, betaprogramme.CatalogueBinding{ServerID: server, CredentialRevision: revision})
	if errors.Is(err, betaprogramme.ErrNotCurrent) {
		return nil
	}
	if err != nil {
		return err
	}
	if snapshot.LastAuthoritativeAt != nil {
		at := snapshot.LastAuthoritativeAt.UTC()
		out.ObservedAt = &at
	}
	if snapshot.LastCompletedAt != nil {
		at := snapshot.LastCompletedAt.UTC()
		out.LastAttemptAt = &at
	}
	switch snapshot.Outcome {
	case betaprogramme.CatalogueAvailable, betaprogramme.CatalogueEmpty, betaprogramme.CatalogueDisabled:
		out.Status = string(snapshot.Outcome)
	}
	for _, programme := range snapshot.Programmes {
		out.Programmes = append(out.Programmes, BetaProgramme{OS: programme.OS, Title: programme.SeedingPeriod})
	}
	return nil
}
