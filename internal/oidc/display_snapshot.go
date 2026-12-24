package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	strictjson "encoding/json/v2"
	"errors"
	"net/mail"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cryptodb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/oidcdb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// oidcDisplayPayload is display-only and deliberately not part of Identity.
// Nil members are written as explicit nulls; there is no partial update.
type oidcDisplayPayload struct {
	Name          *string `json:"name"`
	Email         *string `json:"email"`
	EmailVerified *bool   `json:"emailVerified"`
}

// UnmarshalJSON selects only exact, unique claim names. Using a struct or a
// plain map here would accept case aliases or silently choose a duplicate.
func (p *oidcDisplayPayload) UnmarshalJSON(raw []byte) error {
	*p = oidcDisplayPayload{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return errors.New("display claims unavailable")
	}
	claims := make(map[string]json.RawMessage)
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return errors.New("display claims unavailable")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return errors.New("display claims unavailable")
		}
		name, _ := key.(string)
		switch name {
		case "name", "email", "email_verified":
			if _, seen := claims[name]; seen {
				value = nil
			}
			claims[name] = value
		}
	}
	p.Name = displayString(claims["name"])
	if bytes.Equal(bytes.TrimSpace(claims["email_verified"]), []byte("true")) {
		if email := displayString(claims["email"]); email != nil {
			parsed, err := mail.ParseAddress(*email)
			if err == nil && parsed.Name == "" && parsed.Address == *email {
				verified := true
				p.Email, p.EmailVerified = email, &verified
			}
		}
	}
	return nil
}

func displayString(raw json.RawMessage) *string {
	var value string
	// Unlike the ceremony's general decoder, this rejects broken Unicode
	// instead of silently replacing it with a different display string.
	if len(raw) == 0 || strictjson.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" || strings.ContainsFunc(value, unicode.IsControl) {
		return nil
	}
	return &value
}

type displayIdentityCandidate struct {
	ids lockedOIDCIdentity
	jit bool
}

func (c *displayIdentityCandidate) lockIdentity(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, identity Identity) (identityID, userID pgtype.UUID, err error) {
	// Also lock any newly disabled row. It must not look like a new JIT identity.
	var active bool
	err = tx.QueryRow(ctx, `
SELECT id, user_id, state = 'active'
FROM oidc_identities
WHERE connection_id = $1 AND issuer = $2 AND subject = $3
FOR UPDATE`, connectionID, identity.Issuer, identity.Subject).Scan(&identityID, &userID, &active)
	if err == nil && (!active || c.jit || !c.matches(identityID, userID)) {
		err = unavailable(obs.CauseIdentityLookupFailed)
	}
	return identityID, userID, err
}

func (c *displayIdentityCandidate) insertJIT(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, identity Identity, startupBound bool) (identityID, userID pgtype.UUID, err error) {
	if err = insertJITUser(ctx, tx, c.ids.userID, startupBound).Scan(&userID); err != nil || !userID.Valid {
		return pgtype.UUID{}, pgtype.UUID{}, unavailable(obs.CauseUserProvisioningFailed)
	}
	if err = tx.QueryRow(ctx, `
INSERT INTO oidc_identities (connection_id, issuer, subject, user_id, id)
VALUES ($1, $2, $3, $4, $5)
RETURNING id`, connectionID, identity.Issuer, identity.Subject, userID, c.ids.identityID).Scan(&identityID); err != nil || !identityID.Valid {
		return pgtype.UUID{}, pgtype.UUID{}, unavailable(obs.CauseIdentityProvisioningFailed)
	}
	if !c.matches(identityID, userID) {
		return pgtype.UUID{}, pgtype.UUID{}, unavailable(obs.CauseIdentityLookupFailed)
	}
	return identityID, userID, nil
}

func (c *displayIdentityCandidate) matches(identityID, userID pgtype.UUID) bool {
	return identityID.Valid && userID.Valid && c.ids.identityID == uuid.UUID(identityID.Bytes) && c.ids.userID == uuid.UUID(userID.Bytes)
}

type preparedOIDCDisplay struct {
	candidate displayIdentityCandidate
	envelope  txentry.EnvelopeSnapshot
	sealed    brewcrypto.SealedOIDCDisplay
}

func (service *Service) prepareOIDCDisplay(ctx context.Context, claimed claimedAuthorization, verified verifiedIdentity) (*preparedOIDCDisplay, error) {
	if verified.display == nil {
		return nil, nil
	}
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
		return nil, unavailable(obs.CauseUnclassifiedCompletionFailure)
	}
	instance, err := uuid.FromBytes(claimed.instanceID)
	if err != nil || instance == uuid.Nil {
		return nil, unavailable(obs.CauseInstanceIdentityUnreadable)
	}
	// This unlocked read supplies candidates for AAD only. The final login
	// transaction rechecks all authority and may refuse these IDs.
	var candidate displayIdentityCandidate
	var active bool
	err = service.pool.QueryRow(ctx, `
SELECT id, user_id, state = 'active'
FROM oidc_identities
WHERE connection_id = $1 AND issuer = $2 AND subject = $3`,
		claimed.connectionID, verified.identity.Issuer, verified.identity.Subject,
	).Scan(&candidate.ids.identityID, &candidate.ids.userID, &active)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if !service.jitPermitted(ctx, claimed) {
			return nil, unavailable(obs.CauseJITProvisioningDisabled)
		}
		identityID, identityErr := uuid.NewRandom()
		userID, userErr := uuid.NewRandom()
		if identityErr != nil || userErr != nil {
			return nil, unavailable(obs.CauseUnclassifiedCompletionFailure)
		}
		candidate = displayIdentityCandidate{ids: lockedOIDCIdentity{identityID: identityID, userID: userID}, jit: true}
	case err != nil || !active || candidate.ids.identityID == uuid.Nil || candidate.ids.userID == uuid.Nil:
		return nil, unavailable(obs.CauseIdentityLookupFailed)
	}

	return service.sealDisplay(ctx, claimed, verified, candidate)
}

// sealDisplay seals the display claims for the candidate IDs bound into the
// encryption context. The final login transaction revalidates both IDs.
func (service *Service) sealDisplay(ctx context.Context, claimed claimedAuthorization, verified verifiedIdentity, candidate displayIdentityCandidate) (*preparedOIDCDisplay, error) {
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
		return nil, unavailable(obs.CauseUnclassifiedCompletionFailure)
	}
	instance, err := uuid.FromBytes(claimed.instanceID)
	if err != nil || instance == uuid.Nil {
		return nil, unavailable(obs.CauseInstanceIdentityUnreadable)
	}
	// The provider's existing ingress bound limits the claims. JSON adds only
	// escaping and the fixed v1 member framing; there is no new claim bound.
	plain, err := json.Marshal(verified.display)
	if err != nil {
		return nil, unavailable(obs.CauseUnclassifiedCompletionFailure)
	}
	defer clear(plain)
	binding := brewcrypto.OIDCDisplayContext{
		UserID: candidate.ids.userID.String(), IdentityID: candidate.ids.identityID.String(), ConnectionID: claimed.connectionID.String(),
		Issuer: verified.identity.Issuer, Subject: verified.identity.Subject,
	}
	prepared := &preparedOIDCDisplay{candidate: candidate}
	err = txentry.WithinEnvelopeResources(ctx, service.pool, instance.String(), func(scope *txentry.EnvelopeScope) error {
		var err error
		prepared.envelope, err = scope.Snapshot(ctx, instance.String())
		if err != nil {
			return err
		}
		cipher, err := service.fixtureDisplayCipher.Open(ctx, scope)
		if err != nil {
			return err
		}
		defer cipher.Close()
		prepared.sealed, err = cipher.SealOIDCDisplay(ctx, scope, binding, plain)
		return err
	})
	if err != nil {
		return nil, unavailable(obs.CauseUnclassifiedCompletionFailure)
	}
	return prepared, nil
}

// lockEnvelope rechecks the complete locked envelope, not just its revision.
// Hold this SHARE lock before taking the ordinary login locks.
func (p *preparedOIDCDisplay) lockEnvelope(ctx context.Context, tx pgx.Tx) error {
	row, err := cryptodb.New(tx).GetInstanceDEKEnvelopeForShare(ctx)
	e := p.envelope
	if err != nil || !row.InstanceID.Valid || uuid.UUID(row.InstanceID.Bytes).String() != e.InstanceID ||
		row.EnvelopeRevision != e.Revision || row.DekGeneration != e.DEKGeneration ||
		row.WrappingKeyVersion != e.WrappingKeyVersion || row.AadVersion != e.AADVersion ||
		!bytes.Equal(row.Nonce, e.Nonce) || !bytes.Equal(row.Ciphertext, e.Ciphertext) || !bytes.Equal(row.Tag, e.Tag) {
		return unavailable(obs.CauseUnclassifiedCompletionFailure)
	}
	return nil
}

func (p *preparedOIDCDisplay) replace(ctx context.Context, tx pgx.Tx, identity lockedOIDCIdentity) error {
	if identity.identityID != p.candidate.ids.identityID || identity.userID != p.candidate.ids.userID {
		return unavailable(obs.CauseIdentityLookupFailed)
	}
	return replaceDisplaySnapshot(ctx, tx, identity, p.sealed)
}

// projectDisplay runs only after a session is minted for the locked identity.
// It never validates identity, grants authority, or blocks sign-in on an
// optional projection error. Replacing the entire payload clears withdrawn claims.
func (service *Service) projectDisplay(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, identity lockedOIDCIdentity, verified verifiedIdentity) {
	// Use the startup-bound cipher and optional claims already available to
	// sign-in. This is a separate, display-only record, not a report contact.
	if service.startupBinding == nil || service.contactCipher == nil || verified.contact == nil {
		return
	}
	plain, err := json.Marshal(verified.contact)
	if err != nil {
		return
	}
	defer clear(plain)
	binding := brewcrypto.OIDCDisplayContext{
		UserID: identity.userID.String(), IdentityID: identity.identityID.String(), ConnectionID: connectionID.String(),
		Issuer: verified.identity.Issuer, Subject: verified.identity.Subject,
	}
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return
	}
	defer func() { _ = savepoint.Rollback(ctx) }()
	sealed, err := service.contactCipher.SealOIDCDisplayInTx(ctx, savepoint, binding, plain)
	if err != nil || replaceDisplaySnapshot(ctx, savepoint, identity, sealed) != nil {
		return
	}
	_ = savepoint.Commit(ctx)
}

func replaceDisplaySnapshot(ctx context.Context, tx pgx.Tx, identity lockedOIDCIdentity, sealed brewcrypto.SealedOIDCDisplay) error {
	rows, err := oidcdb.New(tx).ReplaceOIDCDisplaySnapshot(ctx, oidcdb.ReplaceOIDCDisplaySnapshotParams{
		OidcIdentityID: pgtype.UUID{Bytes: identity.identityID, Valid: true}, UserID: pgtype.UUID{Bytes: identity.userID, Valid: true},
		Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag,
	})
	if err != nil || rows != 1 {
		return unavailable(obs.CauseUnclassifiedCompletionFailure)
	}
	return nil
}
