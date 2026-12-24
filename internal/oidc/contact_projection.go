package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/emailaddress"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// A successful startup-bound sign-in may record a report contact from the
// verified ID token. An absent verification claim admits a directory contact,
// not an identity address. Neither OIDC source can become an active local
// address or carry authentication, recovery or lifecycle authority.
const (
	verifiedContactSource  = "oidc"
	directoryContactSource = "oidc_directory"
)

// contactPreparationBudget bounds the optional contact sealing when the
// ceremony context carries no deadline.
const contactPreparationBudget = 10 * time.Second

// preparedContact is sealed before the final transaction, against a fresh
// candidate contact ID, from one envelope snapshot. The transaction
// revalidates the snapshot before it stores anything. A nil *preparedContact
// means the composition has no contact cipher and projects nothing.
type preparedContact struct {
	// An empty source means no eligible address could be sealed. Retire the
	// prior contact without publishing a replacement.
	source    string
	contactID uuid.UUID
	index     [32]byte
	sealed    brewcrypto.SealedEmailIdentity
	envelope  txentry.EnvelopeSnapshot
}

// reportContactClaim is separate from display, identity and address matching.
// Read member names before decoding values: Go's ordinary struct/map decoding
// would collapse duplicates or confuse null with an omitted verification claim.
func reportContactClaim(payload json.RawMessage) (address, source string) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return "", ""
	}
	var seenEmail, seenVerification bool
	source = directoryContactSource
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return "", ""
		}
		name, ok := key.(string)
		if !ok {
			return "", ""
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return "", ""
		}
		switch {
		case strings.EqualFold(name, "email"):
			email := displayString(value)
			clear(value)
			if name != "email" || seenEmail || email == nil {
				return "", ""
			}
			parsed, err := mail.ParseAddress(*email)
			if err != nil || parsed.Name != "" || parsed.Address != *email {
				return "", ""
			}
			address, err = emailaddress.Canonical(*email)
			if err != nil {
				return "", ""
			}
			seenEmail = true
		case strings.EqualFold(name, "email_verified"):
			verified := bytes.Equal(bytes.TrimSpace(value), []byte("true"))
			clear(value)
			if name != "email_verified" || seenVerification || !verified {
				return "", ""
			}
			seenVerification = true
			source = verifiedContactSource
		default:
			clear(value)
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') || !seenEmail {
		return "", ""
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return "", ""
	}
	return address, source
}

// prepareContact never fails the sign-in: an unusable address yields a
// preparation that only retires the prior contact.
func (service *Service) prepareContact(ctx context.Context, verified verifiedIdentity, signIn bool) *preparedContact {
	if service.startupBinding == nil || service.contactCipher == nil || !signIn {
		return nil
	}
	prepared := &preparedContact{}
	canonical, source := reportContactClaim(verified.payload)
	if source == "" {
		return prepared
	}
	// The envelope resource entry needs a bounded context. The HTTP ceremony
	// has no deadline of its own, so the optional projection brings one.
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, contactPreparationBudget)
		defer cancel()
	}
	if ctx.Err() != nil {
		return prepared
	}
	var instance uuid.UUID
	if err := service.pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil || instance == uuid.Nil {
		return prepared
	}
	contactID, err := uuid.NewRandom()
	if err != nil {
		return prepared
	}
	plain := []byte(canonical)
	defer clear(plain)
	err = txentry.WithinEnvelopeResources(ctx, service.pool, instance.String(), func(scope *txentry.EnvelopeScope) error {
		var err error
		if prepared.envelope, err = scope.Snapshot(ctx, instance.String()); err != nil {
			return err
		}
		cipher, err := service.contactCipher.Open(ctx, scope)
		if err != nil {
			return err
		}
		defer cipher.Close()
		if prepared.index, err = cipher.EmailBlindIndex(ctx, scope, plain); err != nil {
			return err
		}
		prepared.sealed, err = cipher.SealEmailIdentity(ctx, scope, contactID.String(), plain)
		return err
	})
	if err != nil {
		return &preparedContact{}
	}
	prepared.contactID, prepared.source = contactID, source
	return prepared
}

// projectContact applies the report-only address to the bound user inside the
// sign-in transaction. An unsuccessful projection publishes no new contact.
func (service *Service) projectContact(ctx context.Context, tx pgx.Tx, identity lockedOIDCIdentity, prepared *preparedContact) {
	if prepared == nil {
		return
	}
	if savepoint, err := tx.Begin(ctx); err == nil {
		if service.applyContact(ctx, savepoint, identity, prepared) == nil {
			if savepoint.Commit(ctx) == nil {
				return
			}
		} else {
			_ = savepoint.Rollback(ctx)
		}
	}
	// The projection failed: suppress mail rather than keep a contact the
	// provider may no longer vouch for.
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return
	}
	retired, err := retireCurrentContact(ctx, savepoint, identity.userID)
	if err != nil || !retired {
		_ = savepoint.Rollback(ctx)
		return
	}
	if savepoint.Commit(ctx) != nil {
		return
	}
	// Isolate the audit retry so its failure cannot undo retirement.
	if auditTx, err := tx.Begin(ctx); err == nil {
		if service.auditContact(ctx, auditTx, identity.userID, audit.ContactRetired) == nil {
			_ = auditTx.Commit(ctx)
		} else {
			_ = auditTx.Rollback(ctx)
		}
	}
}

const currentOIDCContact = `((source = 'oidc' AND state = 'verified') OR (source = 'oidc_directory' AND state = 'directory'))`

func retireCurrentContact(ctx context.Context, tx pgx.Tx, userID uuid.UUID) (bool, error) {
	retired, err := tx.Exec(ctx, `UPDATE user_email_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = $1 AND `+currentOIDCContact, userID)
	return retired.RowsAffected() > 0, err
}

func (service *Service) auditContact(ctx context.Context, tx pgx.Tx, userID uuid.UUID, change string) error {
	entry, err := audit.NewUserContactChanged(userID.String(), change)
	if err != nil {
		return err
	}
	return service.auditor.Append(ctx, tx, entry)
}

func (service *Service) applyContact(ctx context.Context, tx pgx.Tx, identity lockedOIDCIdentity, prepared *preparedContact) error {
	if prepared.source != "" {
		if err := (&preparedOIDCDisplay{envelope: prepared.envelope}).lockEnvelope(ctx, tx); err != nil {
			return err
		}
	}
	var currentIdentity uuid.UUID
	var currentIndex []byte
	var currentSource string
	err := tx.QueryRow(ctx, `
SELECT oidc_identity_id, blind_index, source FROM user_email_identities
WHERE user_id = $1 AND `+currentOIDCContact+`
FOR UPDATE`, identity.userID).Scan(&currentIdentity, &currentIndex, &currentSource)
	defer clear(currentIndex)
	hasCurrent := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	same := hasCurrent && currentSource == prepared.source && currentIdentity == identity.identityID && bytes.Equal(currentIndex, prepared.index[:])
	if same && prepared.source == verifiedContactSource {
		return nil // the same verified address keeps its contact ID
	}
	if hasCurrent && !same {
		if err := service.retireAuditedContact(ctx, tx, identity.userID); err != nil {
			return err
		}
	}
	if prepared.source == "" {
		return nil
	}
	// Strong address history reserves an address against other users, and a
	// current strong row also rules out a second contact for the same address.
	// Directory assertions never take part in that namespace.
	var available bool
	if err := tx.QueryRow(ctx, `
SELECT NOT EXISTS (
    SELECT 1 FROM user_email_identities
    WHERE blind_index_version = 1 AND blind_index = $1 AND source IN ('local', 'oidc')
      AND (user_id <> $2 OR state <> 'disabled'))`,
		prepared.index[:], identity.userID).Scan(&available); err != nil {
		return err
	}
	if same {
		if !available {
			return service.retireAuditedContact(ctx, tx, identity.userID)
		}
		return nil
	}
	if !available {
		return nil
	}
	state, change := "verified", audit.ContactVerified
	if prepared.source == directoryContactSource {
		state, change = "directory", audit.ContactDirectoryRecorded
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO user_email_identities (id, user_id, blind_index_version, blind_index, nonce, ciphertext, tag, state, source, oidc_identity_id)
VALUES ($1, $2, 1, $3, $4, $5, $6, $7, $8, $9)`,
		prepared.contactID, identity.userID, prepared.index[:], prepared.sealed.Nonce, prepared.sealed.Ciphertext, prepared.sealed.Tag, state, prepared.source, identity.identityID); err != nil {
		return err
	}
	return service.auditContact(ctx, tx, identity.userID, change)
}

func (service *Service) retireAuditedContact(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	retired, err := retireCurrentContact(ctx, tx, userID)
	if err != nil || !retired {
		return err
	}
	return service.auditContact(ctx, tx, userID, audit.ContactRetired)
}
