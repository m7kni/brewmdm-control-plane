package builderread

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrForbidden is the one refusal for every session that is not a fresh native
// Owner session: another role, a stale session, a revoked or disabled one.
var ErrForbidden = errors.New("MDM builder value read is forbidden")

// OwnerValueReader serves the diff-with-values read. Unlike the fleet.read
// reads in this package it needs a fresh native Owner session, re-resolved and
// locked in the SAME transaction as the revisions it reads and the audit row it
// writes. Role hints, capabilities and ids never grant access.
type OwnerValueReader struct {
	pool  *pgxpool.Pool
	audit audit.Appender
}

func NewOwnerValueReader(pool *pgxpool.Pool) *OwnerValueReader {
	return &OwnerValueReader{pool: pool, audit: audit.NewPostgresAppender()}
}

// ownerMasking is the one masking list (internal/auditexport) applied to the
// diff-with-values: by key name with the value's JSON kind, and by payload
// type plus key for certificate and key data, and inside the items of an
// inline declarations member.
var ownerMasking = Masking{Key: auditexport.SensitiveMember, Path: auditexport.SensitivePath, Inline: auditexport.SensitiveInline}

// ReadRevisionDiffValues returns the values that differ between two revisions
// of one declaration, secret-bearing members masked by key name and
// certificate data by payload path even for the Owner, within maxBytes. A read that returns values appends one value-free
// audit event naming the declaration and the two revision ids in the same
// transaction; a refused or empty-handed read appends nothing.
func (reader *OwnerValueReader) ReadRevisionDiffValues(ctx context.Context, session auth.Session, declarationID, fromRevisionID, toRevisionID string, maxBytes int) (ValueDiff, error) {
	if reader == nil || reader.pool == nil || reader.audit == nil || maxBytes <= 0 {
		return ValueDiff{}, ErrUnavailable
	}
	declaration, errDeclaration := parseDeclarationID(declarationID)
	from, errFrom := parseDeclarationID(fromRevisionID)
	to, errTo := parseDeclarationID(toRevisionID)
	actor, sessionID, identityErr := auth.OperationIdentity(session)
	if identityErr != nil {
		return ValueDiff{}, ErrForbidden
	}
	if errDeclaration != nil || errFrom != nil || errTo != nil {
		return ValueDiff{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result ValueDiff
	err := store.WithTx(ctx, reader.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		// Both browser and bearer authority are locked before reading values.
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, "", true)
		} else {
			err = auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sessionID, now)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		result, err = ReadDiffValues(ctx, tx, declarationID, fromRevisionID, toRevisionID, ownerMasking, maxBytes)
		if err != nil {
			return err
		}
		entry, err := audit.NewMDMDeclarationRevisionValuesRead(actor, declaration, from, to)
		if err != nil {
			return ErrUnavailable
		}
		if err := reader.audit.Append(ctx, tx, entry); err != nil {
			return ErrUnavailable
		}
		if session.AgentGrant != nil {
			if err := auth.RequireAgentGrant(ctx, tx, session, "", true); err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return ErrUnavailable
			}
		}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrForbidden), errors.Is(err, ErrInvalid), errors.Is(err, ErrNotFound):
			return ValueDiff{}, err
		}
		return ValueDiff{}, ErrUnavailable
	}
	return result, nil
}
