package crypto

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cryptodb"
)

var (
	ErrEnvelopeUnavailable = errors.New("DEK envelope is unavailable")
	ErrEnvelopeCAS         = errors.New("DEK envelope changed during rewrap")
	ErrEnvelopeDowngrade   = errors.New("DEK envelope wrapping-key downgrade is forbidden")
)

// StoredEnvelope contains ciphertext-only material read under the caller's
// transaction. It intentionally has no DEK field.
type StoredEnvelope struct {
	InstanceID string
	Revision   int64
	Envelope   Envelope
}

// EnvelopeStore keeps transaction ownership at the caller boundary; static
// envelope queries are generated in the crypto sqlc domain.
type EnvelopeStore struct{ pool *pgxpool.Pool }

func NewEnvelopeStore(pool *pgxpool.Pool) *EnvelopeStore { return &EnvelopeStore{pool: pool} }

func (store *EnvelopeStore) WithTx(ctx context.Context, operation func(pgx.Tx) error) error {
	if store == nil || store.pool == nil {
		return ErrEnvelopeUnavailable
	}
	return storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, operation)
}

// Initialize creates the singleton initial envelope. It never accepts a
// plaintext DEK, and it cannot overwrite a previously initialized envelope.
func (store *EnvelopeStore) Initialize(ctx context.Context, instanceID string, envelope Envelope) error {
	if store == nil || store.pool == nil || !validEnvelope(envelope) {
		return ErrEnvelopeUnavailable
	}
	if _, err := ParseInstanceIdentity(instanceID); err != nil {
		return ErrEnvelopeUnavailable
	}
	return store.WithTx(ctx, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		parsedID, err := canonicalid.Read(instanceID)
		if err != nil {
			return ErrEnvelopeUnavailable
		}
		wrappingKeyVersion, ok := databaseWrappingKeyVersion(envelope.WrappingKeyVersion)
		if !ok {
			return ErrEnvelopeUnavailable
		}
		aadVersion, ok := databaseAADVersion(envelope.AADVersion)
		if !ok {
			return ErrEnvelopeUnavailable
		}
		dekGeneration, ok := databaseDEKGeneration(envelope.dekGeneration)
		if !ok {
			return ErrEnvelopeUnavailable
		}
		_, err = cryptodb.New(tx).InsertInstanceDEKEnvelope(ctx, cryptodb.InsertInstanceDEKEnvelopeParams{
			InstanceID:         pgtype.UUID{Bytes: parsedID, Valid: true},
			DekGeneration:      dekGeneration,
			WrappingKeyVersion: wrappingKeyVersion,
			AadVersion:         aadVersion,
			Nonce:              envelope.Nonce,
			Ciphertext:         envelope.Ciphertext,
			Tag:                envelope.Tag,
			CreatedAt:          pgEnvelopeTimestamp(now),
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrEnvelopeUnavailable
			}
			return fmt.Errorf("initialize DEK envelope: %w", err)
		}
		return nil
	})
}

// Read returns the current ciphertext-only envelope without taking the rewrap
// lock. Request paths use this short read before resolving exact-version key
// custody and never hold a PostgreSQL lock across key-provider work.
func (store *EnvelopeStore) Read(ctx context.Context) (StoredEnvelope, error) {
	if store == nil || store.pool == nil {
		return StoredEnvelope{}, ErrEnvelopeUnavailable
	}
	row, err := cryptodb.New(store.pool).GetInstanceDEKEnvelope(ctx)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return StoredEnvelope{}, ErrEnvelopeUnavailable
		}
		return StoredEnvelope{}, fmt.Errorf("read DEK envelope: %w", err)
	}
	return storedEnvelope(row.InstanceID, row.DekGeneration, row.EnvelopeRevision, row.WrappingKeyVersion, row.AadVersion, row.Nonce, row.Ciphertext, row.Tag)
}

// ReadForRewrap locks the current envelope before custody unwraps it. The
// caller retains the transaction through CommitRewrap so a stale worker cannot
// replace a newer wrapping-key version.
func (store *EnvelopeStore) ReadForRewrap(ctx context.Context, tx pgx.Tx) (StoredEnvelope, error) {
	if tx == nil {
		return StoredEnvelope{}, ErrEnvelopeUnavailable
	}
	row, err := cryptodb.New(tx).GetInstanceDEKEnvelopeForRewrap(ctx)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return StoredEnvelope{}, ErrEnvelopeUnavailable
		}
		return StoredEnvelope{}, fmt.Errorf("lock DEK envelope: %w", err)
	}
	return storedEnvelope(row.InstanceID, row.DekGeneration, row.EnvelopeRevision, row.WrappingKeyVersion, row.AadVersion, row.Nonce, row.Ciphertext, row.Tag)
}

func storedEnvelope(instanceID pgtype.UUID, dekGeneration int32, revision int64, wrappingKeyVersion int32, aadVersion int16, nonce, ciphertext, tag []byte) (StoredEnvelope, error) {
	if !instanceID.Valid {
		return StoredEnvelope{}, ErrEnvelopeUnavailable
	}
	result := StoredEnvelope{
		InstanceID: uuid.UUID(instanceID.Bytes).String(),
		Revision:   revision,
		Envelope: Envelope{
			Nonce:      append([]byte(nil), nonce...),
			Ciphertext: append([]byte(nil), ciphertext...),
			Tag:        append([]byte(nil), tag...),
		},
	}
	if wrappingKeyVersion < 1 || aadVersion < 1 || dekGeneration < 1 {
		return StoredEnvelope{}, ErrEnvelopeUnavailable
	}
	result.Envelope.WrappingKeyVersion = uint32(wrappingKeyVersion) // #nosec G115 -- checked positive above; schema constrains this integer.
	result.Envelope.AADVersion = uint16(aadVersion)                 // #nosec G115 -- checked positive above; schema constrains this smallint.
	result.Envelope.dekGeneration = DEKGeneration(dekGeneration)    // #nosec G115 -- checked positive above; the schema constrains this integer.
	if result.Revision < 1 || !validEnvelope(result.Envelope) {
		return StoredEnvelope{}, ErrEnvelopeUnavailable
	}
	return result, nil
}

// CommitRewrap accepts only fresh ciphertext for the same singleton DEK. Its
// compare-and-swap predicate protects against stale readers even if a caller
// accidentally releases the lock before committing.
func (store *EnvelopeStore) CommitRewrap(ctx context.Context, tx pgx.Tx, expected StoredEnvelope, replacement Envelope) error {
	if tx == nil || expected.Revision < 1 || !validEnvelope(expected.Envelope) || !validEnvelope(replacement) || replacement.dekGeneration != expected.Envelope.dekGeneration {
		return ErrEnvelopeCAS
	}
	if replacement.WrappingKeyVersion <= expected.Envelope.WrappingKeyVersion {
		return ErrEnvelopeCAS
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	wrappingKeyVersion, ok := databaseWrappingKeyVersion(replacement.WrappingKeyVersion)
	if !ok {
		return ErrEnvelopeCAS
	}
	aadVersion, ok := databaseAADVersion(replacement.AADVersion)
	if !ok {
		return ErrEnvelopeCAS
	}
	expectedKeyVersion, ok := databaseWrappingKeyVersion(expected.Envelope.WrappingKeyVersion)
	if !ok {
		return ErrEnvelopeCAS
	}
	expectedGeneration, ok := databaseDEKGeneration(expected.Envelope.dekGeneration)
	if !ok {
		return ErrEnvelopeCAS
	}
	_, err = cryptodb.New(tx).CommitInstanceDEKRewrap(ctx, cryptodb.CommitInstanceDEKRewrapParams{
		WrappingKeyVersion:         wrappingKeyVersion,
		AadVersion:                 aadVersion,
		Nonce:                      replacement.Nonce,
		Ciphertext:                 replacement.Ciphertext,
		Tag:                        replacement.Tag,
		ReplacedAt:                 pgEnvelopeTimestamp(now),
		ExpectedEnvelopeRevision:   expected.Revision,
		ExpectedWrappingKeyVersion: expectedKeyVersion,
		ExpectedDekGeneration:      expectedGeneration,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrEnvelopeCAS
		}
		return fmt.Errorf("commit DEK rewrap: %w", err)
	}
	return nil
}

func pgEnvelopeTimestamp(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

func validEnvelope(envelope Envelope) bool {
	return envelope.WrappingKeyVersion > 0 && envelope.WrappingKeyVersion <= math.MaxInt32 && envelope.AADVersion == 1 && validDEKGeneration(envelope.dekGeneration) && len(envelope.Nonce) == nonceBytes && len(envelope.Ciphertext) == KeyBytes && len(envelope.Tag) == tagBytes
}

func databaseDEKGeneration(value DEKGeneration) (int32, bool) {
	if !validDEKGeneration(value) {
		return 0, false
	}
	return int32(InitialDEKGeneration), true // #nosec G115 -- the closed supported generation is exactly one.
}

func databaseWrappingKeyVersion(value uint32) (int32, bool) {
	if value == 0 || value > math.MaxInt32 {
		return 0, false
	}
	return int32(value), true // #nosec G115 -- upper-bound checked immediately above.
}

func databaseAADVersion(value uint16) (int16, bool) {
	if value != 1 {
		return 0, false
	}
	return int16(value), true // #nosec G115 -- value is the fixed v1 schema version.
}
