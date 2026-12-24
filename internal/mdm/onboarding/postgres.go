package onboarding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// PostgresRepository uses the caller's fresh-owner transaction. The caller must
// roll back on any error, including an external custody failure.
type PostgresRepository struct{ tx pgx.Tx }

func NewPostgresRepository(tx pgx.Tx) (*PostgresRepository, error) {
	if tx == nil {
		return nil, ErrUnavailable
	}
	return &PostgresRepository{tx: tx}, nil
}

// Lock serializes the ceremony before external custody work begins.
func (repository *PostgresRepository) Lock(ctx context.Context) error {
	return lockOnboarding(ctx, repository.tx)
}

func lockOnboarding(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.mdm-push-onboarding.v1',0))`)
	return err
}

func (repository *PostgresRepository) LookupPending(ctx context.Context) (Pending, error) {
	if err := repository.Lock(ctx); err != nil {
		return Pending{}, err
	}
	row, err := mdmdb.New(repository.tx).GetMDMPushOnboardingSession(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return Pending{}, ErrConflict
	}
	if err != nil {
		return Pending{}, err
	}
	if !row.OnboardingID.Valid || len(row.IdempotencyDigest) != sha256.Size || len(row.CsrDigest) != sha256.Size || !row.CreatedAt.Valid {
		return Pending{}, ErrConflict
	}
	result := Pending{ID: uuid.UUID(row.OnboardingID.Bytes), Key: Coordinate{Reference: row.KeySecretReference, VersionLocator: row.KeySecretVersionLocator}, CSRDER: append([]byte(nil), row.CsrDer...), CreatedAt: row.CreatedAt.Time.UTC()}
	copy(result.IdempotencyDigest[:], row.IdempotencyDigest)
	copy(result.CSRDigest[:], row.CsrDigest)
	if result.CSRDigest != sha256.Sum256(result.CSRDER) || !validCoordinate(result.Key) {
		return Pending{}, ErrUnavailable
	}
	return result, nil
}

func (repository *PostgresRepository) Lookup(ctx context.Context, id uuid.UUID) (Pending, error) {
	pending, err := repository.LookupPending(ctx)
	if err != nil {
		return Pending{}, err
	}
	if pending.ID != id {
		return Pending{}, ErrConflict
	}
	return pending, nil
}

func (repository *PostgresRepository) Start(ctx context.Context, pending Pending) (Pending, error) {
	if err := repository.Lock(ctx); err != nil {
		return Pending{}, err
	}
	if pending.ID == uuid.Nil || !validCoordinate(pending.Key) || len(pending.CSRDER) == 0 || len(pending.CSRDER) > MaxCSRBytes || pending.CSRDigest != sha256.Sum256(pending.CSRDER) || pending.CreatedAt.IsZero() {
		return Pending{}, ErrConflict
	}
	_, err := mdmdb.New(repository.tx).CreateMDMPushOnboardingSession(ctx, mdmdb.CreateMDMPushOnboardingSessionParams{
		OnboardingID: pgtype.UUID{Bytes: pending.ID, Valid: true}, IdempotencyDigest: pending.IdempotencyDigest[:], KeySecretReference: pending.Key.Reference, KeySecretVersionLocator: pending.Key.VersionLocator, CsrDer: pending.CSRDER, CsrDigest: pending.CSRDigest[:], CreatedAt: pgtype.Timestamptz{Time: pending.CreatedAt, Valid: true},
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Pending{}, err
	}
	retained, err := repository.Lookup(ctx, pending.ID)
	if err != nil {
		return Pending{}, err
	}
	if retained.IdempotencyDigest != pending.IdempotencyDigest || retained.Key != pending.Key || !bytes.Equal(retained.CSRDER, pending.CSRDER) {
		return Pending{}, ErrConflict
	}
	return retained, nil
}

func (repository *PostgresRepository) Complete(ctx context.Context, id uuid.UUID, facts CertificateFacts, accountHint string, persist func(context.Context) (Coordinate, error)) error {
	if id == uuid.Nil || facts.Topic == "" || facts.ExpiresAt.IsZero() || !validAccountHint(accountHint) || persist == nil {
		return ErrConflict
	}
	if _, err := repository.Lookup(ctx, id); err != nil {
		return err
	}
	queries := mdmdb.New(repository.tx)
	existing, err := queries.LockMDMPushCredentialForOnboarding(ctx)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && (!existing.PushTopic.Valid || existing.PushTopic.String != facts.Topic) {
		return ErrTopicChanged
	}
	if errors.Is(err, pgx.ErrNoRows) {
		if err := requireEnrolledTopic(ctx, repository.tx, facts.Topic); err != nil {
			return err
		}
	}
	coordinate, err := persist(ctx)
	if err != nil {
		return err
	}
	if !validCoordinate(coordinate) {
		return ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, repository.tx)
	if err != nil {
		return err
	}
	err = queries.UpsertMDMInstanceCredential(ctx, mdmdb.UpsertMDMInstanceCredentialParams{CredentialKind: "push-certificate", SecretReference: coordinate.Reference, SecretVersionLocator: coordinate.VersionLocator, PushTopic: pgtype.Text{String: facts.Topic, Valid: true}, ExpiresAt: pgtype.Timestamptz{Time: facts.ExpiresAt, Valid: true}, AccountHint: pgtype.Text{String: accountHint, Valid: true}, UpdatedAt: pgtype.Timestamptz{Time: now, Valid: true}})
	if err != nil {
		return err
	}
	count, err := queries.DeleteMDMPushOnboardingSession(ctx, pgtype.UUID{Bytes: id, Valid: true})
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrConflict
	}
	return nil
}

// Without a current selector, an already enrolled fleet still fixes the
// instance's push identity. This also covers an operator restoring custody.
func requireEnrolledTopic(ctx context.Context, tx pgx.Tx, topic string) error {
	var conflict bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_enrolments WHERE topic IS NOT NULL AND topic <> $1)`, topic).Scan(&conflict); err != nil {
		return err
	}
	if conflict {
		return ErrTopicChanged
	}
	return nil
}
