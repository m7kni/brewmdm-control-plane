package betaprogramme

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// PostgresCatalogue stores one catalogue for the authenticated ADE connection.
// Ordinary reads use only the columns containing public catalogue metadata.
type PostgresCatalogue struct {
	pool     *pgxpool.Pool
	envelope *brewcrypto.InstanceDEKManager
}

func NewPostgresCatalogue(pool *pgxpool.Pool, envelope *brewcrypto.InstanceDEKManager) (*PostgresCatalogue, error) {
	if pool == nil || envelope == nil {
		return nil, ErrUnavailable
	}
	return &PostgresCatalogue{pool: pool, envelope: envelope}, nil
}

// CatalogueSnapshot is the operator-safe catalogue projection. The outcome
// describes the last completed lookup; failed may retain the last known list.
// No field contains or is derived from programme token bytes.
type CatalogueSnapshot struct {
	Outcome             CatalogueState      `json:"outcome"`
	LastCompletedAt     *time.Time          `json:"last_completed_at"`
	LastAuthoritativeAt *time.Time          `json:"last_authoritative_at"`
	Programmes          []ProgrammeMetadata `json:"programmes"`
}

// ProgrammeMetadata identifies one available programme, not its credential.
type ProgrammeMetadata struct {
	ID            uuid.UUID `json:"id"`
	OS            string    `json:"os"`
	SeedingPeriod string    `json:"seeding_period"`
}

// Snapshot reads only the requested current connection's catalogue. A binding
// must come from authenticated ADE custody, not an operator request body.
func (s *PostgresCatalogue) Snapshot(ctx context.Context, b CatalogueBinding) (CatalogueSnapshot, error) {
	return readCatalogueSnapshot(ctx, s.pool, b)
}

// ReadCatalogueSnapshot shares the caller's read transaction, so the current
// binding, actor authority and catalogue metadata can be observed together.
func ReadCatalogueSnapshot(ctx context.Context, tx pgx.Tx, b CatalogueBinding) (CatalogueSnapshot, error) {
	return readCatalogueSnapshot(ctx, tx, b)
}

func readCatalogueSnapshot(ctx context.Context, reader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, b CatalogueBinding) (CatalogueSnapshot, error) {
	rows, err := reader.Query(ctx, `SELECT COALESCE(st.outcome,''), st.last_completed_at, st.last_authoritative_at,
 m.id, m.operating_system, m.seeding_period
FROM mdm_instance_credentials AS c
LEFT JOIN mdm_beta_catalogue_refresh_state AS st ON st.server_id=c.server_uuid AND st.credential_revision=$3
LEFT JOIN mdm_beta_publication_material AS m ON m.server_id=st.server_id AND m.credential_revision=st.credential_revision
 AND m.withdrawn_at IS NULL
WHERE c.credential_kind='ade-token' AND c.secret_reference=$1 AND c.server_uuid=$2
 AND c.secret_version_locator=$3::uuid::text AND c.expires_at > clock_timestamp()
ORDER BY m.operating_system, m.seeding_period, m.id`, ade.TokenCustodyReference, b.ServerID, b.CredentialRevision)
	if err != nil {
		return CatalogueSnapshot{}, ErrUnavailable
	}
	defer rows.Close()
	out := CatalogueSnapshot{Programmes: []ProgrammeMetadata{}}
	found := false
	for rows.Next() {
		var id *uuid.UUID
		var osName, period *string
		if err := rows.Scan(&out.Outcome, &out.LastCompletedAt, &out.LastAuthoritativeAt, &id, &osName, &period); err != nil {
			return CatalogueSnapshot{}, ErrUnavailable
		}
		found = true
		if id != nil && osName != nil && period != nil {
			out.Programmes = append(out.Programmes, ProgrammeMetadata{ID: *id, OS: *osName, SeedingPeriod: *period})
		}
	}
	if rows.Err() != nil {
		return CatalogueSnapshot{}, ErrUnavailable
	}
	if !found {
		return CatalogueSnapshot{}, ErrNotCurrent
	}
	return out, nil
}

func (s *PostgresCatalogue) BeginBetaRefresh(ctx context.Context, b CatalogueBinding) (int64, error) {
	var attempt int64
	err := s.inCurrentConnection(ctx, b, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO mdm_beta_catalogue_refresh_state AS state (server_id, credential_revision, attempt)
VALUES ($1,$2,1)
ON CONFLICT (server_id) DO UPDATE
 SET credential_revision=EXCLUDED.credential_revision, attempt=state.attempt+1,
     outcome=CASE WHEN state.credential_revision=EXCLUDED.credential_revision THEN state.outcome END,
     last_completed_at=CASE WHEN state.credential_revision=EXCLUDED.credential_revision THEN state.last_completed_at END,
     last_authoritative_at=CASE WHEN state.credential_revision=EXCLUDED.credential_revision THEN state.last_authoritative_at END
RETURNING attempt`, b.ServerID, b.CredentialRevision).Scan(&attempt)
	})
	return attempt, err
}

func (s *PostgresCatalogue) FinishBetaRefresh(ctx context.Context, b CatalogueBinding, attempt int64, state CatalogueState, apply func(CatalogueWriter) error) error {
	if attempt <= 0 || (state == CatalogueFailed) != (apply == nil) {
		return ErrUnavailable
	}
	return s.inCurrentConnection(ctx, b, func(tx pgx.Tx) error {
		// A late response from an overlapping refresh is never authoritative.
		// Update the exact attempt first, holding the state row until commit.
		tag, err := tx.Exec(ctx, `UPDATE mdm_beta_catalogue_refresh_state
SET outcome=$4, last_completed_at=clock_timestamp(),
    last_authoritative_at=CASE WHEN $4='failed' THEN last_authoritative_at ELSE clock_timestamp() END
WHERE server_id=$1 AND credential_revision=$2 AND attempt=$3`, b.ServerID, b.CredentialRevision, attempt, state)
		if err != nil || tag.RowsAffected() != 1 {
			return ErrNotCurrent
		}
		if apply == nil {
			return nil
		}
		// One ADE token exists at a time (credential_kind is the key), so an
		// authoritative answer for it retires material from any other server
		// or credential revision as well as reconciling its own.
		if _, err := tx.Exec(ctx, `UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp()
WHERE (server_id<>$1 OR credential_revision IS DISTINCT FROM $2) AND withdrawn_at IS NULL`, b.ServerID, b.CredentialRevision); err != nil {
			return err
		}
		return apply(catalogueTx{tx: tx, binding: b, envelope: s.envelope})
	})
}

func (s *PostgresCatalogue) inCurrentConnection(ctx context.Context, b CatalogueBinding, apply func(pgx.Tx) error) error {
	if !ade.ValidServerIdentifier(b.ServerID) || b.CredentialRevision == uuid.Nil {
		return ErrNotCurrent
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := HoldCurrentConnection(ctx, tx, b); err != nil {
			return err
		}
		if err := apply(tx); err != nil {
			return err
		}
		return checkCredentialUnexpired(ctx, tx)
	})
	return mapPublicationError(err)
}

// HoldCurrentConnection locks the exact ADE credential row for this
// transaction. Delivery callers take the assignment fence first.
func HoldCurrentConnection(ctx context.Context, tx pgx.Tx, b CatalogueBinding) error {
	var locator string
	err := tx.QueryRow(ctx, `SELECT secret_version_locator FROM mdm_instance_credentials
WHERE credential_kind='ade-token' AND secret_reference=$1 AND server_uuid=$2 AND secret_version_locator=$3 FOR SHARE`,
		ade.TokenCustodyReference, b.ServerID, b.CredentialRevision.String()).Scan(&locator)
	if err == nil {
		err = checkCredentialUnexpired(ctx, tx)
	}
	return mapPublicationError(refuseMissing(err))
}

// MaterialOpener authenticates material for one exact immutable row in the
// caller's transaction. The serving implementation uses the instance DEK.
type MaterialOpener interface {
	OpenMDMBetaProgrammeInTx(context.Context, pgx.Tx, string, brewcrypto.SealedMDMBetaProgramme) ([]byte, error)
}

// WithCurrentMaterial is for private delivery after the caller proves policy,
// assignment and target eligibility in tx. The sealed lookup locks and checks
// the exact connection and non-withdrawn row again. No provider call occurs.
func WithCurrentMaterial(ctx context.Context, tx pgx.Tx, opener MaterialOpener, binding CatalogueBinding, id uuid.UUID, use func([]byte) error) error {
	var sealed brewcrypto.SealedMDMBetaProgramme
	if err := tx.QueryRow(ctx, `SELECT dek_generation, aad_version, nonce, ciphertext, tag
FROM mdm_beta_sealed_material($1,$2,$3)`, binding.ServerID, binding.CredentialRevision, id).
		Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag); err != nil {
		return mapPublicationError(refuseMissing(err))
	}
	token, err := opener.OpenMDMBetaProgrammeInTx(ctx, tx, id.String(), sealed)
	defer clear(token)
	if err != nil {
		return ErrUnavailable
	}
	if err := checkCredentialUnexpired(ctx, tx); err != nil {
		return mapPublicationError(err)
	}
	return use(token)
}

type catalogueTx struct {
	tx       pgx.Tx
	binding  CatalogueBinding
	envelope *brewcrypto.InstanceDEKManager
}

func (s catalogueTx) Current(ctx context.Context) ([]CatalogueMaterial, error) {
	rows, err := s.tx.Query(ctx, `SELECT id, operating_system, seeding_period FROM mdm_beta_publication_material
WHERE server_id=$1 AND credential_revision=$2 AND withdrawn_at IS NULL`, s.binding.ServerID, s.binding.CredentialRevision)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (CatalogueMaterial, error) {
		var m CatalogueMaterial
		err := row.Scan(&m.ID, &m.Scope.OS, &m.Scope.SeedingPeriod)
		return m, err
	})
}

func (s catalogueTx) WithCurrentToken(ctx context.Context, id uuid.UUID, use func([]byte) error) error {
	return WithCurrentMaterial(ctx, s.tx, s.envelope, s.binding, id, use)
}

func (s catalogueTx) Retire(ctx context.Context, id uuid.UUID) error {
	tag, err := s.tx.Exec(ctx, `UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp()
WHERE id=$1 AND server_id=$2 AND credential_revision=$3 AND withdrawn_at IS NULL`, id, s.binding.ServerID, s.binding.CredentialRevision)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotCurrent
	}
	return nil
}

func (s catalogueTx) SealAndInsert(ctx context.Context, m CatalogueMaterial, token []byte) error {
	sealed, err := s.envelope.SealMDMBetaProgrammeInTx(ctx, s.tx, m.ID.String(), token)
	if err != nil {
		return err
	}
	_, err = s.tx.Exec(ctx, `INSERT INTO mdm_beta_publication_material
 (id, server_id, credential_revision, operating_system, seeding_period, dek_generation, aad_version, nonce, ciphertext, tag)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, m.ID, s.binding.ServerID, s.binding.CredentialRevision,
		m.Scope.OS, m.Scope.SeedingPeriod, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	return err
}
