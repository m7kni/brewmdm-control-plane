package filevault

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/filevaultdb"
)

// These unaudited primitives construct synthetic custody rows for ingestion
// tests only. They are deliberately absent from the production method set.
func (service *EscrowKeyService) EnsureActive(ctx context.Context, tx pgx.Tx) (EscrowCertificate, error) {
	if service == nil || tx == nil {
		return EscrowCertificate{}, errors.New("escrow key transaction is unavailable")
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, escrowKeyLock); err != nil {
		return EscrowCertificate{}, err
	}
	active, err := readActiveCertificate(ctx, tx)
	if err == nil {
		return active, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return EscrowCertificate{}, err
	}
	next, err := filevaultdb.New(tx).NextMDMFileVaultEscrowEpoch(ctx)
	if err != nil {
		return EscrowCertificate{}, err
	}
	if next != 1 {
		return EscrowCertificate{}, errors.New("escrow key active epoch invariant failed")
	}
	return service.create(ctx, tx, next)
}

func (service *EscrowKeyService) Rotate(ctx context.Context, tx pgx.Tx) (EscrowCertificate, error) {
	if service == nil || tx == nil {
		return EscrowCertificate{}, errors.New("escrow key transaction is unavailable")
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, escrowKeyLock); err != nil {
		return EscrowCertificate{}, err
	}
	queries := filevaultdb.New(tx)
	next, err := queries.NextMDMFileVaultEscrowEpoch(ctx)
	if err != nil {
		return EscrowCertificate{}, err
	}
	if next == 1 {
		return EscrowCertificate{}, errors.New("no active escrow key to rotate")
	}
	demoted, err := queries.DemoteActiveMDMFileVaultEscrowKey(ctx)
	if err != nil {
		return EscrowCertificate{}, err
	}
	if demoted != 1 {
		return EscrowCertificate{}, errors.New("escrow key active epoch invariant failed")
	}
	return service.create(ctx, tx, next)
}

func (service *EscrowKeyService) create(ctx context.Context, tx pgx.Tx, epoch int64) (EscrowCertificate, error) {
	prepared, err := service.prepare(ctx, epoch)
	if err != nil {
		return EscrowCertificate{}, err
	}
	defer clear(prepared.sealed.Ciphertext)
	if err = insertPrepared(ctx, tx, prepared); err != nil {
		return EscrowCertificate{}, err
	}
	return prepared.certificate, nil
}
