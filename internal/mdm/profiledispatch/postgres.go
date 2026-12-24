// Package profiledispatch stores the final bytes of personalised profile sends.
package profiledispatch

import (
	"context"

	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// Retain seals the bytes after the queue moves to in_flight, in the same
// transaction. The database verifies that it is the queue's current attempt.
func Retain(ctx context.Context, tx pgx.Tx, custody *brewcrypto.InstanceDEKManager, binding brewcrypto.MDMProfileDispatchBinding, payload []byte) error {
	sealed, err := custody.SealMDMProfileDispatchInTx(ctx, tx, binding, payload)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_profile_dispatch_files(queue_id,attempt,dek_generation,aad_version,nonce,ciphertext,tag)
VALUES($1,$2,$3,$4,$5,$6,$7)`, binding.Queue, binding.Attempt, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	return err
}

// Open reads and authenticates the selected attempt. The caller must establish
// authority and the queue binding in the same transaction and clear any result.
// pgx.ErrNoRows means no file was retained, not an authentication failure.
func Open(ctx context.Context, tx pgx.Tx, custody *brewcrypto.InstanceDEKManager, binding brewcrypto.MDMProfileDispatchBinding) ([]byte, error) {
	var sealed brewcrypto.SealedFileVaultSecret
	if err := tx.QueryRow(ctx, `SELECT dek_generation,aad_version,nonce,ciphertext,tag
FROM mdm_profile_dispatch_files WHERE queue_id=$1 AND attempt=$2`, binding.Queue, binding.Attempt).
		Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag); err != nil {
		return nil, err
	}
	return custody.OpenMDMProfileDispatchInTx(ctx, tx, binding, sealed)
}
