// Package policykeytest changes the policy signing key in tests of packages that
// only need to know that a Mac keeps the key it has.
package policykeytest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Replace makes a new key the active one and leaves the old key signing for the
// Macs that hold it. The new key cannot be opened, so anything that signs with
// it by mistake fails.
func Replace(ctx context.Context, t testing.TB, pool *pgxpool.Pool) {
	t.Helper()
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var epoch int64
		if err := tx.QueryRow(ctx, `UPDATE policy_signing_roots SET state='retiring' WHERE state='active' RETURNING epoch`).Scan(&epoch); err != nil {
			return err
		}
		// Each call makes a different key, so a test can change it more than once.
		publicKey := append([]byte{4}, bytes.Repeat([]byte{byte(epoch) + 6}, 64)...) // #nosec G115 -- small test epochs.
		fingerprint := sha256.Sum256(publicKey)
		if _, err := tx.Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
			SELECT $1::bigint,instance_id,$2,$3,1,$4,$5,$6,'active',clock_timestamp() FROM policy_signing_roots WHERE epoch=$1::bigint-1`,
			epoch+1, publicKey, fingerprint[:], make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE policy_state SET active_signing_epoch=$1 WHERE singleton`, epoch+1)
		return err
	}); err != nil {
		t.Fatalf("replace the policy signing key: %v", err)
	}
}
