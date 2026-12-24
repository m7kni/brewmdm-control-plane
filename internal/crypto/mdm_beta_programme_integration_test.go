package crypto_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
)

func TestMDMBetaProgrammeUsesExactRecordAndExistingEnvelopeInTx(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 1)
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	id := uuid.NewString()
	plain := []byte("fixture beta programme material")
	sealed, err := f.manager.SealMDMBetaProgrammeInTx(f.ctx, tx, id, plain)
	if err != nil || len(sealed.Ciphertext) == 0 || bytes.Contains(sealed.Ciphertext, plain) {
		t.Fatalf("existing envelope did not seal beta material: %v", err)
	}
	opened, err := f.manager.OpenMDMBetaProgrammeInTx(f.ctx, tx, id, sealed)
	defer clear(opened)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("current transaction could not open exact material: %v", err)
	}
	moved, err := f.manager.OpenMDMBetaProgrammeInTx(f.ctx, tx, uuid.NewString(), sealed)
	defer clear(moved)
	if err == nil || moved != nil {
		t.Fatal("beta material opened under an unrelated record")
	}
}
