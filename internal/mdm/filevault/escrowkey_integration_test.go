package filevault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type escrowTestCustody struct{ key []byte }

func (c escrowTestCustody) CurrentWrappingKey() (brewcrypto.WrappingKey, error) {
	return brewcrypto.WrappingKey{Version: 1, Material: append([]byte(nil), c.key...)}, nil
}
func (c escrowTestCustody) WrappingKey(_ uint32) (brewcrypto.WrappingKey, error) {
	return c.CurrentWrappingKey()
}

func TestEscrowKeyConcurrentFirstSaveAndRotation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(harness.ApplicationPool()), escrowTestCustody{bytes.Repeat([]byte{0x42}, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEscrowKeyService(manager)
	if err != nil {
		t.Fatal(err)
	}
	results := make([]EscrowCertificate, 2)
	errs := make([]error, 2)
	var group sync.WaitGroup
	for i := range results {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			tx, err := harness.ApplicationPool().Begin(ctx)
			if err != nil {
				errs[i] = err
				return
			}
			defer func() { _ = tx.Rollback(ctx) }()
			results[i], err = service.EnsureActive(ctx, tx)
			if err == nil {
				err = tx.Commit(ctx)
			}
			errs[i] = err
		}(i)
	}
	group.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if results[0].ID != results[1].ID || results[0].Epoch != 1 {
		t.Fatal("concurrent first saves created different epochs")
	}
	rollbackTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Rotate(ctx, rollbackTx); err != nil {
		_ = rollbackTx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := rollbackTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var activeAfterRollback, demotedAfterRollback int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='active'),count(*) FILTER (WHERE state='decrypt_only') FROM mdm_filevault_escrow_keys`).Scan(&activeAfterRollback, &demotedAfterRollback); err != nil {
		t.Fatal(err)
	}
	if activeAfterRollback != 1 || demotedAfterRollback != 0 {
		t.Fatalf("rolled-back rotation changed epoch states: %d active, %d decrypt-only", activeAfterRollback, demotedAfterRollback)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	next, err := service.Rotate(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if next.Epoch != 2 || next.ID == results[0].ID {
		t.Fatal("rotation failed to advance epoch")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var active, decryptOnly int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='active'),count(*) FILTER (WHERE state='decrypt_only') FROM mdm_filevault_escrow_keys`).Scan(&active, &decryptOnly); err != nil {
		t.Fatal(err)
	}
	if active != 1 || decryptOnly != 1 {
		t.Fatalf("epoch states = %d active, %d decrypt-only", active, decryptOnly)
	}
	verifyTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = verifyTx.Rollback(ctx) }()
	cert, err := x509.ParseCertificate(results[0].DER)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.withPrivateKey(ctx, verifyTx, results[0].ID, func(key *rsa.PrivateKey) error {
		if !key.PublicKey.Equal(cert.PublicKey) {
			t.Fatal("private key does not match certificate")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
