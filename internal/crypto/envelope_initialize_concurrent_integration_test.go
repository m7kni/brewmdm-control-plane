package crypto_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestEnvelopeInitializeConcurrentFirstUse(t *testing.T) {
	t.Parallel()
	harness := startCryptoSchema(t)
	ctx := context.Background()
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	instance, err := brewcrypto.ParseInstanceIdentity(instanceID)
	if err != nil {
		t.Fatal(err)
	}
	record, err := brewcrypto.ParseRecordIdentity(instanceID)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.SealDEK(rand.Reader, bytes.Repeat([]byte{1}, brewcrypto.KeyBytes), instance, record, brewcrypto.InitialDEKGeneration, 1, bytes.Repeat([]byte{2}, brewcrypto.KeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	store := brewcrypto.NewEnvelopeStore(harness.ApplicationPool())
	const rounds, workers = 300, 16
	for round := 1; round <= rounds; round++ {
		if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM instance_dek_envelopes`); err != nil {
			t.Fatalf("round %d: clear envelopes: %v", round, err)
		}
		ready := make(chan struct{}, workers)
		start := make(chan struct{})
		results := make(chan error, workers)
		for range workers {
			go func() {
				ready <- struct{}{}
				<-start
				results <- store.Initialize(ctx, instanceID, envelope)
			}()
		}
		for range workers {
			<-ready
		}
		close(start)
		successes := 0
		for range workers {
			err := <-results
			if err == nil {
				successes++
			} else if !errors.Is(err, brewcrypto.ErrEnvelopeUnavailable) {
				t.Errorf("round %d: Initialize: %v", round, err)
			}
		}
		var count int
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM instance_dek_envelopes`).Scan(&count); err != nil {
			t.Fatalf("round %d: count envelopes: %v", round, err)
		}
		if successes != 1 || count != 1 {
			t.Errorf("round %d: successes = %d, envelopes = %d; want one each", round, successes, count)
		}
		if t.Failed() {
			return
		}
	}
}
