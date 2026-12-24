package onboarding

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"github.com/google/uuid"
	"testing"
	"time"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

type importEnvelope struct {
	PushCredentialEnvelope
	seals  int
	failAt int
}

func (e *importEnvelope) SealMDMPushCredential(ctx context.Context, id string, raw []byte) (brewcrypto.SealedMDMPushCredential, error) {
	e.seals++
	if e.seals == e.failAt {
		return brewcrypto.SealedMDMPushCredential{}, errors.New("scripted seal failure")
	}
	return e.PushCredentialEnvelope.SealMDMPushCredential(ctx, id, raw)
}

func TestPostgresImportExistingIdentity(t *testing.T) {
	h := startPushCustodySchema(t)
	e := &importEnvelope{PushCredentialEnvelope: pushCustodyEnvelope(t.Context(), t, h)}
	c, err := NewPostgresCustody(h.ApplicationPool(), e)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(der)
	topic := "com.apple.mgmt.import-test"
	cert, _ := pushCertificateForPublicKey(t, &key.PublicKey, topic, time.Now().UTC().Truncate(time.Second))

	for _, hint := range []string{"", "   ", " test account", "test account "} {
		if err := c.ImportExisting(t.Context(), der, cert, topic, hint); err == nil || e.seals != 0 {
			t.Fatal("noncanonical account hint reached custody")
		}
	}
	// A failed second seal cannot leave a stranded key or active coordinate.
	e.failAt = 2
	if err := c.ImportExisting(t.Context(), der, cert, topic, "test account"); err == nil {
		t.Fatal("seal failure accepted")
	}
	var count int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_push_custody)+(SELECT count(*) FROM mdm_instance_credentials)`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial import rows=%d error=%v", count, err)
	}
	e.failAt = 0
	if err := c.ImportExisting(t.Context(), der, cert, topic, "test account"); err != nil {
		t.Fatal(err)
	}
	loaded, err := c.Load(t.Context())
	if err != nil || loaded.Certificate == nil || !bytes.Equal(loaded.Certificate.Certificate[0], cert) {
		t.Fatalf("imported runtime load error=%v", err)
	}
	if !publicKeysEqual(loaded.Certificate.PrivateKey.(*rsa.PrivateKey).Public(), key.Public()) {
		t.Fatal("import replaced private identity")
	}
	var ciphertext []byte
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT key_ciphertext FROM mdm_push_custody`).Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ciphertext, der) {
		t.Fatal("plaintext persisted")
	}
	seals := e.seals
	if err := c.ImportExisting(t.Context(), der, cert, topic, "test account"); err != nil || e.seals != seals {
		t.Fatalf("replay changed custody error=%v", err)
	}
	other, _ := pushCertificateForPublicKey(t, &key.PublicKey, topic, time.Now().UTC().Add(time.Minute).Truncate(time.Second))
	for _, input := range []struct {
		cert        []byte
		topic, hint string
	}{
		{cert, topic + "-wrong", "test account"},
		{other, topic, "test account"},
		{cert, topic, "different account"},
	} {
		if err := c.ImportExisting(t.Context(), der, input.cert, input.topic, input.hint); err == nil || e.seals != seals {
			t.Fatal("conflicting identity touched custody")
		}
	}
	if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE mdm_push_custody SET key_tag=set_byte(key_tag,0,(get_byte(key_tag,0)+1)%256)`); err != nil {
		t.Fatal(err)
	}
	if err := c.ImportExisting(t.Context(), der, cert, topic, "test account"); err == nil {
		t.Fatal("replay trusted metadata over corrupted custody")
	}
}

func TestPostgresImportSerializesWithPendingCeremony(t *testing.T) {
	h := startPushCustodySchema(t)
	e := &importEnvelope{PushCredentialEnvelope: pushCustodyEnvelope(t.Context(), t, h)}
	c, err := NewPostgresCustody(h.ApplicationPool(), e)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(der)
	topic := "com.apple.mgmt.pending-import"
	cert, _ := pushCertificateForPublicKey(t, &key.PublicKey, topic, time.Now().UTC().Truncate(time.Second))
	tx, err := h.ApplicationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	repository, err := NewPostgresRepository(tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.Lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.ImportExisting(ctx, der, cert, topic, "test account") }()
	// Observe PostgreSQL lock contention, not just an elapsed-time assertion.
	for {
		var waiting bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("import bypassed ceremony lock: %v", err)
		case <-ctx.Done():
			t.Fatal("import never waited for ceremony lock")
		case <-time.After(5 * time.Millisecond):
		}
	}
	id := uuid.New()
	csr := []byte("public test CSR")
	if _, err := repository.Start(t.Context(), Pending{ID: id, Key: coordinate(id, keyCustodyVersion), CSRDER: csr, CSRDigest: sha256.Sum256(csr), CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrConflict) {
		t.Fatalf("pending ceremony import=%v", err)
	}
	if e.seals != 0 {
		t.Fatal("pending ceremony touched custody")
	}
}

func TestPostgresCustodySharesCeremonyTransaction(t *testing.T) {
	h := startPushCustodySchema(t)
	c, err := NewPostgresCustody(h.ApplicationPool(), pushCustodyEnvelope(t.Context(), t, h))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	bound, err := c.WithTransaction(tx)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	coord, err := bound.GenerateAndStore(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	public, err := bound.PublicKey(t.Context(), coord)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := pushCertificateForPublicKey(t, public, "com.apple.mgmt.transaction", time.Now().UTC().Truncate(time.Second))
	if _, err := bound.StoreCertificate(t.Context(), id, coord, cert); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_push_custody`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rolled-back ceremony retained custody rows=%d error=%v", count, err)
	}
}
