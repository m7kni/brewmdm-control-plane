package crypto_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

func TestTxCipherOIDCDisplaySingleConnection(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 1)
	otherPool, err := pgxpool.NewWithConfig(f.ctx, f.pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer otherPool.Close()
	binding := brewcrypto.OIDCDisplayContext{UserID: uuid.NewString(), IdentityID: cipherRecord, ConnectionID: uuid.NewString(), Issuer: "https://issuer.example.test/", Subject: "Exact-Subject"}
	plain := []byte(`{"name":"Display only","email":"unconfirmed@example.test"}`)
	var retained *brewcrypto.TxCipher
	var oldScope *txentry.EnvelopeScope
	var sealed brewcrypto.SealedOIDCDisplay
	originalEmail := brewcrypto.SealedEmailIdentity{Nonce: bytes.Clone(f.sealed.Nonce), Ciphertext: bytes.Clone(f.sealed.Ciphertext), Tag: bytes.Clone(f.sealed.Tag)}
	err = txentry.WithinAccountPrefixResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
		c, err := f.factory.Open(f.ctx, s)
		if err != nil {
			return err
		}
		retained, oldScope = c, s
		sealed, err = c.SealOIDCDisplay(f.ctx, s, binding, plain)
		if err != nil {
			return err
		}
		opened, err := c.OpenOIDCDisplay(f.ctx, s, binding, sealed)
		defer clear(opened)
		if err != nil || !bytes.Equal(opened, plain) {
			return errors.New("OIDC round trip failed")
		}
		for name, change := range map[string]func(*brewcrypto.OIDCDisplayContext){
			"user":          func(b *brewcrypto.OIDCDisplayContext) { b.UserID = uuid.NewString() },
			"identity":      func(b *brewcrypto.OIDCDisplayContext) { b.IdentityID = uuid.NewString() },
			"connection":    func(b *brewcrypto.OIDCDisplayContext) { b.ConnectionID = uuid.NewString() },
			"issuer-exact":  func(b *brewcrypto.OIDCDisplayContext) { b.Issuer = "https://issuer.example.test" },
			"subject-exact": func(b *brewcrypto.OIDCDisplayContext) { b.Subject = "exact-subject" },
			"framing":       func(b *brewcrypto.OIDCDisplayContext) { b.Issuer += b.Subject[:1]; b.Subject = b.Subject[1:] },
		} {
			wrong := binding
			change(&wrong)
			p, openErr := c.OpenOIDCDisplay(f.ctx, s, wrong, sealed)
			clear(p)
			if openErr == nil {
				t.Errorf("accepted wrong OIDC %s context", name)
			}
		}
		for _, invalid := range []brewcrypto.OIDCDisplayContext{
			{},
			{UserID: binding.UserID, IdentityID: binding.IdentityID, ConnectionID: "invalid", Issuer: binding.Issuer, Subject: binding.Subject},
			{UserID: binding.UserID, IdentityID: binding.IdentityID, ConnectionID: binding.ConnectionID, Issuer: binding.Issuer, Subject: ""},
		} {
			if _, e := c.SealOIDCDisplay(f.ctx, s, invalid, plain); e == nil {
				t.Error("sealed invalid OIDC context")
			}
			if _, e := c.OpenOIDCDisplay(f.ctx, s, invalid, sealed); e == nil {
				t.Error("opened invalid OIDC context")
			}
		}
		if _, e := c.SealOIDCDisplay(f.ctx, s, binding, nil); e == nil {
			t.Error("sealed empty snapshot")
		}
		for name, corrupt := range map[string]func(*brewcrypto.SealedOIDCDisplay){
			"nonce":         func(b *brewcrypto.SealedOIDCDisplay) { b.Nonce = bytes.Clone(b.Nonce); b.Nonce[0] ^= 1 },
			"ciphertext":    func(b *brewcrypto.SealedOIDCDisplay) { b.Ciphertext = bytes.Clone(b.Ciphertext); b.Ciphertext[0] ^= 1 },
			"tag":           func(b *brewcrypto.SealedOIDCDisplay) { b.Tag = bytes.Clone(b.Tag); b.Tag[0] ^= 1 },
			"email-purpose": func(b *brewcrypto.SealedOIDCDisplay) { *b = brewcrypto.SealedOIDCDisplay(f.sealed) },
		} {
			bad := sealed
			corrupt(&bad)
			p, openErr := c.OpenOIDCDisplay(f.ctx, s, binding, bad)
			clear(p)
			if openErr == nil {
				t.Errorf("accepted %s substitution", name)
			}
		}
		if p, e := c.OpenEmailIdentity(f.ctx, s, binding.IdentityID, brewcrypto.SealedEmailIdentity(sealed)); e == nil {
			clear(p)
			t.Error("email opener accepted OIDC purpose")
		}
		copiedScope := *s
		copiedCipher := *c
		canceled, cancel := context.WithCancel(f.ctx)
		cancel()
		for name, attempt := range map[string]func() error{
			"copied-scope":     func() error { _, e := c.OpenOIDCDisplay(f.ctx, &copiedScope, binding, sealed); return e },
			"copied-cipher":    func() error { _, e := copiedCipher.OpenOIDCDisplay(f.ctx, s, binding, sealed); return e },
			"canceled-context": func() error { _, e := c.OpenOIDCDisplay(canceled, s, binding, sealed); return e },
		} {
			if attempt() == nil {
				t.Errorf("accepted %s", name)
			}
		}
		foreign, _ := brewcrypto.NewTxCipherFactory(uuid.NewString(), f.keys)
		if other, e := foreign.Open(f.ctx, s); e == nil {
			other.Close()
			t.Error("accepted foreign instance envelope")
		}
		// Two simultaneously live resources rule out an expired-scope-only proxy.
		if e := txentry.WithinEnvelopeResources(f.ctx, otherPool, f.instance, func(otherScope *txentry.EnvelopeScope) error {
			if _, e := c.OpenOIDCDisplay(f.ctx, otherScope, binding, sealed); e == nil {
				t.Error("opened with different live resource")
			}
			if _, e := c.SealOIDCDisplay(f.ctx, otherScope, binding, plain); e == nil {
				t.Error("sealed with different live resource")
			}
			return nil
		}); e != nil {
			return e
		}
		// Email prepared by the existing manager still opens and indexes byte-for-byte.
		if err = f.open(s); err != nil {
			return err
		}
		if !bytes.Equal(f.sealed.Nonce, originalEmail.Nonce) || !bytes.Equal(f.sealed.Ciphertext, originalEmail.Ciphertext) || !bytes.Equal(f.sealed.Tag, originalEmail.Tag) {
			t.Error("email bytes mutated")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = retained.OpenOIDCDisplay(f.ctx, oldScope, binding, sealed); err == nil {
		t.Error("accepted expired envelope")
	}
	err = txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
		if _, e := retained.OpenOIDCDisplay(f.ctx, s, binding, sealed); e == nil {
			t.Error("accepted different envelope resource")
		}
		if _, e := retained.SealOIDCDisplay(f.ctx, s, binding, plain); e == nil {
			t.Error("sealed with different envelope resource")
		}
		c, e := f.factory.Open(f.ctx, s)
		if e != nil {
			return e
		}
		c.Close()
		if _, e = c.OpenOIDCDisplay(f.ctx, s, binding, sealed); e == nil {
			t.Error("accepted closed handle")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.pool.Stat().CanceledAcquireCount() != 0 || f.pool.Stat().AcquiredConns() != 0 {
		t.Fatal("OIDC operations reentered or retained the pool")
	}
	// Start resets the test database, so cross-instance replay follows completion
	// of the original resources. The independent instance shares keys and DEK.
	foreignFixture := newCipherFixture(t, 1)
	if f.instance == foreignFixture.instance {
		t.Fatal("instance control is not independent")
	}
	if err = txentry.WithinEnvelopeResources(foreignFixture.ctx, foreignFixture.pool, foreignFixture.instance, func(s *txentry.EnvelopeScope) error {
		c, e := foreignFixture.factory.Open(foreignFixture.ctx, s)
		if e != nil {
			return e
		}
		defer c.Close()
		if _, e = c.OpenOIDCDisplay(foreignFixture.ctx, s, binding, sealed); e == nil {
			t.Error("replayed OIDC ciphertext across instances sharing a DEK")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
