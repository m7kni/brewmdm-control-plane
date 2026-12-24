package crypto_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

type adeSeal func(context.Context, *txentry.EnvelopeScope, string, []byte) (brewcrypto.SealedMDMADEToken, error)
type adeOpen func(context.Context, *txentry.EnvelopeScope, string, brewcrypto.SealedMDMADEToken) ([]byte, error)
type staticCipherCase struct {
	name       string
	seal       func(*brewcrypto.TxCipher) adeSeal
	open       func(*brewcrypto.TxCipher) adeOpen
	legacySeal func(*brewcrypto.InstanceDEKManager, context.Context, string, []byte) (brewcrypto.SealedMDMADEToken, error)
	legacyOpen func(*brewcrypto.InstanceDEKManager, context.Context, string, brewcrypto.SealedMDMADEToken) ([]byte, error)
	bound      int // Positive only for the existing ADE payload ceiling.
}

func staticSealRefused(sealed brewcrypto.SealedMDMADEToken, err error) bool {
	return err != nil && sealed.DEKGeneration == 0 && sealed.AADVersion == 0 && len(sealed.Nonce) == 0 && len(sealed.Ciphertext) == 0 && len(sealed.Tag) == 0
}

func staticOpenRefused(plain []byte, err error) bool {
	defer clear(plain)
	return err != nil && plain == nil
}

func adeCipherCases() []staticCipherCase {
	return []staticCipherCase{
		{"token", func(c *brewcrypto.TxCipher) adeSeal { return c.SealMDMADEToken }, func(c *brewcrypto.TxCipher) adeOpen { return c.OpenMDMADEToken }, (*brewcrypto.InstanceDEKManager).SealMDMADEToken, (*brewcrypto.InstanceDEKManager).OpenMDMADEToken, 65536},
		{"key", func(c *brewcrypto.TxCipher) adeSeal { return c.SealADEOnboardingKey }, func(c *brewcrypto.TxCipher) adeOpen { return c.OpenADEOnboardingKey }, (*brewcrypto.InstanceDEKManager).SealADEOnboardingKey, (*brewcrypto.InstanceDEKManager).OpenADEOnboardingKey, 65536},
		{"state", func(c *brewcrypto.TxCipher) adeSeal { return c.SealADEOnboardingState }, func(c *brewcrypto.TxCipher) adeOpen { return c.OpenADEOnboardingState }, (*brewcrypto.InstanceDEKManager).SealADEOnboardingState, (*brewcrypto.InstanceDEKManager).OpenADEOnboardingState, 65536},
		{"candidate", func(c *brewcrypto.TxCipher) adeSeal { return c.SealADEOnboardingCandidate }, func(c *brewcrypto.TxCipher) adeOpen { return c.OpenADEOnboardingCandidate }, (*brewcrypto.InstanceDEKManager).SealADEOnboardingCandidate, (*brewcrypto.InstanceDEKManager).OpenADEOnboardingCandidate, 65536},
	}
}

func TestStaticADETxCipher(t *testing.T) {
	t.Parallel()
	for _, tc := range adeCipherCases() {
		t.Run(tc.name, func(t *testing.T) { exerciseStaticCipher(t, tc, cipherRecord) })
	}
}

// This crosses the real resource entry with MaxConns=1. Legacy manager crypto
// runs only before/after the held-resource closure, never under its locks.
func exerciseStaticCipher(t *testing.T, tc staticCipherCase, record string) {
	t.Helper()
	f := newCipherFixture(t, 1)
	raw := []byte("synthetic custody payload")
	legacy, err := tc.legacySeal(f.manager, f.ctx, record, raw)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := f.manager.SealEmailIdentity(f.ctx, record, raw)
	if err != nil {
		t.Fatal(err)
	}
	var sealed brewcrypto.SealedMDMADEToken
	var retained *brewcrypto.TxCipher
	var oldScope *txentry.EnvelopeScope
	err = txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
		c, err := f.factory.Open(f.ctx, s)
		if err != nil {
			return err
		}
		defer c.Close()
		// Keep a distinct unclosed handle to distinguish scope expiry from Close.
		retained, err = f.factory.Open(f.ctx, s)
		if err != nil {
			return err
		}
		t.Cleanup(retained.Close)
		oldScope = s
		acquires := f.pool.Stat().AcquireCount()
		plain, err := tc.open(c)(f.ctx, s, record, legacy)
		if err != nil || !bytes.Equal(plain, raw) {
			clear(plain)
			return errors.New("manager-to-static crypto failed")
		}
		clear(plain)
		sealed, err = tc.seal(c)(f.ctx, s, record, raw)
		if err != nil {
			return err
		}
		plain, err = tc.open(c)(f.ctx, s, record, sealed)
		if err != nil || !bytes.Equal(plain, raw) {
			clear(plain)
			return errors.New("static round trip failed")
		}
		clear(plain)
		if sealed.DEKGeneration != 1 || sealed.AADVersion != 1 {
			return errors.New("ciphertext format changed")
		}
		if tc.bound > 0 {
			atLimit := bytes.Repeat([]byte{0x61}, tc.bound)
			limitSealed, err := tc.seal(c)(f.ctx, s, record, atLimit)
			if err != nil {
				return err
			}
			limitPlain, err := tc.open(c)(f.ctx, s, record, limitSealed)
			if err != nil || !bytes.Equal(limitPlain, atLimit) {
				clear(limitPlain)
				return errors.New("exact existing ADE bound refused")
			}
			clear(limitPlain)
		}
		// Returned snapshots must not alias the held envelope.
		snapshot, err := s.Snapshot(f.ctx, f.instance)
		if err != nil {
			return err
		}
		snapshot.Tag[0] ^= 1
		if _, err = tc.seal(c)(f.ctx, s, record, raw); err != nil {
			return errors.New("snapshot copy changed envelope")
		}
		copyScope := *s
		copyCipher := *c
		var zero brewcrypto.TxCipher
		for _, h := range []struct {
			c *brewcrypto.TxCipher
			s *txentry.EnvelopeScope
		}{
			{nil, s}, {&zero, s}, {&copyCipher, s}, {c, nil}, {c, &copyScope}, {c, &txentry.EnvelopeScope{}},
		} {
			if !staticSealRefused(tc.seal(h.c)(f.ctx, h.s, record, raw)) {
				return errors.New("invalid owner/scope seal did not refuse with empty output")
			}
			if !staticOpenRefused(tc.open(h.c)(f.ctx, h.s, record, legacy)) {
				return errors.New("invalid owner/scope open did not refuse with nil output")
			}
		}
		copyCipher.Close()
		if _, err = tc.seal(c)(f.ctx, s, record, raw); err != nil {
			return errors.New("copy close invalidated owner")
		}
		other, _ := brewcrypto.NewTxCipherFactory(uuid.NewString(), f.keys)
		if _, err = other.Open(f.ctx, s); err == nil {
			return errors.New("wrong instance accepted")
		}
		badKeys, _ := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x52}, brewcrypto.KeyBytes)})
		missing, _ := brewcrypto.NewTxCipherFactory(f.instance, badKeys)
		if _, err = missing.Open(f.ctx, s); err == nil {
			return errors.New("missing exact key version accepted")
		}
		wrongKeys, _ := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x52}, brewcrypto.KeyBytes)})
		wrong, _ := brewcrypto.NewTxCipherFactory(f.instance, wrongKeys)
		if _, err = wrong.Open(f.ctx, s); err == nil {
			return errors.New("wrong key material accepted")
		}
		independent := independentStaticCiphertext(t, f.dek, f.instance, record, tc.name, raw)
		plain, err = tc.open(c)(f.ctx, s, record, independent)
		if err != nil || !bytes.Equal(plain, raw) {
			clear(plain)
			return errors.New("independent format vector failed")
		}
		clear(plain)
		foreignInstance := independentStaticCiphertext(t, f.dek, uuid.NewString(), record, tc.name, raw)
		candidates := []brewcrypto.SealedMDMADEToken{legacy, {Nonce: foreign.Nonce, Ciphertext: foreign.Ciphertext, Tag: foreign.Tag, DEKGeneration: 1, AADVersion: 1}, {}, foreignInstance}
		bad := legacy
		bad.Tag = bytes.Clone(bad.Tag)
		bad.Tag[0] ^= 1
		candidates = append(candidates, bad)
		bad = legacy
		bad.DEKGeneration = 2
		candidates = append(candidates, bad)
		bad = legacy
		bad.AADVersion = 2
		candidates = append(candidates, bad)
		bad = legacy
		bad.Nonce = nil
		candidates = append(candidates, bad)
		if tc.bound > 0 {
			bad = legacy
			bad.Ciphertext = make([]byte, tc.bound+1)
			candidates = append(candidates, bad)
		}
		for i, candidate := range candidates {
			id := record
			if i == 0 {
				id = uuid.NewString()
			}
			if !staticOpenRefused(tc.open(c)(f.ctx, s, id, candidate)) {
				return errors.New("wrong record/domain/material/version/bound did not refuse with nil output")
			}
		}
		invalidPayloads := [][]byte{nil, {}}
		if tc.bound > 0 {
			invalidPayloads = append(invalidPayloads, make([]byte, tc.bound+1))
		}
		for _, p := range invalidPayloads {
			if !staticSealRefused(tc.seal(c)(f.ctx, s, record, p)) {
				return errors.New("empty or oversized ADE payload did not refuse with empty output")
			}
		}
		if !staticSealRefused(tc.seal(c)(f.ctx, s, "not-a-record", raw)) {
			return errors.New("malformed record seal did not refuse with empty output")
		}
		if !staticOpenRefused(tc.open(c)(f.ctx, s, "not-a-record", legacy)) {
			return errors.New("malformed record open did not refuse with nil output")
		}
		canceled, stop := context.WithCancel(f.ctx)
		stop()
		for _, invalidCtx := range []context.Context{canceled, nil} {
			if !staticSealRefused(tc.seal(c)(invalidCtx, s, record, raw)) {
				return errors.New("canceled/nil context seal did not refuse with empty output")
			}
			if !staticOpenRefused(tc.open(c)(invalidCtx, s, record, legacy)) {
				return errors.New("canceled/nil context open did not refuse with nil output")
			}
		}
		c.Close()
		if !staticSealRefused(tc.seal(c)(f.ctx, s, record, raw)) {
			return errors.New("closed cipher seal did not refuse with empty output")
		}
		if !staticOpenRefused(tc.open(c)(f.ctx, s, record, legacy)) {
			return errors.New("closed cipher open did not refuse with nil output")
		}
		if f.pool.Stat().AcquireCount() != acquires {
			return errors.New("crypto acquired another pool connection")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := tc.legacyOpen(f.manager, f.ctx, record, sealed)
	if err != nil || !bytes.Equal(plain, raw) {
		clear(plain)
		t.Fatal("static-to-manager crypto failed", err)
	}
	clear(plain)
	defer retained.Close()
	if !staticSealRefused(tc.seal(retained)(f.ctx, oldScope, record, raw)) {
		t.Fatal("closed scope seal did not refuse with empty output")
	}
	if !staticOpenRefused(tc.open(retained)(f.ctx, oldScope, record, legacy)) {
		t.Fatal("closed scope open did not refuse with nil output")
	}
	err = txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
		if !staticSealRefused(tc.seal(retained)(f.ctx, s, record, raw)) {
			return errors.New("transplanted seal did not refuse with empty output")
		}
		if !staticOpenRefused(tc.open(retained)(f.ctx, s, record, legacy)) {
			return errors.New("transplanted open did not refuse with nil output")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.pool.Stat().CanceledAcquireCount() != 0 || f.pool.Stat().AcquiredConns() != 0 {
		t.Fatal("static cipher acquired/retained an extra connection")
	}
	// A changed stored envelope must be authenticated again, not cached by factory.
	if _, err = f.pool.Exec(f.ctx, "UPDATE instance_dek_envelopes SET tag=decode(repeat('00',16),'hex')"); err != nil {
		t.Fatal(err)
	}
	err = txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
		c, e := f.factory.Open(f.ctx, s)
		if c != nil {
			c.Close()
		}
		return e
	})
	if err == nil {
		t.Fatal("changed corrupt envelope accepted")
	}
}

// Independently assemble the literal AAD transcript and AES-GCM codec. This
// deliberately does not use production BuildAAD, purpose lookup or UUID parsers.
// Each frame has a big-endian uint32 byte length; generation1 is four bytes.
func independentStaticCiphertext(t *testing.T, dek []byte, instanceID, recordID, name string, raw []byte) brewcrypto.SealedMDMADEToken {
	t.Helper()
	// These are public domain-separation labels, independently pinned here.
	var purpose string
	switch name {
	case "token":
		purpose = "brewmdm.mdm-ade-token-ciphertext/v1"
	case "key":
		purpose = "brewmdm.mdm-ade-onboarding-key-ciphertext/v1"
	case "state":
		purpose = "brewmdm.mdm-ade-onboarding-state-ciphertext/v1"
	case "candidate":
		purpose = "brewmdm.mdm-ade-onboarding-candidate-ciphertext/v1"
	case "escrow":
		purpose = "brewmdm.endpoint-secret-ciphertext/v1"
	default:
		t.Fatal("unknown test domain")
	}
	instance, err := uuid.Parse(instanceID)
	if err != nil {
		t.Fatal(err)
	}
	record, err := uuid.Parse(recordID)
	if err != nil {
		t.Fatal(err)
	}
	var aad []byte
	for _, frame := range [][]byte{[]byte("brewmdm.ciphertext-aad/v1"), instance[:], record[:], {0, 0, 0, 1}, []byte(purpose)} {
		n := len(frame)
		if n > math.MaxUint32 {
			panic("fixture frame exceeds uint32 AAD representation")
		}
		aad = binary.BigEndian.AppendUint32(aad, uint32(n))
		aad = append(aad, frame...)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x31}, gcm.NonceSize())
	combined := gcm.Seal(nil, nonce, raw, aad)
	defer clear(combined)
	n := len(combined) - gcm.Overhead()
	return brewcrypto.SealedMDMADEToken{DEKGeneration: 1, AADVersion: 1, Nonce: nonce, Ciphertext: bytes.Clone(combined[:n]), Tag: bytes.Clone(combined[n:])}
}

func TestStaticADETxCipherPurposeIsolation(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 1)
	cases := adeCipherCases()
	err := txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(s *txentry.EnvelopeScope) error {
		c, err := f.factory.Open(f.ctx, s)
		if err != nil {
			return err
		}
		defer c.Close()
		for i, producer := range cases {
			sealed, err := producer.seal(c)(f.ctx, s, cipherRecord, []byte("synthetic"))
			if err != nil {
				return err
			}
			for j, consumer := range cases {
				if i == j {
					continue
				}
				if !staticOpenRefused(consumer.open(c)(f.ctx, s, cipherRecord, sealed)) {
					return errors.New("ADE purposes interchanged or error output not nil")
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
