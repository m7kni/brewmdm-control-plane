package crypto_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func appsMaximum(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile("../mdm/appsbooks/apps-books-limits.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var b struct{ CustodyPlaintextBytes int }
	if json.Unmarshal(raw, &b) != nil || b.CustodyPlaintextBytes <= 0 {
		t.Fatal("missing plaintext bound")
	}
	return b.CustodyPlaintextBytes
}

func TestAppsBooksEnvelopeStrictBoundary(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 2)
	maximum := appsMaximum(t)
	raw := []byte("synthetic-apps-token")
	sealed, err := f.manager.SealMDMAppsBooksToken(f.ctx, cipherRecord, raw, maximum)
	if err != nil {
		t.Fatal(err)
	}
	var frame map[string]json.RawMessage
	if json.Unmarshal(sealed, &frame) != nil {
		t.Fatal("frame")
	}
	numericFrame := func(field string) []byte {
		var material []byte
		if json.Unmarshal(frame[field], &material) != nil {
			t.Fatal("material")
		}
		numbers := make([]int, len(material))
		for i, v := range material {
			numbers[i] = int(v)
		}
		replacement, _ := json.Marshal(numbers)
		changed := make(map[string]json.RawMessage, len(frame))
		for k, v := range frame {
			changed[k] = v
		}
		changed[field] = replacement
		raw, e := json.Marshal(changed)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	// Every mutation still carries the authentic ciphertext. A permissive parser
	// therefore authenticates it unless the framing contract itself is enforced.
	for name, changed := range map[string][]byte{
		"nonce-array":      numericFrame("Nonce"),
		"cipher-array":     numericFrame("Ciphertext"),
		"duplicate":        []byte(strings.Replace(string(sealed), `"AADVersion":1`, `"AADVersion":1,"AADVersion":1`, 1)),
		"unknown":          append([]byte(`{"unexpected":1,`), sealed[1:]...),
		"case-alias":       []byte(strings.Replace(string(sealed), `"AADVersion"`, `"aadversion"`, 1)),
		"trailing":         append(append([]byte(nil), sealed...), []byte(` {}`)...),
		"generation-width": []byte(strings.Replace(string(sealed), `"DEKGeneration":1`, `"DEKGeneration":4294967297`, 1)),
		"aad-width":        []byte(strings.Replace(string(sealed), `"AADVersion":1`, `"AADVersion":65537`, 1)),
		"huge-transport":   append(bytes.Repeat([]byte(" "), maximum*2), sealed...),
		"corrupt":          bytes.Replace(sealed, []byte(`"Ciphertext":"`), []byte(`"Ciphertext":"!`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			p, err := f.manager.OpenMDMAppsBooksToken(f.ctx, cipherRecord, changed, maximum)
			defer clear(p)
			if err == nil || len(p) != 0 {
				t.Fatal("ambiguous or corrupt envelope accepted")
			}
		})
	}
	for _, limit := range []int{0, -1, math.MaxInt, len(raw) - 1} {
		p, err := f.manager.OpenMDMAppsBooksToken(f.ctx, cipherRecord, sealed, limit)
		clear(p)
		if err == nil {
			t.Errorf("invalid maximum %d accepted", limit)
		}
	}
	for _, manager := range []*brewcrypto.InstanceDEKManager{nil, {}} {
		if p, err := manager.SealMDMAppsBooksToken(f.ctx, cipherRecord, raw, maximum); err == nil || len(p) != 0 {
			t.Fatal("missing manager sealed")
		}
		if p, err := manager.OpenMDMAppsBooksToken(f.ctx, cipherRecord, sealed, maximum); err == nil || len(p) != 0 {
			t.Fatal("missing manager opened")
		}
	}
}

func TestAppsBooksRequiresExistingEnvelope(t *testing.T) {
	t.Parallel()
	h := startCryptoSchema(t)
	ctx := context.Background()
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	key := brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x33}, brewcrypto.KeyBytes)}
	keys, err := brewcrypto.NewStaticKeyCustody(key)
	if err != nil {
		t.Fatal(err)
	}
	m, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := m.SealMDMAppsBooksToken(ctx, cipherRecord, []byte("fixture"), appsMaximum(t)); err == nil || len(p) != 0 {
		t.Error("Apps seal lazily created custody")
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM instance_dek_envelopes`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("Apps operation initialized envelope")
	}
}

func TestAppsBooksBindingsAndKeyRotation(t *testing.T) {
	t.Parallel()
	f := newCipherFixture(t, 2)
	maximum := appsMaximum(t)
	payload := bytes.Repeat([]byte{0x73}, maximum)
	defer clear(payload)
	sealed, err := f.manager.SealMDMAppsBooksToken(f.ctx, cipherRecord, payload, maximum)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := f.manager.OpenMDMAppsBooksToken(f.ctx, cipherRecord, sealed, maximum)
	if err != nil || !bytes.Equal(opened, payload) {
		t.Fatal("maximum-sized payload failed")
	}
	clear(opened)
	webhook, err := f.manager.SealMDMAppsBooksWebhook(f.ctx, cipherRecord, []byte("fixture-secret"), maximum)
	if err != nil {
		t.Fatal(err)
	}
	opened, err = f.manager.OpenMDMAppsBooksWebhook(f.ctx, cipherRecord, webhook, maximum)
	if err != nil || string(opened) != "fixture-secret" {
		t.Fatal("webhook roundtrip failed")
	}
	clear(opened)
	for name, open := range map[string]func() ([]byte, error){
		"purpose-token-to-webhook": func() ([]byte, error) { return f.manager.OpenMDMAppsBooksWebhook(f.ctx, cipherRecord, sealed, maximum) },
		"purpose-webhook-to-token": func() ([]byte, error) { return f.manager.OpenMDMAppsBooksToken(f.ctx, cipherRecord, webhook, maximum) },
		"record": func() ([]byte, error) {
			return f.manager.OpenMDMAppsBooksToken(f.ctx, "123e4567-e89b-42d3-a456-426614174089", sealed, maximum)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, e := open()
			defer clear(p)
			if e == nil || len(p) != 0 {
				t.Fatal("substitution accepted")
			}
		})
	}
	var frame map[string]json.RawMessage
	if json.Unmarshal(sealed, &frame) != nil {
		t.Fatal("frame")
	}
	var cipher []byte
	if json.Unmarshal(frame["Ciphertext"], &cipher) != nil {
		t.Fatal("ciphertext")
	}
	cipher[0] ^= 1
	frame["Ciphertext"], _ = json.Marshal(cipher)
	tampered, _ := json.Marshal(frame)
	opened, err = f.manager.OpenMDMAppsBooksToken(f.ctx, cipherRecord, tampered, maximum)
	clear(opened)
	if err == nil {
		t.Fatal("corruption accepted")
	}
	// A custody provider with no exact old version must fail without fallback.
	newer := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)}
	keys, err := brewcrypto.NewStaticKeyCustody(newer)
	if err != nil {
		t.Fatal(err)
	}
	m, err := brewcrypto.NewInstanceDEKManager(f.instance, brewcrypto.NewEnvelopeStore(f.pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opened, err = m.OpenMDMAppsBooksToken(f.ctx, cipherRecord, sealed, maximum)
	clear(opened)
	if err == nil {
		t.Fatal("missing key version accepted")
	}
	keys, err = brewcrypto.NewStaticKeyCustody(newer, f.key)
	if err != nil {
		t.Fatal(err)
	}
	m, err = brewcrypto.NewInstanceDEKManager(f.instance, brewcrypto.NewEnvelopeStore(f.pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Rewrap(f.ctx); err != nil {
		t.Fatal(err)
	}
	opened, err = m.OpenMDMAppsBooksToken(f.ctx, cipherRecord, sealed, maximum)
	if err != nil || !bytes.Equal(opened, payload) {
		t.Fatal("rewrap lost Apps ciphertext")
	}
	clear(opened)
	opened, err = f.manager.OpenMDMAppsBooksToken(f.ctx, cipherRecord, sealed, maximum)
	clear(opened)
	if err == nil {
		t.Fatal("retired key-only manager read rewrapped envelope")
	}
	other := newCipherFixture(t, 2) // Same constructed DEK, distinct persisted instance.
	opened, err = other.manager.OpenMDMAppsBooksToken(other.ctx, cipherRecord, sealed, maximum)
	clear(opened)
	if err == nil {
		t.Fatal("same-DEK cross-instance ciphertext accepted")
	}

}
