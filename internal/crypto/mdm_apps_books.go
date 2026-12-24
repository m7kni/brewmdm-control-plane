package crypto

import (
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
)

// Dedicated wrappers accept only the bound read from the Apps and Books limits
// registry by custody. They neither initialize missing custody nor expose a DEK
// or caller-selected purpose. Calls must run outside domain database locks.
func (m *InstanceDEKManager) SealMDMAppsBooksToken(ctx context.Context, id string, p []byte, maximum int) ([]byte, error) {
	return m.sealAppsBooks(ctx, id, p, maximum, MDMAppsBooksTokenCiphertextV1)
}
func (m *InstanceDEKManager) OpenMDMAppsBooksToken(ctx context.Context, id string, p []byte, maximum int) ([]byte, error) {
	return m.openAppsBooks(ctx, id, p, maximum, MDMAppsBooksTokenCiphertextV1)
}
func (m *InstanceDEKManager) SealMDMAppsBooksWebhook(ctx context.Context, id string, p []byte, maximum int) ([]byte, error) {
	return m.sealAppsBooks(ctx, id, p, maximum, MDMAppsBooksWebhookCiphertextV1)
}
func (m *InstanceDEKManager) OpenMDMAppsBooksWebhook(ctx context.Context, id string, p []byte, maximum int) ([]byte, error) {
	return m.openAppsBooks(ctx, id, p, maximum, MDMAppsBooksWebhookCiphertextV1)
}

type sealedAppsBooks struct {
	DEKGeneration     DEKGeneration
	AADVersion        uint16
	Nonce, Ciphertext []byte
}

// Bound transport before JSON/base64 allocation. Base64 expansion and framing
// are encoding costs, not independent protocol bounds. Reject unrepresentable
// sizes before adding the authentication tag or computing encoded lengths.
func appsBooksTransportMaximum(maximum int) (int, bool) {
	const frame = len(`{"DEKGeneration":1,"AADVersion":1,"Nonce":"","Ciphertext":""}`)
	if maximum <= 0 || maximum > (math.MaxInt-frame)/4-tagBytes-2-nonceBytes {
		return 0, false
	}
	return frame + base64.StdEncoding.EncodedLen(nonceBytes) + base64.StdEncoding.EncodedLen(maximum+tagBytes), true
}

func (m *InstanceDEKManager) appsBooksGCM(ctx context.Context, id string, purpose AADPurpose) (cipher.AEAD, []byte, error) {
	if m == nil || m.store == nil || m.custody == nil || m.random == nil || (purpose != MDMAppsBooksTokenCiphertextV1 && purpose != MDMAppsBooksWebhookCiphertextV1) {
		return nil, nil, ErrEnvelopeUnavailable
	}
	record, err := ParseRecordIdentity(id)
	if err != nil {
		return nil, nil, ErrEnvelopeUnavailable
	}
	aad, err := BuildAAD(m.instance, record, InitialDEKGeneration, purpose)
	if err != nil {
		return nil, nil, ErrEnvelopeUnavailable
	}
	// openCurrent deliberately initializes on a missing row for legacy callers.
	// Apps custody must authenticate an existing envelope without that side effect.
	stored, err := m.store.Read(ctx)
	if err != nil || stored.InstanceID != m.instanceID {
		return nil, nil, ErrEnvelopeUnavailable
	}
	key, err := RequireWrappingKey(m.custody, stored.Envelope.WrappingKeyVersion)
	if err != nil {
		return nil, nil, ErrEnvelopeUnavailable
	}
	defer clear(key.Material)
	dek, err := OpenDEK(key.Material, m.instance, m.record, stored.Envelope)
	if err != nil {
		return nil, nil, ErrEnvelopeUnavailable
	}
	defer clear(dek)
	gcm, err := mdmADECredentialGCM(dek)
	if err != nil {
		return nil, nil, ErrEnvelopeUnavailable
	}
	return gcm, aad, nil
}
func (m *InstanceDEKManager) sealAppsBooks(ctx context.Context, id string, raw []byte, maximum int, purpose AADPurpose) ([]byte, error) {
	if _, ok := appsBooksTransportMaximum(maximum); !ok || len(raw) == 0 || len(raw) > maximum {
		return nil, ErrEnvelopeUnavailable
	}
	gcm, aad, err := m.appsBooksGCM(ctx, id, purpose)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(m.random, nonce); err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	sealed := sealedAppsBooks{InitialDEKGeneration, 1, nonce, gcm.Seal(nil, nonce, raw, aad)}
	defer clear(sealed.Ciphertext)
	return json.Marshal(sealed)
}

// A flat closed frame: exact case-sensitive names, no duplicates, unknowns,
// absent fields, nested values, nulls, width coercion or trailing JSON. The
// typed decode enforces scalar widths; the key walk prevents JSON's last-key
// wins and case-insensitive struct-field matching.
func parseAppsBooksEnvelope(raw []byte) (sealedAppsBooks, error) {
	var sealed sealedAppsBooks
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return sealed, ErrEnvelopeUnavailable
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return sealed, ErrEnvelopeUnavailable
		}
		switch name {
		case "DEKGeneration", "AADVersion", "Nonce", "Ciphertext":
		default:
			return sealed, ErrEnvelopeUnavailable
		}
		seen[name] = true
		var value json.RawMessage
		if d.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return sealed, ErrEnvelopeUnavailable
		}
		// encoding/json accepts numeric arrays into []byte as well as base64
		// strings. Only the string representation belongs to this wire frame.
		if (name == "Nonce" || name == "Ciphertext") && (len(value) == 0 || value[0] != '"') {
			return sealed, ErrEnvelopeUnavailable
		}
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') || len(seen) != 4 {
		return sealed, ErrEnvelopeUnavailable
	}
	if _, err := d.Token(); err != io.EOF {
		return sealed, ErrEnvelopeUnavailable
	}
	if json.Unmarshal(raw, &sealed) != nil {
		return sealedAppsBooks{}, ErrEnvelopeUnavailable
	}
	return sealed, nil
}
func (m *InstanceDEKManager) openAppsBooks(ctx context.Context, id string, raw []byte, maximum int, purpose AADPurpose) ([]byte, error) {
	transport, ok := appsBooksTransportMaximum(maximum)
	if !ok || len(raw) == 0 || len(raw) > transport {
		return nil, ErrEnvelopeUnavailable
	}
	sealed, err := parseAppsBooksEnvelope(raw)
	if err != nil || sealed.DEKGeneration != InitialDEKGeneration || sealed.AADVersion != 1 || len(sealed.Nonce) != nonceBytes || len(sealed.Ciphertext) <= tagBytes || len(sealed.Ciphertext)-tagBytes > maximum {
		return nil, ErrEnvelopeUnavailable
	}
	defer clear(sealed.Ciphertext)
	gcm, aad, err := m.appsBooksGCM(ctx, id, purpose)
	if err != nil {
		return nil, ErrEnvelopeUnavailable
	}
	opened, err := gcm.Open(nil, sealed.Nonce, sealed.Ciphertext, aad)
	if err != nil || len(opened) == 0 || len(opened) > maximum {
		clear(opened)
		return nil, ErrEnvelopeUnavailable
	}
	return opened, nil
}
