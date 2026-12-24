package crypto_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
)

// The stored RTS domain has no inherited inbound-request byte ceiling. This
// size is specifically just beyond the erroneous copied request cap, not a new
// maximum or a production response budget.
func TestStaticMDMEscrowTxCipherLegacyRTSAdmission(t *testing.T) {
	t.Parallel()
	for _, direction := range []string{"legacy-to-static", "static-to-legacy"} {
		t.Run(direction, func(t *testing.T) {
			f := newCipherFixture(t, 1)
			payload := bytes.Repeat([]byte{0x73}, (1<<20)+1)
			defer clear(payload)
			record := uuid.NewHash(sha256.New(), uuid.NameSpaceURL, []byte("https://brewmdm.app/mdm/escrow/rts-wifi/123e4567-e89b-42d3-a456-426614174099"), 8).String()
			var sealed brewcrypto.SealedEndpointSecret
			var err error
			if direction == "legacy-to-static" {
				sealed, err = f.manager.SealEndpointSecret(f.ctx, record, payload)
				if err != nil {
					t.Fatal("legacy fixture seal failed", err)
				}
			}
			err = txentry.WithinEnvelopeResources(f.ctx, f.pool, f.instance, func(scope *txentry.EnvelopeScope) error {
				c, err := f.factory.Open(f.ctx, scope)
				if err != nil {
					return err
				}
				defer c.Close()
				if direction == "static-to-legacy" {
					sealed, err = c.SealMDMEscrow(f.ctx, scope, record, payload)
					if err != nil {
						return errors.New("static sealer narrowed legacy RTS byte admission")
					}
					return nil
				}
				plain, err := c.OpenMDMEscrow(f.ctx, scope, record, sealed)
				defer clear(plain)
				if err != nil || !bytes.Equal(plain, payload) {
					return errors.New("static opener narrowed legacy RTS byte admission")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if direction == "static-to-legacy" {
				plain, err := f.manager.OpenEndpointSecret(f.ctx, record, sealed)
				defer clear(plain)
				if err != nil || !bytes.Equal(plain, payload) {
					t.Fatal("legacy opener rejected static RTS ciphertext", err)
				}
			}
			if f.pool.Stat().CanceledAcquireCount() != 0 || f.pool.Stat().AcquiredConns() != 0 {
				t.Fatal("RTS primitive acquired/retained another connection")
			}
		})
	}
}

func TestStaticMDMEscrowTxCipher(t *testing.T) {
	t.Parallel()
	tc := staticCipherCase{
		name: "escrow",
		seal: func(c *brewcrypto.TxCipher) adeSeal {
			return func(ctx context.Context, s *txentry.EnvelopeScope, id string, p []byte) (brewcrypto.SealedMDMADEToken, error) {
				v, e := c.SealMDMEscrow(ctx, s, id, p)
				return brewcrypto.SealedMDMADEToken(v), e
			}
		},
		open: func(c *brewcrypto.TxCipher) adeOpen {
			return func(ctx context.Context, s *txentry.EnvelopeScope, id string, v brewcrypto.SealedMDMADEToken) ([]byte, error) {
				return c.OpenMDMEscrow(ctx, s, id, brewcrypto.SealedEndpointSecret(v))
			}
		},
		legacySeal: func(m *brewcrypto.InstanceDEKManager, ctx context.Context, id string, p []byte) (brewcrypto.SealedMDMADEToken, error) {
			v, e := m.SealEndpointSecret(ctx, id, p)
			return brewcrypto.SealedMDMADEToken(v), e
		},
		legacyOpen: func(m *brewcrypto.InstanceDEKManager, ctx context.Context, id string, v brewcrypto.SealedMDMADEToken) ([]byte, error) {
			return m.OpenEndpointSecret(ctx, id, brewcrypto.SealedEndpointSecret(v))
		},
		// No generic escrow byte ceiling: preserve the legacy codec's domain.
	}
	// These are the production record transcripts, not an enrolment UUID.
	for _, kind := range []string{"unlock", "bootstrap", "rts-wifi"} {
		t.Run(kind, func(t *testing.T) {
			selector := "synthetic-device-channel"
			if kind == "rts-wifi" {
				selector = "123e4567-e89b-42d3-a456-426614174099"
			}
			record := uuid.NewHash(sha256.New(), uuid.NameSpaceURL, []byte("https://brewmdm.app/mdm/escrow/"+kind+"/"+selector), 8)
			exerciseStaticCipher(t, tc, record.String())
		})
	}
}
