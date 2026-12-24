// Package escrowcustody holds the password format and device reads that the
// Recovery Lock and managed administrator custody packages share. Each of them
// keeps its own plaintext domain, authority checks and custody states.
package escrowcustody

import (
	"bytes"
	"context"
	"io"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// passwordAlphabet has 32 symbols, so each random byte maps to one symbol
// without bias (256 is a multiple of 32). It omits I, O, 0 and 1, which are
// easy to misread when an operator types the password.
const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// Generated passwords are five dash-separated groups of four symbols: 100
// random bits. This is the generator's own shape, not an Apple protocol bound.
const (
	passwordGroups    = 5
	passwordGroupSize = 4
	passwordLength    = passwordGroups*passwordGroupSize + passwordGroups - 1
)

// sealTimeout bounds each custody seal or open, inside or outside a
// transaction.
const sealTimeout = 10 * time.Second

// GeneratePassword returns a fresh password the caller must clear.
func GeneratePassword(random io.Reader) ([]byte, error) {
	raw := make([]byte, passwordGroups*passwordGroupSize)
	defer clear(raw)
	if _, err := io.ReadFull(random, raw); err != nil {
		return nil, err
	}
	password := make([]byte, 0, passwordLength)
	for i, b := range raw {
		if i > 0 && i%passwordGroupSize == 0 {
			password = append(password, '-')
		}
		password = append(password, passwordAlphabet[int(b)%len(passwordAlphabet)])
	}
	return password, nil
}

// ValidPassword admits exactly the generator's shape. A stored password that
// does not match is refused rather than delivered.
func ValidPassword(password []byte) bool {
	if len(password) != passwordLength {
		return false
	}
	for i, c := range password {
		if (i+1)%(passwordGroupSize+1) == 0 {
			if c != '-' {
				return false
			}
			continue
		}
		if bytes.IndexByte([]byte(passwordAlphabet), c) < 0 {
			return false
		}
	}
	return true
}

// PasswordKind is one escrowed password kind. Domain prefixes the sealed
// plaintext, so a ciphertext of one kind can never be opened as, or confused
// with, another kind sealed under the same endpoint-secret purpose. Invalid is
// returned when a password that is not valid is offered for sealing.
type PasswordKind struct {
	Domain  string
	Invalid error
}

// Seal seals one password under the custody record id, outside any
// transaction (the instance DEK read uses the pool).
func (k PasswordKind) Seal(ctx context.Context, custody mdmboundary.EscrowCustody, record uuid.UUID, password []byte) (mdmboundary.EscrowCiphertext, error) {
	if custody == nil || record == uuid.Nil || !ValidPassword(password) {
		return mdmboundary.EscrowCiphertext{}, k.Invalid
	}
	plaintext := append(append(make([]byte, 0, len(k.Domain)+len(password)), k.Domain...), password...)
	defer clear(plaintext)
	bounded, cancel := context.WithTimeout(ctx, sealTimeout)
	defer cancel()
	sealed, err := mdmboundary.SealEscrow(bounded, custody, record.String(), plaintext)
	if err != nil {
		return mdmboundary.EscrowCiphertext{}, err
	}
	if sealed.DEKGeneration != 1 || sealed.AADVersion != 1 {
		return mdmboundary.EscrowCiphertext{}, mdmboundary.ErrEscrowUnavailable
	}
	return sealed, nil
}

// Open authenticates the record id (AEAD) and the domain prefix and returns a
// password copy the caller must clear.
func (k PasswordKind) Open(ctx context.Context, custody mdmboundary.EscrowCustody, record uuid.UUID, sealed mdmboundary.EscrowCiphertext) ([]byte, error) {
	bounded, cancel := context.WithTimeout(ctx, sealTimeout)
	defer cancel()
	plaintext, err := mdmboundary.OpenEscrow(bounded, custody, record.String(), sealed)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)
	password, ok := bytes.CutPrefix(plaintext, []byte(k.Domain))
	if !ok || !ValidPassword(password) {
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	return bytes.Clone(password), nil
}
