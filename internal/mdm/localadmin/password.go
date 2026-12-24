package localadmin

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha512"
	"errors"
	"io"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/escrowcustody"
	"github.com/micromdm/plist"
)

// The salted SHA-512 PBKDF2 hash Apple's AccountConfiguration and
// SetAutoAdminPassword take: a 32-byte salt (as the schema documents), a
// 128-byte derived key (the macOS ShadowHashData entropy length, as in the
// schema's own example) and an iteration count inside the range the schema
// gives when none is calibrated (20,000 to 40,000).
const (
	hashSaltBytes    = 32
	hashEntropyBytes = 128
	hashIterations   = 40000
)

var errPasswordInvalid = errors.New("managed administrator password is invalid")

// passwordKind keeps managed administrator ciphertexts apart from every other
// escrow kind. Stored rows depend on the domain, so it must not change.
var passwordKind = escrowcustody.PasswordKind{Domain: "brewmdm.mdm-ade-local-admin-password/v1:", Invalid: errPasswordInvalid}

// generatePassword returns a fresh password the caller must clear.
func generatePassword(random io.Reader) ([]byte, error) {
	return escrowcustody.GeneratePassword(random)
}

func validPassword(password []byte) bool { return escrowcustody.ValidPassword(password) }

func sealPassword(ctx context.Context, custody mdmboundary.EscrowCustody, record uuid.UUID, password []byte) (mdmboundary.EscrowCiphertext, error) {
	return passwordKind.Seal(ctx, custody, record, password)
}

// openPassword returns a password copy the caller must clear.
func openPassword(ctx context.Context, custody mdmboundary.EscrowCustody, record uuid.UUID, sealed mdmboundary.EscrowCiphertext) ([]byte, error) {
	return passwordKind.Open(ctx, custody, record, sealed)
}

// shadowHash is the outer dictionary Apple's passwordHash data encodes.
type shadowHash struct {
	PBKDF2 shadowHashPBKDF2 `plist:"SALTED-SHA512-PBKDF2"`
}

type shadowHashPBKDF2 struct {
	Entropy    []byte `plist:"entropy"`
	Salt       []byte `plist:"salt"`
	Iterations int    `plist:"iterations"`
}

// passwordHash derives the salted SHA-512 PBKDF2 dictionary for one password
// under a fresh salt and returns it as property-list data. The result is
// credential material: it is built only at delivery and never stored.
func passwordHash(random io.Reader, password []byte) ([]byte, error) {
	if !validPassword(password) {
		return nil, errPasswordInvalid
	}
	salt := make([]byte, hashSaltBytes)
	if _, err := io.ReadFull(random, salt); err != nil {
		return nil, err
	}
	entropy, err := pbkdf2.Key(sha512.New, string(password), salt, hashIterations, hashEntropyBytes)
	if err != nil {
		return nil, err
	}
	defer clear(entropy)
	return plist.Marshal(shadowHash{PBKDF2: shadowHashPBKDF2{Entropy: entropy, Salt: salt, Iterations: hashIterations}})
}
