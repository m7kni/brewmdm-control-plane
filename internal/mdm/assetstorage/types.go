// Package assetstorage defines which hosted files require credential custody.
package assetstorage

import "slices"

const (
	UserPassword = "com.apple.asset.credential.userpassword" // #nosec G101 -- Apple declaration type.
	SCEP         = "com.apple.asset.credential.scep"         // #nosec G101 -- Apple declaration type.
	Identity     = "com.apple.asset.credential.identity"     // #nosec G101 -- Apple declaration type.
	acme         = "com.apple.asset.credential.acme"         // #nosec G101 -- Apple declaration type.
	certificate  = "com.apple.asset.credential.certificate"  // #nosec G101 -- Apple declaration type.
)

var credentialTypes = [...]string{UserPassword, SCEP, Identity, acme, certificate}

// CredentialTypes returns the exact persisted declaration types the conversion seals.
func CredentialTypes() []string { return slices.Clone(credentialTypes[:]) }

// IsCredential reports whether an asset requires sealed custody and must omit
// plaintext size and digest from its declaration metadata.
func IsCredential(declarationType string) bool {
	return slices.Contains(credentialTypes[:], declarationType)
}
