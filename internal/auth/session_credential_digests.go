package auth

import "crypto/sha256"

// SessionCredentialDigests returns the stored digests of a paired browser
// session credential, in the domains every session writer uses. The FileVault
// reveal admission compares them in one plain read and never sees the stored
// row's secret material.
func SessionCredentialDigests(sessionToken, csrfToken []byte) ([sha256.Size]byte, [sha256.Size]byte) {
	return secretDigest("brewmdm.session-token/v1", sessionToken), secretDigest("brewmdm.session-csrf/v1", csrfToken)
}
