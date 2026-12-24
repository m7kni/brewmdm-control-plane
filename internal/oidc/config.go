package oidc

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"math"
)

// connectionConfigDigest authenticates the complete immutable authority
// snapshot bound into an authorization attempt. Every frame is length-prefixed
// and ordered; changing any authority input yields a distinct digest.
func connectionConfigDigest(connection Connection) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	method, methodOK := connection.TokenEndpointAuthMethod.databaseValue()
	if connection.ConfigRevision < 1 || !methodOK ||
		!validIssuer(connection.Issuer) || !validClientIdentifier(connection.ClientID) ||
		!validClientSecretBinding(ClientSecretBinding{Reference: connection.ClientSecretReference, VersionLocator: connection.ClientSecretVersionLocator}) ||
		!exactHTTPSURL(connection.RedirectURI) || !exactHTTPSURL(connection.AuthorizationEndpoint) ||
		!exactHTTPSURL(connection.TokenEndpoint) || !exactHTTPSURL(connection.JWKSURI) ||
		!validDiscoveryProvenance(connection) {
		return zero, ErrConfiguration
	}
	var revision [8]byte
	binary.BigEndian.PutUint64(revision[:], uint64(connection.ConfigRevision)) // #nosec G115 -- positive int64 is exactly representable.
	jit := []byte{0}
	if connection.JITEnabled {
		jit[0] = 1
	}
	frames := [][]byte{
		[]byte("brewmdm.oidc-connection-config/v1"), revision[:],
		[]byte(connection.Issuer), []byte(connection.AuthorizationEndpoint),
		[]byte(connection.TokenEndpoint), []byte(connection.JWKSURI),
		[]byte(connection.DiscoveryDocumentURI), connection.DiscoveryDocumentDigest[:],
		[]byte(connection.ClientID), []byte(connection.RedirectURI), []byte(method),
		[]byte(connection.ClientSecretReference), []byte(connection.ClientSecretVersionLocator), jit,
	}
	digest := sha256.New()
	var length [4]byte
	for _, frame := range frames {
		if len(frame) > math.MaxUint32 {
			return zero, ErrConfiguration
		}
		binary.BigEndian.PutUint32(length[:], uint32(len(frame))) // #nosec G115 -- checked above.
		_, _ = digest.Write(length[:])
		_, _ = digest.Write(frame)
	}
	copy(zero[:], digest.Sum(nil))
	return zero, nil
}

func validPersistedConnectionConfig(connection Connection) bool {
	expected, err := connectionConfigDigest(connection)
	return err == nil && subtle.ConstantTimeCompare(expected[:], connection.ConfigDigest[:]) == 1
}
