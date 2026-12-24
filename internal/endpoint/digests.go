package endpoint

// These distinct types stop one kind of digest or key from being passed where
// another is expected.
type LocatorDigest []byte
type ClaimSecretDigest []byte
type IdempotencyDigest []byte
type RequestFingerprint []byte
type ChallengeDigest []byte
type BodyDigest []byte
type KeyFingerprint []byte
type PublicKey []byte
type SessionTokenDigest []byte
