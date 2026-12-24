//go:build !brewmdm_ade_fixture

package machineinfo

// fixtureAnchor is false in every build without the brewmdm_ade_fixture tag,
// which is every production build: PolicyID then reports a policy only for
// Apple's pinned anchor. fixture_verifier.go is the tagged counterpart.
func fixtureAnchor([32]byte) bool { return false }
