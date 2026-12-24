package machineinfo

import "encoding/hex"

// PolicyID reports immutable configuration metadata only. It does not establish
// usable trust, currentness, verified claims or claim ownership. In particular,
// equal metadata on a verifier copy does not make that copy the original owner.
func (v *Verifier) PolicyID() string {
	// fixtureAnchor is constant false outside a brewmdm_ade_fixture test build.
	if !v.ready() || (hex.EncodeToString(v.anchor[:]) != anchorPin && !fixtureAnchor(v.anchor)) {
		return ""
	}
	limits, err := loadLimits()
	if err != nil || v.limits != limits {
		return ""
	}
	return policyID
}
