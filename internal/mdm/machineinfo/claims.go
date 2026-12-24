// Package machineinfo authenticates signed document claims only. It provides no
// actor, bearer, hardware, assignment, freshness or SCEP-key continuity authority.
package machineinfo

import "errors"

// Public refusals deliberately carry no customer or trust diagnostics. Callers
// may classify errors internally; HTTP mapping belongs to a future consumer.
var (
	ErrInvalidDocument  = errors.New("MachineInfo refused")
	ErrInvalidSignature = errors.New("MachineInfo refused")
	ErrUnsupported      = errors.New("MachineInfo refused")
	ErrUnavailable      = errors.New("MachineInfo verification unavailable")
)

const policyID = "brewmdm.ade.machineinfo.signed-claim-lineage.v1"
const assurance = "signed-document-claims-only"

type OSVersionApplicability string

const OSVersionApplicabilityUnknown OSVersionApplicability = "unknown"

// Metadata is a separately sourced observation, never identity or eligibility.
// Empty OSVersion means absent, not a synthesized version or an OS floor.
type Metadata struct {
	Product                string
	Version                string
	OSVersion              string
	OSVersionApplicability OSVersionApplicability
	Source                 string
}

// OptionalBool preserves absence independently of a signed false value.
type OptionalBool struct {
	Present bool
	Value   bool
}

// OptionalString preserves absence independently of a signed empty value.
type OptionalString struct {
	Present bool
	Value   string
}

// SetupObservations are signed-document observations only, not eligibility,
// freshness, identity or assignment authority. Caller-created values confer no
// authority; consumers must Recheck the original claims with the SAME verifier.
// They are deliberately separate from immutable Metadata provenance.
type SetupObservations struct {
	WatchPairingTokenPresent        bool
	WatchPairingTokenDigest         [32]byte
	CanRequestSoftwareUpdate        OptionalBool
	SoftwareUpdateDeviceID          OptionalString
	MandatorySoftwareUpdateRequired OptionalBool
	CanRequestPSSOConfig            OptionalBool
}

type Evidence struct {
	CMSDigest    [32]byte
	SignerDigest [32]byte
	AnchorDigest [32]byte
	PolicyID     string
	Assurance    string
}

// VerifiedClaims has no public constructor. Its zero value is invalid. Value
// copies retain the private issuing verifier, not a portable verification grant.
type VerifiedClaims struct{ proof *claimProof }
type claimProof struct {
	owner        *Verifier
	policy       string
	serial, udid string
	metadata     Metadata
	setup        SetupObservations
	evidence     Evidence
	chain        [][]byte
	legacy       bool // signed through the pinned Apple iPhone legacy chain
}

func (c VerifiedClaims) Serial() string {
	if c.proof == nil {
		return ""
	}
	return c.proof.serial
}
func (c VerifiedClaims) UDID() string {
	if c.proof == nil {
		return ""
	}
	return c.proof.udid
}
func (c VerifiedClaims) Metadata() Metadata {
	if c.proof == nil {
		return Metadata{}
	}
	return c.proof.metadata
}

// SetupObservations returns a value copy with no mutable aliases to proof.
func (c VerifiedClaims) SetupObservations() SetupObservations {
	if c.proof == nil {
		return SetupObservations{}
	}
	return c.proof.setup
}

func (c VerifiedClaims) Evidence() Evidence {
	if c.proof == nil {
		return Evidence{}
	}
	return c.proof.evidence
}
