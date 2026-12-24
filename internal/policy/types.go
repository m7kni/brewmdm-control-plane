package policy

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	effectivePolicySchemaID              = "urn:brewmdm:protocol:effective-policy:v2"
	effectivePolicyPayloadSchema         = "brewmdm.effective-policy/v2"
	effectivePolicySchemaIDV3            = "urn:brewmdm:protocol:effective-policy:v3"
	effectivePolicyPayloadSchemaV3       = "brewmdm.effective-policy/v3"
	versionLockAssignmentSchemaID        = "urn:brewmdm:protocol:version-lock-assignment:v1"
	effectivePolicySchemaIDV4            = protocol.EffectivePolicySchemaIDV4
	effectivePolicyPayloadSchemaV4       = "brewmdm.effective-policy/v4"
	policyBootstrapSchemaID              = "urn:brewmdm:protocol:policy-trust-bootstrap:v2"
	policyProtocolVersion          uint8 = 2
)

var (
	ErrActivationForbidden = errors.New("policy activation is forbidden")
	ErrActivationConflict  = errors.New("policy activation conflicts")
	ErrActivationInvalid   = errors.New("policy activation input is invalid")
	ErrPolicyUnauthorized  = errors.New("policy device authority is unavailable")
	ErrPolicyNotFound      = errors.New("effective policy is not available")
	ErrPolicyUnavailable   = errors.New("policy service is unavailable")
)

type SelectorKind string

const (
	SelectorDevice SelectorKind = "device"
	SelectorGroup  SelectorKind = "group"
)

type Selector struct {
	Kind          SelectorKind
	DeviceID      string
	GroupID       string
	GroupRevision uint64
	GroupPriority int
}

type SelectorConflictError struct {
	DeviceID        string
	FirstGroupID    string
	FirstGroupName  string
	SecondGroupID   string
	SecondGroupName string
}

func (e *SelectorConflictError) Error() string {
	return "equal-priority Brewfile groups " + e.FirstGroupName + " (" + e.FirstGroupID + ") and " + e.SecondGroupName + " (" + e.SecondGroupID + ") both match device " + e.DeviceID
}

func (e *SelectorConflictError) Is(target error) bool { return target == ErrActivationConflict }

type AuthoringInput struct {
	payload   protocol.EffectivePolicyPayloadV2
	canonical []byte
	// nil retains fleet terms still admitted by a partial publication.
	tapTrustTerms []protocol.TapTrustPairV1
	// ceilings is nil when this authoring says nothing about version ceilings:
	// publication then keeps the current fleet set, so no other policy edit can
	// lift a hold. A non-nil set, empty included, replaces it.
	ceilings            *[]protocol.VersionCeilingV1
	upgradeSafetyIntent *UpgradeSafetyIntent
	upgradeSafetyOnly   bool
}

// WithVersionCeilings returns the input carrying exactly this ceiling set. A
// version the package version order cannot compare is refused here, before
// anything is signed.
func (input AuthoringInput) WithVersionCeilings(values []protocol.VersionCeilingV1) (AuthoringInput, error) {
	if len(input.canonical) == 0 {
		return AuthoringInput{}, ErrActivationInvalid
	}
	normalized, err := versionceiling.Normalize(values)
	if err != nil {
		return AuthoringInput{}, ErrActivationInvalid
	}
	if _, err := canonicalPolicyPayloadV4(input.payload, normalized, nil); err != nil {
		return AuthoringInput{}, ErrActivationInvalid
	}
	input.payload = copyPolicyPayload(input.payload)
	input.canonical = append([]byte(nil), input.canonical...)
	input.ceilings = &normalized
	return input, nil
}

func copyVersionCeilings(values *[]protocol.VersionCeilingV1) *[]protocol.VersionCeilingV1 {
	if values == nil {
		return nil
	}
	result := append([]protocol.VersionCeilingV1{}, *values...)
	return &result
}

func NewAuthoringInput(formulae, casks protocol.EffectivePolicySectionV2) (AuthoringInput, error) {
	return NewAuthoringInputWithTermsAndAdministratorContact(formulae, casks, nil, nil, nil, nil)
}

// NewAuthoringInputWithTerms extends the existing signed baseline authoring
// path with the additive effective-policy v2 term families. Nil means absent;
// a non-nil empty slice deliberately preserves the protocol's explicit empty
// (unrestricted/no-prohibition) representation.
func NewAuthoringInputWithTerms(formulae, casks protocol.EffectivePolicySectionV2, forbiddenLicences *[]string, forbiddenPackages *[]protocol.EffectivePolicyBundleV2PackageReference, allowedTaps *[]string) (AuthoringInput, error) {
	return NewAuthoringInputWithTermsAndAdministratorContact(formulae, casks, forbiddenLicences, forbiddenPackages, allowedTaps, nil)
}

// NewAuthoringInputWithTermsAndAdministratorContact constructs the complete
// signed baseline payload. A nil administrator contact is absent.
func NewAuthoringInputWithTermsAndAdministratorContact(formulae, casks protocol.EffectivePolicySectionV2, forbiddenLicences *[]string, forbiddenPackages *[]protocol.EffectivePolicyBundleV2PackageReference, allowedTaps *[]string, administratorContact *protocol.EffectivePolicyBundleV2AdministratorContact) (AuthoringInput, error) {
	return NewAuthoringInputWithUpgradeSafety(formulae, casks, forbiddenLicences, forbiddenPackages, allowedTaps, administratorContact, nil)
}

// NewAuthoringInputWithUpgradeSafety constructs a baseline with an already
// projected wire member. Browser authoring uses NewUpgradeSafetyAuthoring so
// requirement IDs and absolute deadlines are assigned per device instead.
func NewAuthoringInputWithUpgradeSafety(formulae, casks protocol.EffectivePolicySectionV2, forbiddenLicences *[]string, forbiddenPackages *[]protocol.EffectivePolicyBundleV2PackageReference, allowedTaps *[]string, administratorContact *protocol.EffectivePolicyBundleV2AdministratorContact, upgradeSafety *protocol.EffectivePolicyBundleV2UpgradeSafety) (AuthoringInput, error) {
	payload := protocol.EffectivePolicyPayloadV2{
		SchemaRevision:       effectivePolicyPayloadSchema,
		Formulae:             copyPolicySection(formulae),
		Casks:                copyPolicySection(casks),
		ForbiddenLicences:    copyOptionalStrings(forbiddenLicences),
		ForbiddenPackages:    copyOptionalPackageReferences(forbiddenPackages),
		AllowedTaps:          copyOptionalStrings(allowedTaps),
		AdministratorContact: copyAdministratorContact(administratorContact),
		UpgradeSafety:        copyUpgradeSafety(upgradeSafety),
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		return AuthoringInput{}, ErrActivationInvalid
	}
	// Keep the names Homebrew reports, so that the console shows what is signed.
	// Rules that contradict each other under one name are refused here.
	payload, renamed := policyname.Shorten(payload)
	if renamed {
		if canonical, err = protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
			return AuthoringInput{}, ErrActivationInvalid
		}
	}
	return AuthoringInput{payload: payload, canonical: append([]byte(nil), canonical...)}, nil
}

type ActivationRequest struct {
	ownerUserID uuid.UUID
	sessionID   uuid.UUID
	// agent is set instead of sessionID for an admitted agent grant.
	agent              *auth.Session
	expectedRevision   uint64
	idempotencyDigest  endpoint.IdempotencyDigest
	requestFingerprint endpoint.RequestFingerprint
	input              AuthoringInput
	// policyID is set only when publishing a server-owned catalogue proposal.
	policyID uuid.UUID
}

type ScopedActivationRequest struct {
	activation ActivationRequest
	selector   Selector
}

func NewScopedActivationRequest(activation ActivationRequest, selector Selector) (ScopedActivationRequest, error) {
	if activation.input.upgradeSafetyOnly {
		return ScopedActivationRequest{}, ErrActivationInvalid
	}
	switch selector.Kind {
	case SelectorDevice:
		id, err := parseCanonicalUUID(selector.DeviceID)
		if err != nil || selector.GroupID != "" || selector.GroupRevision != 0 || selector.GroupPriority != 0 {
			return ScopedActivationRequest{}, ErrActivationInvalid
		}
		selector.DeviceID = id.String()
	case SelectorGroup:
		id, err := parseCanonicalUUID(selector.GroupID)
		if err != nil || selector.DeviceID != "" || selector.GroupRevision == 0 || selector.GroupRevision > uint64(^uint64(0)>>1) {
			return ScopedActivationRequest{}, ErrActivationInvalid
		}
		selector.GroupID = id.String()
	default:
		return ScopedActivationRequest{}, ErrActivationInvalid
	}
	return ScopedActivationRequest{activation: activation, selector: selector}, nil
}

func NewActivationRequest(ownerUserID, sessionID string, expectedRevision uint64, idempotencyDigest endpoint.IdempotencyDigest, requestFingerprint endpoint.RequestFingerprint, input AuthoringInput) (ActivationRequest, error) {
	owner, err := parseCanonicalUUID(ownerUserID)
	if err != nil {
		return ActivationRequest{}, ErrActivationForbidden
	}
	session, err := parseCanonicalUUID(sessionID)
	if err != nil {
		return ActivationRequest{}, ErrActivationForbidden
	}
	return newActivationRequest(owner, session, nil, expectedRevision, idempotencyDigest, requestFingerprint, input)
}

// NewAgentActivationRequest is NewActivationRequest for an admitted agent
// grant: it has no browser session. The activation transaction rechecks the
// exact admitted use and its issuing Owner (see lockAgentOwnerAuthority).
func NewAgentActivationRequest(actor auth.Session, expectedRevision uint64, idempotencyDigest endpoint.IdempotencyDigest, requestFingerprint endpoint.RequestFingerprint, input AuthoringInput) (ActivationRequest, error) {
	if actor.AgentGrant == nil || actor.ID != "" || actor.Scope != "" {
		return ActivationRequest{}, ErrActivationForbidden
	}
	owner, err := parseCanonicalUUID(actor.UserID)
	if err != nil {
		return ActivationRequest{}, ErrActivationForbidden
	}
	grant := *actor.AgentGrant
	actor.AgentGrant = &grant
	return newActivationRequest(owner, uuid.Nil, &actor, expectedRevision, idempotencyDigest, requestFingerprint, input)
}

// authenticated reports whether the request names a browser session or an agent grant.
func (request ActivationRequest) authenticated() bool {
	return request.ownerUserID != uuid.Nil && (request.sessionID != uuid.Nil) != (request.agent != nil)
}

func newActivationRequest(owner, session uuid.UUID, agent *auth.Session, expectedRevision uint64, idempotencyDigest endpoint.IdempotencyDigest, requestFingerprint endpoint.RequestFingerprint, input AuthoringInput) (ActivationRequest, error) {
	if len(idempotencyDigest) != sha256.Size || len(requestFingerprint) != sha256.Size {
		return ActivationRequest{}, ErrActivationInvalid
	}
	if input.upgradeSafetyOnly {
		if agent != nil || session == uuid.Nil || input.upgradeSafetyIntent == nil {
			return ActivationRequest{}, ErrActivationForbidden
		}
	} else {
		canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(input.payload)
		if err != nil || !bytes.Equal(canonical, input.canonical) {
			return ActivationRequest{}, ErrActivationInvalid
		}
	}
	return ActivationRequest{
		ownerUserID: owner, sessionID: session, agent: agent, expectedRevision: expectedRevision,
		idempotencyDigest:  append(endpoint.IdempotencyDigest(nil), idempotencyDigest...),
		requestFingerprint: append(endpoint.RequestFingerprint(nil), requestFingerprint...),
		input: AuthoringInput{
			payload: copyPolicyPayload(input.payload), canonical: append([]byte(nil), input.canonical...), ceilings: copyVersionCeilings(input.ceilings),
			tapTrustTerms:       slices.Clone(input.tapTrustTerms),
			upgradeSafetyIntent: input.upgradeSafetyIntent, upgradeSafetyOnly: input.upgradeSafetyOnly,
		},
	}, nil
}

type ActivationStatus string

const (
	ActivationStatusActivated ActivationStatus = "activated"
	ActivationStatusReplayed  ActivationStatus = "replayed"
)

type ActivationReceipt struct {
	Status                 ActivationStatus
	PolicyID               string
	Revision               uint64
	ActivatedAt            time.Time
	ActivatedByOwnerUserID string
}

func copyPolicyPayload(value protocol.EffectivePolicyPayloadV2) protocol.EffectivePolicyPayloadV2 {
	return protocol.EffectivePolicyPayloadV2{
		SchemaRevision:       value.SchemaRevision,
		Formulae:             copyPolicySection(value.Formulae),
		Casks:                copyPolicySection(value.Casks),
		ForbiddenLicences:    copyOptionalStrings(value.ForbiddenLicences),
		ForbiddenPackages:    copyOptionalPackageReferences(value.ForbiddenPackages),
		AllowedTaps:          copyOptionalStrings(value.AllowedTaps),
		AdministratorContact: copyAdministratorContact(value.AdministratorContact),
		UpgradeSafety:        copyUpgradeSafety(value.UpgradeSafety),
	}
}

func copyUpgradeSafety(value *protocol.EffectivePolicyBundleV2UpgradeSafety) *protocol.EffectivePolicyBundleV2UpgradeSafety {
	if value == nil {
		return nil
	}
	result := &protocol.EffectivePolicyBundleV2UpgradeSafety{
		QuietHours: value.QuietHours,
		Packages:   make([]protocol.EffectivePolicyBundleV2UpgradeSafetyPackage, len(value.Packages)),
	}
	for index, entry := range value.Packages {
		result.Packages[index] = protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{
			Package:              entry.Package,
			TargetVersion:        entry.TargetVersion,
			UpgradeRequirementID: entry.UpgradeRequirementID,
			BlockingBehavior:     entry.BlockingBehavior,
			BlockingProcesses:    append([]protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess(nil), entry.BlockingProcesses...),
		}
		if entry.DeadlineAt != nil {
			deadline := *entry.DeadlineAt
			result.Packages[index].DeadlineAt = &deadline
		}
	}
	return result
}

func copyAdministratorContact(value *protocol.EffectivePolicyBundleV2AdministratorContact) *protocol.EffectivePolicyBundleV2AdministratorContact {
	if value == nil {
		return nil
	}
	return &protocol.EffectivePolicyBundleV2AdministratorContact{Email: value.Email}
}

func copyOptionalStrings(value *[]string) *[]string {
	if value == nil {
		return nil
	}
	result := append([]string(nil), (*value)...)
	return &result
}

func copyOptionalPackageReferences(value *[]protocol.EffectivePolicyBundleV2PackageReference) *[]protocol.EffectivePolicyBundleV2PackageReference {
	if value == nil {
		return nil
	}
	result := append([]protocol.EffectivePolicyBundleV2PackageReference(nil), (*value)...)
	return &result
}

func copyPolicySection(value protocol.EffectivePolicySectionV2) protocol.EffectivePolicySectionV2 {
	return protocol.EffectivePolicySectionV2{
		Admission: value.Admission,
		Allowed:   append([]string(nil), value.Allowed...), Required: append([]string(nil), value.Required...),
		Prohibited: append([]string(nil), value.Prohibited...),
	}
}

func parseCanonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, errors.New("identity is invalid"))
}
