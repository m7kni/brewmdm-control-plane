package benchmark

// Disposition is one rule's classification in a published revision. It is a
// property of the revision, never of an observed device.
type Disposition string

const (
	// Enforceable: an existing validated typed setting covers the
	// requirement and an exact existing posture rule observes its effect.
	Enforceable Disposition = "enforceable"
	// CheckOnly: the exact posture rule exists, but the reviewed mapping
	// allows no equivalent setting through existing authority.
	CheckOnly Disposition = "check-only"
	// Unsupported: neither a complete enforceable mapping nor an exact
	// posture check is available. It stays visible as a coverage gap.
	Unsupported Disposition = "unsupported"
)

// Reason is the fixed reason code of a disposition.
type Reason string

const (
	ReasonValidatedSettingAndEvidence Reason = "validated-setting-and-evidence"
	ReasonNoSupportedSetting          Reason = "no-supported-setting"
	ReasonNoEquivalentEvidence        Reason = "no-equivalent-evidence"
)

const (
	// ScopeSubset is an explicitly named selection of the baseline's rules,
	// declared as a subset.
	ScopeSubset = "subset"
	// ScopeProfile is the whole baseline profile, named by the baseline ID.
	ScopeProfile = "profile"
)

// Scope declares which of the baseline's rules a revision covers.
type Scope struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Target is the supported macOS target a configuration intent is validated
// for: OS and minimum version, channel, enrolment, scope and supervision.
type Target struct {
	OS         string `json:"os"`
	OSVersion  string `json:"osVersion"`
	Channel    string `json:"channel"`
	Enrollment string `json:"enrollment"`
	Scope      string `json:"scope"`
	Supervised bool   `json:"supervised"`
}

// Setting is one key of a configuration intent with its closed typed value.
// Only boolean keys exist in this revision line.
type Setting struct {
	Path    string `json:"path"`
	Boolean *bool  `json:"boolean"`
}

// Configuration is a typed configuration intent: a generated family, the
// canonical Apple schema selector, the wire payload type, key paths with
// typed values and the target. It is an intent only; delivery, assignment
// and authority stay with the existing configuration paths.
type Configuration struct {
	Family      string    `json:"family"`
	Schema      string    `json:"schema"`
	PayloadType string    `json:"payloadType"`
	Keys        []Setting `json:"keys"`
	Target      Target    `json:"target"`
}

// PostureBinding is the exact identity of an existing posture rule: policy,
// policy version, rule and the fact it judges. A verdict is joined on all of
// them, never on a label or a similar fact.
type PostureBinding struct {
	PolicyID      string `json:"policyId"`
	PolicyVersion int    `json:"policyVersion"`
	RuleID        string `json:"ruleId"`
	Fact          string `json:"fact"`
}

// ReviewedRule is BrewMDM's reviewed mapping for one upstream rule: the
// source path and blob it was reviewed against, whether the review confirmed
// an upstream check locator, and the disposition with its outputs. Missing
// names, for an unsupported rule, the fact or predicate BrewMDM lacks.
type ReviewedRule struct {
	ID            string
	Path          string
	Blob          string
	Check         bool
	Disposition   Disposition
	Configuration *Configuration
	Posture       *PostureBinding
	Missing       string
}

// Review is one independently reviewed release: its declared scope, the
// Apple schema revision its intents were validated against, every reviewed
// rule, and the revision identity the reviewers accepted. Import refuses a
// candidate whose canonical bytes do not hash to Revision.
type Review struct {
	Scope         Scope
	AppleRevision string
	Rules         []ReviewedRule
	Revision      string
}
