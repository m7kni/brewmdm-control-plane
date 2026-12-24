package benchmark

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// Format is the canonical revision format.
const Format = "brewmdm.macos-security-benchmark.v1"

var (
	ruleIDPattern   = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	ruleDirPattern  = regexp.MustCompile(`^src/mscp/data/rules/[a-z][a-z0-9_]*/$`)
	blobPattern     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	versionPattern  = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	codePattern     = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	revisionPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Revision is one imported, immutable benchmark revision. Its identity is
// "sha256:" and the lowercase SHA-256 of its canonical bytes. Import makes one
// after every check; Stored reads one back from its canonical bytes, which the
// identity proves are the bytes an Import made.
type Revision struct {
	id        string
	canonical []byte
	document  canonicalDocument
	rules     []RevisionRule
}

// Baseline is the upstream profile a revision was selected from.
type Baseline = canonicalBaseline

// RevisionRule is one rule of a revision with its outputs: the typed
// configuration intent for an enforceable rule, the posture binding for an
// enforceable or check-only rule, neither for an unsupported one.
type RevisionRule struct {
	ID            string          `json:"id"`
	Path          string          `json:"path"`
	Blob          string          `json:"blob"`
	CheckID       *string         `json:"checkId"`
	Disposition   Disposition     `json:"disposition"`
	Reason        Reason          `json:"reason"`
	Configuration *Configuration  `json:"configuration"`
	Posture       *PostureBinding `json:"posture"`
	Missing       *string         `json:"missing"`
}

// ID is the revision identity.
func (revision Revision) ID() string { return revision.id }

// Canonical returns a copy of the canonical bytes the identity hashes.
func (revision Revision) Canonical() []byte { return bytes.Clone(revision.canonical) }

// Source is the pinned upstream release, licence and credits.
func (revision Revision) Source() Source { return revision.document.Source }

// Attribution is the credit, licence and no-endorsement statement every copy
// of the revision carries.
func (revision Revision) Attribution() string { return revision.document.Attribution }

// Baseline is the upstream profile the revision was selected from.
func (revision Revision) Baseline() Baseline { return revision.document.Baseline }

// Scope is which of the baseline's rules the revision covers.
func (revision Revision) Scope() Scope { return revision.document.Scope }

// Rules returns a copy of the revision's rules, sorted by source ID.
func (revision Revision) Rules() []RevisionRule {
	rules := make([]RevisionRule, len(revision.rules))
	for index, rule := range revision.rules {
		rules[index] = cloneRule(rule)
	}
	return rules
}

type canonicalBaseline struct {
	ID      string `json:"id"`
	OS      string `json:"os"`
	Version string `json:"version"`
}

// coverage says whether a Mac runs the macOS version a baseline was reviewed
// for.
type coverage int

const (
	coverageUnknown coverage = iota
	coverageOther
	coverageReviewed
)

// covers uses the fresh, authenticated OS version from the posture snapshot,
// never the inventory scalar. A baseline covers one major macOS version.
func (baseline canonicalBaseline) covers(device *posture.Device) coverage {
	switch {
	case device.Platform != "macos":
		return coverageOther
	case device.AuthenticatedOSVersion == nil || !versionPattern.MatchString(*device.AuthenticatedOSVersion):
		return coverageUnknown
	case majorVersion(*device.AuthenticatedOSVersion) != majorVersion(baseline.Version):
		return coverageOther
	}
	return coverageReviewed
}

func majorVersion(version string) string {
	major, _, _ := strings.Cut(version, ".")
	return major
}

type policyRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

type consumers struct {
	AppleDeviceManagementRevision string      `json:"appleDeviceManagementRevision"`
	PosturePolicies               []policyRef `json:"posturePolicies"`
}

// canonicalDocument fixes the field order of the canonical bytes.
type canonicalDocument struct {
	Format      string            `json:"format"`
	Source      Source            `json:"source"`
	Attribution string            `json:"attribution"`
	Baseline    canonicalBaseline `json:"baseline"`
	Scope       Scope             `json:"scope"`
	Consumers   consumers         `json:"consumers"`
	Rules       []RevisionRule    `json:"rules"`
}

// Import projects a candidate through BrewMDM's review into a revision. It
// refuses the whole candidate on any source, scope, membership, blob, check,
// mapping, consumer or identity difference: there is no partial success, no
// implicit addition, no downgrade to unsupported and no fallback.
func Import(candidate Candidate, review Review) (Revision, error) {
	if candidate.Format != CandidateFormat {
		return Revision{}, refuse(RefusedCandidateFormat)
	}
	baselineID := strings.TrimSuffix(path.Base(candidate.Source.Baseline.Path), ".yaml")
	source, pinned := PinnedSourceForBaseline(baselineID)
	if !pinned || candidate.Source != source {
		return Revision{}, refuse(RefusedSourceMismatch)
	}
	baseline := candidate.Baseline
	if baseline.ID != baselineID || baseline.OS != "macOS" || !versionPattern.MatchString(baseline.Version) {
		return Revision{}, refuse(RefusedBaselineMismatch)
	}
	switch {
	case review.Scope.Kind == ScopeSubset && codePattern.MatchString(review.Scope.Name):
	case review.Scope.Kind == ScopeProfile && review.Scope.Name == baseline.ID:
	default:
		return Revision{}, refuse(RefusedScopeUnsupported)
	}
	if !revisionPattern.MatchString(review.Revision) {
		return Revision{}, refuse(RefusedReviewInvalid)
	}
	if review.AppleRevision != schema.AppleDeviceManagementRevision {
		return Revision{}, refuse(RefusedConsumerDrift)
	}
	reviewed := map[string]ReviewedRule{}
	for _, rule := range review.Rules {
		if !ruleIDPattern.MatchString(rule.ID) || reviewed[rule.ID].ID != "" {
			return Revision{}, refuse(RefusedReviewInvalid)
		}
		reviewed[rule.ID] = rule
	}
	if len(reviewed) == 0 {
		return Revision{}, refuse(RefusedReviewInvalid)
	}

	// Membership: the baseline's in-scope IDs, the projected rule records and
	// the reviewed rules are one exact set.
	members := map[string]bool{}
	for index, id := range baseline.Rules {
		if !ruleIDPattern.MatchString(id) {
			return Revision{}, refuseRecord(RefusedRuleIdentifier, index)
		}
		if members[id] {
			return Revision{}, refuseRecord(RefusedRuleDuplicate, index)
		}
		members[id] = true
	}
	records := map[string]CandidateRule{}
	for index, record := range candidate.Rules {
		if !ruleIDPattern.MatchString(record.ID) {
			return Revision{}, refuseRecord(RefusedRuleIdentifier, index)
		}
		if _, seen := records[record.ID]; seen {
			return Revision{}, refuseRecord(RefusedRuleDuplicate, index)
		}
		if _, owned := reviewed[record.ID]; !owned {
			return Revision{}, refuseRecord(RefusedRuleUnowned, index)
		}
		if !members[record.ID] {
			return Revision{}, refuseRecord(RefusedMembershipMismatch, index)
		}
		records[record.ID] = record
	}
	for index, id := range baseline.Rules {
		if _, owned := reviewed[id]; !owned {
			return Revision{}, refuseRecord(RefusedRuleUnowned, index)
		}
	}

	ids := make([]string, 0, len(reviewed))
	for id := range reviewed {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	rules := make([]RevisionRule, 0, len(ids))
	policies := map[policyRef]bool{}
	for _, id := range ids {
		rule := reviewed[id]
		record, present := records[id]
		if !present || !members[id] {
			return Revision{}, refuseRule(RefusedRuleMissing, id)
		}
		if rule.Path != record.Path || !reviewedPath(rule) {
			return Revision{}, refuseRule(RefusedRuleMoved, id)
		}
		if !blobPattern.MatchString(rule.Blob) || rule.Blob != record.Blob {
			return Revision{}, refuseRule(RefusedRuleChanged, id)
		}
		var checkID *string
		switch {
		case rule.Check && record.CheckID != nil && *record.CheckID == id:
			checkID = &id
		case !rule.Check && record.CheckID == nil:
		default:
			return Revision{}, refuseRule(RefusedCheckMismatch, id)
		}
		outcome, err := classify(rule)
		if err != nil {
			return Revision{}, err
		}
		if outcome.Configuration != nil && majorVersion(outcome.Configuration.Target.OSVersion) != majorVersion(baseline.Version) {
			return Revision{}, refuseRule(RefusedConfiguration, id)
		}
		outcome.ID, outcome.Path, outcome.Blob, outcome.CheckID = id, rule.Path, rule.Blob, checkID
		if outcome.Posture != nil {
			policies[policyRef{ID: outcome.Posture.PolicyID, Version: outcome.Posture.PolicyVersion}] = true
		}
		rules = append(rules, outcome)
	}
	if err := refuseConflicts(rules); err != nil {
		return Revision{}, err
	}

	refs := make([]policyRef, 0, len(policies))
	for ref := range policies {
		refs = append(refs, ref)
	}
	slices.SortFunc(refs, func(a, b policyRef) int {
		if a.ID != b.ID {
			return strings.Compare(a.ID, b.ID)
		}
		return a.Version - b.Version
	})
	document := canonicalDocument{
		Format: Format, Source: source, Attribution: Attribution,
		Baseline:  canonicalBaseline{ID: baseline.ID, OS: baseline.OS, Version: baseline.Version},
		Scope:     review.Scope,
		Consumers: consumers{AppleDeviceManagementRevision: review.AppleRevision, PosturePolicies: refs},
		Rules:     rules,
	}
	canonical, err := encodeCanonical(document)
	if err != nil {
		return Revision{}, refuse(RefusedReviewInvalid)
	}
	digest := sha256.Sum256(canonical)
	id := "sha256:" + hex.EncodeToString(digest[:])
	if id != review.Revision {
		return Revision{}, refuse(RefusedRevisionMismatch)
	}
	return Revision{id: id, canonical: canonical, document: document, rules: rules}, nil
}

// reviewedPath holds the rule's top-level id to its file: a rule file is
// src/mscp/data/rules/<section>/<id>.yaml.
func reviewedPath(rule ReviewedRule) bool {
	directory, file := path.Split(rule.Path)
	return ruleDirPattern.MatchString(directory) && file == rule.ID+".yaml"
}

// classify applies the disposition cases in order and requires the reviewed
// disposition to be the one its validated outputs earn. A setting or check
// that is invalid or has drifted is a refusal, never a downgrade.
func classify(rule ReviewedRule) (RevisionRule, error) {
	var outcome RevisionRule
	if rule.Posture != nil {
		if err := validatePosture(*rule.Posture); err != nil {
			return RevisionRule{}, refuseRule(RefusedPostureBinding, rule.ID)
		}
		binding := *rule.Posture
		outcome.Posture = &binding
	}
	if rule.Configuration != nil {
		configuration, err := validateConfiguration(rule.ID, *rule.Configuration)
		if err != nil {
			return RevisionRule{}, refuseRule(RefusedConfiguration, rule.ID)
		}
		outcome.Configuration = &configuration
	}
	switch {
	case outcome.Configuration != nil && outcome.Posture != nil:
		outcome.Disposition, outcome.Reason = Enforceable, ReasonValidatedSettingAndEvidence
	case outcome.Posture != nil:
		outcome.Disposition, outcome.Reason = CheckOnly, ReasonNoSupportedSetting
	case outcome.Configuration != nil:
		// A setting by itself is not a complete enforceable mapping, and it
		// is never quietly dropped to make the rule unsupported.
		return RevisionRule{}, refuseRule(RefusedSettingOnly, rule.ID)
	default:
		outcome.Disposition, outcome.Reason = Unsupported, ReasonNoEquivalentEvidence
	}
	if rule.Disposition != outcome.Disposition {
		return RevisionRule{}, refuseRule(RefusedDisposition, rule.ID)
	}
	switch {
	case outcome.Disposition == Unsupported && codePattern.MatchString(rule.Missing):
		missing := rule.Missing
		outcome.Missing = &missing
	case outcome.Disposition != Unsupported && rule.Missing == "":
	default:
		return RevisionRule{}, refuseRule(RefusedDisposition, rule.ID)
	}
	return outcome, nil
}

// refuseConflicts refuses two intents that set the same key of the same
// payload on overlapping targets to different values, instead of choosing a
// winning rule. A minimum-version target overlaps every other target on the
// same channel and scope.
func refuseConflicts(rules []RevisionRule) error {
	type slot struct{ family, schema, payload, key, channel, scope string }
	values := map[slot]bool{}
	for _, rule := range rules {
		if rule.Configuration == nil {
			continue
		}
		configuration := rule.Configuration
		for _, setting := range configuration.Keys {
			key := slot{configuration.Family, configuration.Schema, configuration.PayloadType, setting.Path, configuration.Target.Channel, configuration.Target.Scope}
			if previous, seen := values[key]; seen && previous != *setting.Boolean {
				return refuseRule(RefusedConfigConflict, rule.ID)
			}
			values[key] = *setting.Boolean
		}
	}
	return nil
}

// encodeCanonical writes compact UTF-8 JSON in the document's fixed field
// order, without HTML escaping and without a trailing newline.
func encodeCanonical(document canonicalDocument) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func cloneRule(rule RevisionRule) RevisionRule {
	if rule.CheckID != nil {
		value := *rule.CheckID
		rule.CheckID = &value
	}
	if rule.Missing != nil {
		value := *rule.Missing
		rule.Missing = &value
	}
	if rule.Posture != nil {
		value := *rule.Posture
		rule.Posture = &value
	}
	if rule.Configuration != nil {
		value := *rule.Configuration
		value.Keys = make([]Setting, len(rule.Configuration.Keys))
		for index, setting := range rule.Configuration.Keys {
			flag := *setting.Boolean
			value.Keys[index] = Setting{Path: setting.Path, Boolean: &flag}
		}
		rule.Configuration = &value
	}
	return rule
}
