// Package layering selects one source for each canonical MDM configuration
// entry. Callers must capture candidates and target facts in one locked snapshot.
// Selection has no side effects; a blocked result must not be published.
package layering

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

type Candidate struct {
	ID               string          `json:"id"`
	Revision         int64           `json:"revision"`
	Selector         string          `json:"selector"`
	SelectorID       string          `json:"selectorId"`
	SelectorRevision *int64          `json:"selectorRevision"`
	Authoring        string          `json:"authoring"`
	Desired          string          `json:"desired"`
	Priority         *int            `json:"priority"`
	PriorityRevision *int64          `json:"priorityRevision,omitempty"`
	Value            json.RawMessage `json:"value"`
	Identifier       string          `json:"identifier"`
	PayloadTypes     []string        `json:"payloadTypes,omitempty"`
	DeclarationType  string          `json:"declarationType"`
	References       []string        `json:"references"`
}

type Source struct {
	AssignmentID          string `json:"assignmentId"`
	Revision              int64  `json:"revision"`
	AuthoringKind         string `json:"authoringKind"`
	SelectorKind          string `json:"selectorKind"`
	SelectorID            string `json:"selectorId"`
	SelectorRevision      *int64 `json:"selectorRevision"`
	GroupPriority         *int   `json:"groupPriority"`
	GroupPriorityRevision *int64 `json:"groupPriorityRevision,omitempty"`
}

func (c Candidate) source() Source {
	s := Source{AssignmentID: c.ID, Revision: c.Revision, AuthoringKind: c.Authoring, SelectorKind: c.Selector, SelectorID: c.SelectorID}
	if c.Selector == "group" {
		s.SelectorRevision, s.GroupPriority = c.SelectorRevision, c.Priority
		s.GroupPriorityRevision = c.PriorityRevision
	}
	return s
}

type Entry struct {
	Key        string
	Candidates []Candidate
}
type Effective struct {
	Kind          string `json:"kind"`
	Route         string `json:"route"`
	Generation    int64  `json:"generation"`
	Configuration string `json:"configuration"`
	Activation    string `json:"activation"`
}
type Target struct {
	Device             string               `json:"device"`
	ProfileRoute       string               `json:"profileRoute"`
	EffectiveRoute     string               `json:"effectiveRoute"`
	RetainedGeneration int64                `json:"retainedGeneration"`
	PriorEffective     map[string]Effective `json:"priorEffective"`
}
type Selected struct {
	Key               string          `json:"key"`
	Desired           string          `json:"desired"`
	Value             json.RawMessage `json:"value,omitempty"`
	Source            Source          `json:"source"`
	SuppressedSources []Source        `json:"suppressedSources,omitempty"`
	DesiredRoute      string          `json:"desiredRoute,omitempty"`
	EffectiveRoute    string          `json:"effectiveRoute,omitempty"`
}
type Result struct {
	Status  string     `json:"status"`
	Entries []Selected `json:"entries,omitempty"`
	// CandidateEntries preserves unambiguous choices when a different key
	// blocks the whole generation. They are evidence, never publishable units.
	CandidateEntries   []Selected      `json:"candidateEntries,omitempty"`
	Conflicts          []Conflict      `json:"conflicts,omitempty"`
	ConflictKey        string          `json:"conflictKey,omitempty"`
	Claimants          []Source        `json:"claimants,omitempty"`
	RetainedGeneration int64           `json:"retainedGeneration,omitempty"`
	Transition         []string        `json:"transition"`
	Failure            json.RawMessage `json:"failure,omitempty"`
}
type Conflict struct {
	Key       string   `json:"key"`
	Claimants []Source `json:"claimants"`
}

// EvaluateC1 is the profile-only composition boundary. The generic engine
// still supports the frozen cross-authoring vectors, but C1 cannot publish a
// native claimant or start a cross-authoring handoff.
func EvaluateC1(entries []Entry, target Target) Result {
	for _, entry := range entries {
		for _, candidate := range entry.Candidates {
			if candidate.Authoring == "native-declaration" {
				return rejected(target, "rejected-handoff-unsupported", []Source{candidate.source()})
			}
		}
		if prior, exists := target.PriorEffective[entry.Key]; exists && prior.Kind == "native-declaration" {
			return rejected(target, "rejected-handoff-unsupported", nil)
		}
	}
	return evaluate(entries, target, true)
}

// Evaluate rejects any ambiguous generation before returning selected material.
// Candidates are already filtered to the device by the locked selector snapshot.
func Evaluate(entries []Entry, target Target) Result {
	return evaluate(entries, target, false)
}

func evaluate(entries []Entry, target Target, standingProfiles bool) Result {
	result := Result{Status: "selected", Transition: []string{}}
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.Key == "" || seen[entry.Key] {
			return rejected(target, "rejected-ambiguous-key", nil)
		}
		seen[entry.Key] = true
		if len(entry.Candidates) == 0 {
			continue
		}
		device := []Candidate{}
		groups := []Candidate{}
		fleet := []Candidate{}
		assignmentSeen := map[string]bool{}
		for _, c := range entry.Candidates {
			if !validCandidate(c, standingProfiles) {
				return rejected(target, "rejected-ambiguous-mapping", []Source{c.source()})
			}
			if assignmentSeen[c.ID] {
				return rejected(target, "rejected-ambiguous-mapping", []Source{c.source()})
			}
			assignmentSeen[c.ID] = true
			if reserved(entry.Key, c) {
				return rejected(target, "rejected-reserved-identity", []Source{c.source()})
			}
			switch c.Selector {
			case "device":
				device = append(device, c)
			case "group":
				groups = append(groups, c)
			case "all-devices":
				fleet = append(fleet, c)
			}
		}
		var top []Candidate
		if len(device) > 0 {
			top = device
		} else if len(groups) > 0 {
			priority := *groups[0].Priority
			for _, c := range groups[1:] {
				if *c.Priority > priority {
					priority = *c.Priority
				}
			}
			for _, c := range groups {
				if *c.Priority == priority {
					top = append(top, c)
				}
			}
		} else {
			top = fleet
		}
		if len(top) != 1 {
			claimants := make([]Source, 0, len(top))
			for _, c := range top {
				claimants = append(claimants, c.source())
			}
			sort.Slice(claimants, func(i, j int) bool { return claimants[i].AssignmentID < claimants[j].AssignmentID })
			result.Conflicts = append(result.Conflicts, Conflict{Key: entry.Key, Claimants: claimants})
			continue
		}
		winner := top[0]
		if winner.Authoring == "profile" && target.ProfileRoute != "imperative" && target.ProfileRoute != "declarative" {
			return rejected(target, "rejected-invalid-route", []Source{winner.source()})
		}
		selected := Selected{Key: entry.Key, Desired: winner.Desired, Source: winner.source(), EffectiveRoute: target.EffectiveRoute}
		if winner.Desired == "present" {
			canonical, err := canonicalJSON(winner.Value)
			if err != nil {
				return rejected(target, "rejected-ambiguous-mapping", []Source{winner.source()})
			}
			selected.Value = canonical
		}
		if winner.Authoring == "profile" {
			selected.DesiredRoute = target.ProfileRoute
		}
		for _, c := range entry.Candidates {
			if c.ID != winner.ID {
				selected.SuppressedSources = append(selected.SuppressedSources, c.source())
			}
		}
		sort.Slice(selected.SuppressedSources, func(i, j int) bool {
			return selected.SuppressedSources[i].AssignmentID < selected.SuppressedSources[j].AssignmentID
		})
		result.Entries = append(result.Entries, selected)
	}
	sort.Slice(result.Entries, func(i, j int) bool { return result.Entries[i].Key < result.Entries[j].Key })
	if len(result.Conflicts) > 0 {
		sort.Slice(result.Conflicts, func(i, j int) bool { return result.Conflicts[i].Key < result.Conflicts[j].Key })
		result.Status = "conflict"
		result.CandidateEntries = result.Entries
		result.Entries = nil
		result.ConflictKey = result.Conflicts[0].Key
		result.Claimants = result.Conflicts[0].Claimants
		result.RetainedGeneration = target.RetainedGeneration
		return result
	}
	for _, entry := range result.Entries {
		prior, exists := target.PriorEffective[entry.Key]
		if exists && entry.Desired == "present" && entry.Source.AuthoringKind != prior.Kind {
			result.Transition = append(result.Transition, handoff(prior, entry)...)
			result.Failure = json.RawMessage(`{"beforeLoserAbsence":{"effective":"predecessor","successorPublished":false,"retry":"withdrawal"},"afterLoserAbsence":{"effective":"absent","state":"successor-apply-failed","rollback":false,"retry":"successor"}}`)
		}
	}
	return result
}

func rejected(target Target, status string, claimants []Source) Result {
	return Result{Status: status, Claimants: claimants, RetainedGeneration: target.RetainedGeneration, Transition: []string{}}
}
func validCandidate(c Candidate, standingProfiles bool) bool {
	if c.ID == "" || c.SelectorID == "" || c.Revision <= 0 || (c.Authoring != "profile" && c.Authoring != "native-declaration") || (c.Desired != "present" && c.Desired != "absent") {
		return false
	}
	if c.Desired == "present" && !json.Valid(c.Value) {
		return false
	}
	if c.Desired == "absent" && len(c.Value) > 0 {
		return false
	}
	if c.Selector == "device" {
		return c.Priority == nil && c.SelectorRevision == nil
	}
	if c.Selector == "all-devices" {
		return standingProfiles && c.Authoring == "profile" && c.SelectorID == c.ID &&
			c.Priority == nil && c.SelectorRevision == nil && c.PriorityRevision == nil
	}
	return c.Selector == "group" && c.Priority != nil && c.SelectorRevision != nil && *c.SelectorRevision > 0
}
func reserved(key string, c Candidate) bool {
	if strings.HasPrefix(c.Identifier, "com.brewmdm.layer.") || strings.HasPrefix(c.Identifier, "app.brewmdm.") || reservedCanonicalKey(key) || c.Authoring == "profile" && ThirdPartyPatcherIdentifier(c.Identifier) {
		return true
	}
	for _, payloadType := range c.PayloadTypes {
		if payloadType == "com.apple.mdm" || payloadType == "com.apple.security.scep" {
			return true
		}
	}
	if c.Authoring != "native-declaration" {
		return false
	}
	if c.DeclarationType == "com.apple.configuration.legacy.interactive" || c.DeclarationType == "com.apple.configuration.legacy" || strings.HasPrefix(c.Identifier, "com.brewmdm.profile.") {
		return true
	}
	for _, ref := range c.References {
		if strings.HasPrefix(ref, "com.brewmdm.profile.") || strings.HasPrefix(ref, "com.brewmdm.layer.") || strings.HasPrefix(ref, "app.brewmdm.") {
			return true
		}
	}
	return false
}
func handoff(prior Effective, next Selected) []string {
	transition := []string{}
	if prior.Kind == "profile" && prior.Route == "imperative" {
		transition = append(transition, "withdraw:imperative-profile", "evidence:profile-absent")
	} else {
		prefix := "native"
		if prior.Kind == "profile" {
			prefix = "profile-route"
		}
		transition = append(transition, "withdraw:"+prefix+"-activation", "evidence:activation-unreferenced", "withdraw:"+prefix+"-configuration", "evidence:"+prefix+"-absent")
	}
	if next.Source.AuthoringKind == "native-declaration" {
		return append(transition, "publish:native-configuration", "publish:native-activation", "evidence:native-active-valid")
	}
	if next.DesiredRoute == "imperative" {
		return append(transition, "apply:imperative-profile", "evidence:profile-present")
	}
	return append(transition, "publish:profile-route-configuration", "publish:profile-route-activation", "evidence:profile-route-active-valid")
}

// Revision is a stable digest of selection and delivery inputs. Comparing it
// to the accepted revision detects source, value, presence, membership, adapter
// output or route changes without using a wall clock or assignment ordering.
func Revision(result Result, adapterVersion string) ([sha256.Size]byte, error) {
	if result.Status != "selected" || adapterVersion == "" {
		return [sha256.Size]byte{}, errors.New("blocked generation has no revision")
	}
	// Suppressed claims and device-observed effective routes explain a decision;
	// neither changes the desired material. Only selected winners contribute.
	winners := make([]Selected, len(result.Entries))
	for i, entry := range result.Entries {
		entry.SuppressedSources = nil
		entry.EffectiveRoute = ""
		if entry.Desired == "present" {
			var err error
			entry.Value, err = canonicalJSON(entry.Value)
			if err != nil {
				return [sha256.Size]byte{}, err
			}
		}
		winners[i] = entry
	}
	data, err := json.Marshal(struct {
		Version string
		Entries []Selected
	}{adapterVersion, winners})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(append([]byte("brewmdm.layering.v1\x00"), data...)), nil
}

// CandidateDigest binds conflict evidence to one locked selector/target snapshot.
// Input order does not affect the digest; a changed revision, priority, claim,
// target, route or adapter version does.
func CandidateDigest(entries []Entry, target Target, adapterVersion string) ([sha256.Size]byte, error) {
	if adapterVersion == "" {
		return [sha256.Size]byte{}, errors.New("adapter version is required")
	}
	ordered := make([]Entry, len(entries))
	copy(ordered, entries)
	for i := range ordered {
		ordered[i].Candidates = append([]Candidate(nil), ordered[i].Candidates...)
		for j := range ordered[i].Candidates {
			if len(ordered[i].Candidates[j].Value) > 0 {
				canonical, err := canonicalJSON(ordered[i].Candidates[j].Value)
				if err != nil {
					return [sha256.Size]byte{}, err
				}
				ordered[i].Candidates[j].Value = canonical
			}
		}
		sort.Slice(ordered[i].Candidates, func(a, b int) bool { return ordered[i].Candidates[a].ID < ordered[i].Candidates[b].ID })
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Key < ordered[j].Key })
	encoded, err := json.Marshal(struct {
		Version string
		Entries []Entry
		Target  Target
	}{adapterVersion, ordered, target})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(append([]byte("brewmdm.layer-candidate.v1\x00"), encoded...)), nil
}

func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	if !json.Valid(raw) {
		return nil, errors.New("invalid canonical value")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}
