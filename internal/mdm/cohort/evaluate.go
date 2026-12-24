// Package cohort evaluates the targeting part of a proposed workload revision.
// Both preview and publication consume this result; workload adapters remain the
// authority for delivery, observation and the existing MDM layer selector.
package cohort

import (
	"slices"
	"sort"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

type Class string
type Delta string
type Kind string

const (
	Included            Class = "included"
	Excluded            Class = "excluded"
	Unknown             Class = "unknown"
	Conflicting         Class = "conflicting"
	Add                 Delta = "add"
	Change              Delta = "change"
	Withdraw            Delta = "withdraw"
	Unchanged           Delta = "unchanged"
	ProfileWorkload     Kind  = "profile"
	DeclarationWorkload Kind  = "declaration"
	AppWorkload         Kind  = "app"
	UpdateWorkload      Kind  = "update-policy"
)

type Source struct {
	Kind                     string    `json:"kind"`
	ID                       string    `json:"id"`
	Revision                 string    `json:"revision"`
	CollectedAt              time.Time `json:"collectedAt"`
	AcceptedAt               time.Time `json:"acceptedAt"`
	Freshness                string    `json:"freshness"`
	AuthenticationGeneration string    `json:"authenticationGeneration,omitempty"`
	ReportID                 string    `json:"reportId,omitempty"`
}

type ProfileRole struct {
	ValidUntil       time.Time `json:"validUntil,omitempty"`
	IssuanceID       string    `json:"issuanceId"`
	Role             string    `json:"role"`
	Current          bool      `json:"current"`
	issuedRightsMask int64     // In-memory preflight input, not part of the preview transcript.
}

type Membership struct {
	Verdict  groups.Verdict `json:"verdict"`
	Revision string         `json:"revision"`
}

type Device struct {
	ID                       string                      `json:"id"`
	EnrolmentID              string                      `json:"enrolmentId"`
	AuthenticationGeneration string                      `json:"authenticationGeneration"`
	Profile                  ProfileRole                 `json:"profile"`
	Facts                    []Source                    `json:"facts"`
	Groups                   map[string]Membership       `json:"groups"`
	Previous                 map[string]string           `json:"previous"`
	Layers                   map[string][]layering.Entry `json:"-"`
	BaseLayers               []layering.Entry            `json:"-"`
	BaseLayerStatus          string                      `json:"baseLayerStatus,omitempty"`
	GroupTargetUnknown       bool                        `json:"groupTargetUnknown,omitempty"`
	LayerTarget              layering.Target             `json:"-"`
	iosUpdate                bool
	iosUpdateRefusal         string
	iosUpdateHardware        string
	// ProfileRouteReason is the closed profiles.SelectRoute reason for this
	// target, empty when no route inputs exist. It is copied onto profile
	// decisions only and carries no tenant value.
	ProfileRouteReason string `json:"-"`
	// libraryRetained names the profile workloads for which this target keeps
	// its earlier library revision (retainsLibraryRevision).
	libraryRetained map[string]bool
}

type Workload struct {
	ID            string          `json:"id"`
	Kind          Kind            `json:"kind"`
	Revision      string          `json:"revision"`
	Roles         []string        `json:"roles"`
	IncludeGroups []string        `json:"includeGroups"`
	ExcludeGroups []string        `json:"excludeGroups"`
	Exceptions    map[string]bool `json:"exceptions"`
}

type Reason struct {
	Code     string `json:"code"`
	SourceID string `json:"sourceId"`
	Revision string `json:"revision"`
	Detail   string `json:"detail"`
}

type Decision struct {
	AuthorityCurrent            bool             `json:"authorityCurrent"`
	EffectiveRevisionID         string           `json:"effectiveRevisionId,omitempty"`
	AuthorityID                 string           `json:"authorityId,omitempty"`
	AuthorityGeneration         string           `json:"authorityGeneration,omitempty"`
	PreviousEffectiveRevisionID string           `json:"previousEffectiveRevisionId,omitempty"`
	PreviousAuthorityID         string           `json:"previousAuthorityId,omitempty"`
	DeviceID                    string           `json:"deviceId"`
	EnrolmentID                 string           `json:"enrolmentId"`
	AuthenticationGeneration    string           `json:"authenticationGeneration"`
	WorkloadID                  string           `json:"workloadId"`
	Kind                        Kind             `json:"kind"`
	Class                       Class            `json:"class"`
	Delta                       Delta            `json:"delta"`
	PreviousRevision            string           `json:"previousRevision"`
	DesiredRevision             string           `json:"desiredRevision"`
	Reasons                     []Reason         `json:"reasons"`
	Sources                     []Source         `json:"sources"`
	Layer                       *layering.Result `json:"layer,omitempty"`
	Observation                 string           `json:"observation"`
	ObservationReason           string           `json:"observationReason,omitempty"`
	Delivery                    string           `json:"delivery,omitempty"`
	ObservationReportID         string           `json:"observationReportId,omitempty"`
	MaterialisationState        string           `json:"materialisationState,omitempty"`
	NativeID                    string           `json:"nativeId,omitempty"`
	WithdrawalMeaning           string           `json:"withdrawalMeaning"`
	// ProfileRouteReason is the predicted profile route's closed reason
	// (profiles.RouteReason) for a profile workload's target.
	ProfileRouteReason string `json:"profileRouteReason,omitempty"`
}

type EvaluationLimits struct{ FactsMaxAge time.Duration }

// Evaluate requires a transaction-consistent Device. Profile.Current is set only
// by the current certificate-to-issued-profile lineage reader, never by a UUID
// match or a recent timestamp. Missing attribution stays unknown.
func Evaluate(now time.Time, limits EvaluationLimits, device Device, workload Workload) Decision {
	return evaluate(now, limits, device, workload, true)
}

func isIOSUpdate(workload Workload) bool {
	return workload.Kind == UpdateWorkload && len(workload.Roles) == 1 && workload.Roles[0] == softwareupdate.LatestIOSRole
}

func evaluate(now time.Time, limits EvaluationLimits, device Device, workload Workload, withLayers bool) Decision {
	result := Decision{DeviceID: device.ID, EnrolmentID: device.EnrolmentID, AuthenticationGeneration: device.AuthenticationGeneration, WorkloadID: workload.ID, Kind: workload.Kind, Class: Unknown, Delta: Unchanged, PreviousRevision: device.Previous[workload.ID], Reasons: []Reason{}, Sources: append([]Source{}, device.Facts...), Observation: "unknown", WithdrawalMeaning: withdrawalMeaning(workload.Kind)}
	for i := range result.Sources {
		result.Sources[i].Freshness = "unknown"
	}
	reason := func(code, id, revision, detail string) {
		result.Reasons = append(result.Reasons, Reason{code, id, revision, detail})
	}
	if device.EnrolmentID == "" && slices.Contains(workload.IncludeGroups, groups.AllMacOSDevices) {
		result.Class = Excluded
		reason("no-device-enrolment", device.ID, "", "All devices is an MDM device enrolment target.")
		return finish(result, workload)
	}
	role := device.Profile.Role
	missingTarget := now.IsZero() || limits.FactsMaxAge <= 0 || device.ID == "" || device.EnrolmentID == "" || device.AuthenticationGeneration == ""
	switch {
	case isIOSUpdate(workload) != device.iosUpdate:
		result.AuthenticationGeneration = "" // no publication grant across platforms
		result.Class = Excluded
		return finish(result, workload)
	case device.iosUpdate:
		role = softwareupdate.LatestIOSRole
		if !missingTarget && len(workload.IncludeGroups) == 1 {
			membership := device.Groups[workload.IncludeGroups[0]]
			if membership.Revision != "" && membership.Verdict == groups.VerdictFalse {
				// The stored group no longer includes this device. A withdrawal
				// does not require the device to still qualify for new enforcement.
				result.Class = Excluded
				return finish(result, workload)
			}
		}
		if missingTarget || device.iosUpdateRefusal != "" {
			reason("update-target-ineligible", device.ID, "", device.iosUpdateRefusal)
			return result
		}
		reason("active-device-enrolment", device.ID, device.AuthenticationGeneration, "The iPhone or iPad has an eligible device enrolment.")
	default:
		if missingTarget || !device.Profile.Current || device.Profile.IssuanceID == "" || (role != "laptop" && role != "server") {
			reason("active-profile-unproven", device.Profile.IssuanceID, "", "The current authenticated enrollment profile has no proven cohort role.")
			return result
		}
		reason("active-profile", device.Profile.IssuanceID, device.AuthenticationGeneration, role)
	}
	if len(result.Sources) == 0 {
		reason("facts-missing", device.ID, "", "Targeting facts are unavailable.")
		return result
	}
	fresh := true
	for i := range result.Sources {
		source := &result.Sources[i]
		source.Freshness = "current"
		if source.Kind == "ddm-status" && (source.AuthenticationGeneration != device.AuthenticationGeneration || source.ReportID == "") {
			source.Freshness = "unknown"
			fresh = false
			reason("status-generation-unproven", source.ID, source.Revision, "The status source is not attributed to this authentication generation and a report witness.")
		}
		if source.ID == "" || source.Revision == "" || source.CollectedAt.IsZero() || source.AcceptedAt.IsZero() || source.CollectedAt.After(now) || source.AcceptedAt.After(now) || source.CollectedAt.After(source.AcceptedAt) || now.Sub(source.CollectedAt) > limits.FactsMaxAge {
			source.Freshness = "unknown"
			fresh = false
			reason("facts-unavailable", source.ID, source.Revision, "Targeting facts are missing, future-dated or older than the permitted freshness window.")
		}
	}
	if !fresh {
		return result
	}
	roleIncluded := len(workload.Roles) == 0
	for _, candidate := range workload.Roles {
		if candidate == role {
			roleIncluded = true
		}
	}
	if _, exception := workload.Exceptions[device.ID]; !roleIncluded && !exception {
		result.Class = Excluded
		reason("profile-role-excluded", device.Profile.IssuanceID, device.AuthenticationGeneration, "The active enrollment profile role is outside this workload's cohort.")
		return finish(result, workload)
	}
	include := len(workload.IncludeGroups) == 0
	exclude, uncertain := false, false
	for _, group := range workload.IncludeGroups {
		membership, ok := device.Groups[group]
		if !ok || membership.Revision == "" || (membership.Verdict != groups.VerdictTrue && membership.Verdict != groups.VerdictFalse) {
			uncertain = true
			reason("include-group-unknown", group, membership.Revision, "Group membership could not be proved at preview time.")
		} else if membership.Verdict == groups.VerdictTrue {
			include = true
			if group == groups.AllMacOSDevices {
				reason("include-group", group, membership.Revision, "The device matches All devices (macOS).")
			} else {
				reason("include-group", group, membership.Revision, "The device matches this include group.")
			}
		} else {
			reason("include-group-nonmember", group, membership.Revision, "The device is a proven nonmember of this include group.")
		}
	}
	for _, group := range workload.ExcludeGroups {
		membership, ok := device.Groups[group]
		if !ok || membership.Revision == "" || (membership.Verdict != groups.VerdictTrue && membership.Verdict != groups.VerdictFalse) {
			uncertain = true
			reason("exclude-group-unknown", group, membership.Revision, "Exclusion membership could not be proved at preview time.")
		} else if membership.Verdict == groups.VerdictTrue {
			exclude = true
			reason("exclude-group", group, membership.Revision, "The device matches this exclude group.")
		} else {
			reason("exclude-group-nonmember", group, membership.Revision, "The device is a proven nonmember of this exclude group.")
		}
	}
	if exception, ok := workload.Exceptions[device.ID]; ok {
		result.Class = Excluded
		if exception {
			result.Class = Included
		}
		reason("device-exception", device.ID, workload.Revision, "An explicit per-device exception takes precedence over group includes and excludes.")
	} else if exclude {
		result.Class = Excluded
	} else if uncertain {
		return result
	} else if include {
		result.Class = Included
	} else {
		result.Class = Excluded
		reason("no-include", workload.ID, workload.Revision, "No include group matches the device.")
	}
	if withLayers && result.Class == Included && (workload.Kind == ProfileWorkload || workload.Kind == DeclarationWorkload || workload.Kind == UpdateWorkload) {
		layer := layering.Evaluate(device.Layers[workload.ID], device.LayerTarget)
		result.Layer = &layer
		if layer.Status != "selected" {
			result.Class = Conflicting
			reason("layer-withheld", workload.ID, workload.Revision, "The existing layer selector withheld this generation.")
		}
	}
	return finish(result, workload)
}

func finish(result Decision, workload Workload) Decision {
	switch result.Class {
	case Included:
		result.DesiredRevision = workload.Revision
		if result.PreviousRevision == "" {
			result.Delta = Add
		} else if result.PreviousRevision != workload.Revision {
			result.Delta = Change
		}
		if len(result.Reasons) == 1 {
			result.Reasons = append(result.Reasons, Reason{"included", workload.ID, workload.Revision, "The enrollment profile role matches this workload."})
		}
	case Excluded:
		if result.PreviousRevision != "" {
			result.Delta = Withdraw
		}
	}
	return result
}

func withdrawalMeaning(kind Kind) string {
	switch kind {
	case AppWorkload:
		return "Assignment withdrawal does not uninstall an application."
	case ProfileWorkload:
		return "Assignment withdrawal does not decrypt a disk or revoke a credential."
	case UpdateWorkload:
		return "Assignment withdrawal does not undo an installed operating system update."
	default:
		return "Assignment withdrawal is desired state; subsequent device evidence must prove removal."
	}
}

// EvaluateAll runs the ordinary selector across all included configuration
// workloads together. Independent per-workload selection could otherwise miss
// two opposing claims aimed at the same canonical setting.
func EvaluateAll(now time.Time, limits EvaluationLimits, device Device, workloads []Workload) []Decision {
	results := make([]Decision, 0, len(workloads))
	entriesByKey := map[string][]layering.Candidate{}
	for _, entry := range device.BaseLayers {
		entriesByKey[entry.Key] = append(entriesByKey[entry.Key], entry.Candidates...)
	}
	for _, workload := range workloads {
		result := evaluate(now, limits, device, workload, false)
		results = append(results, result)
		if result.Class == Included && (workload.Kind == ProfileWorkload || workload.Kind == DeclarationWorkload || workload.Kind == UpdateWorkload) {
			for _, entry := range device.Layers[workload.ID] {
				entriesByKey[entry.Key] = append(entriesByKey[entry.Key], entry.Candidates...)
			}
		}
	}
	keys := make([]string, 0, len(entriesByKey))
	for key := range entriesByKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	entries := make([]layering.Entry, 0, len(keys))
	for _, key := range keys {
		entries = append(entries, layering.Entry{Key: key, Candidates: entriesByKey[key]})
	}
	combined := layering.Evaluate(entries, device.LayerTarget)
	if device.BaseLayerStatus != "" && device.BaseLayerStatus != "selected" {
		combined = layering.Result{Status: device.BaseLayerStatus}
	}
	for i := range results {
		if results[i].Class != Included || (results[i].Kind != ProfileWorkload && results[i].Kind != DeclarationWorkload && results[i].Kind != UpdateWorkload) {
			continue
		}
		if device.GroupTargetUnknown {
			results[i].Class = Unknown
			results[i].DesiredRevision = ""
			results[i].Delta = Unchanged
			results[i].Reasons = append(results[i].Reasons, Reason{"layer-group-unproven", results[i].WorkloadID, "", "An existing layer group's current membership is unknown."})
			continue
		}
		results[i].Layer = &combined
		if combined.Status != "selected" {
			results[i].Class = Conflicting
			results[i].DesiredRevision = ""
			results[i].Delta = Unchanged
			results[i].Reasons = append(results[i].Reasons, Reason{"cross-workload-layer-withheld", results[i].WorkloadID, "", "The shared layer selector withheld opposing configuration workloads."})
		} else {
			results[i].Reasons = append(results[i].Reasons, Reason{"shared-layer-selection", results[i].WorkloadID, results[i].DesiredRevision, "Effective settings and suppressed claimants come from the combined layer selection."})
		}
	}
	return results
}
