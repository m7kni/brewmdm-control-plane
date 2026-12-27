package fleetconfig

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

const (
	gitDynamicGroup      = "DynamicGroup"
	gitADEDefinition     = "ADEDefinition"
	gitProfileAssignment = "ProfileAssignment"
)

type gitADESpec struct {
	ProfileName           string   `json:"profileName"`
	Platform              string   `json:"platform"`
	OSMajor               int      `json:"osMajor"`
	OSMinor               int      `json:"osMinor"`
	IsMandatory           bool     `json:"isMandatory"`
	IsSupervised          bool     `json:"isSupervised"`
	IsMDMRemovable        bool     `json:"isMdmRemovable"`
	AwaitDeviceConfigured bool     `json:"awaitDeviceConfigured"`
	SkipSetupItems        []string `json:"skipSetupItems"`
	RequireSignIn         bool     `json:"requireSignIn,omitempty"`
	PrefillPrimaryAccount bool     `json:"prefillPrimaryAccount,omitempty"`
	LockPrimaryAccount    bool     `json:"lockPrimaryAccount,omitempty"`
	AutoAdvanceSetup      *bool    `json:"autoAdvanceSetup,omitempty"`
	Language              *string  `json:"language,omitempty"`
	Region                *string  `json:"region,omitempty"`
}

type gitAssignmentSpec struct {
	GroupKey          string `json:"groupKey"`
	PayloadIdentifier string `json:"payloadIdentifier"`
	Revision          int32  `json:"revision"`
	ContentDigest     string `json:"contentDigest"`
}

func (p gitAssignmentSpec) ref() gitProfileReference {
	return gitProfileReference{gitLibraryProfileKey: gitLibraryProfileKey{payloadIdentifier: p.PayloadIdentifier, revision: p.Revision}, contentDigest: p.ContentDigest}
}

func portableGitKey(key string) bool {
	return validKey(key) && !strings.HasPrefix(key, "imported-") && !canonicalid.Valid(key)
}

func (p gitADESpec) target() adesync.Target {
	return adesync.Target{Platform: p.Platform, Major: p.OSMajor, Minor: p.OSMinor}
}

func (p gitADESpec) definition() ade.ProfileDefinition {
	return ade.ProfileDefinition{ProfileName: p.ProfileName, IsMandatory: p.IsMandatory, IsSupervised: p.IsSupervised,
		IsMDMRemovable: p.IsMDMRemovable, AwaitDeviceConfigured: p.AwaitDeviceConfigured, SkipSetupItems: p.SkipSetupItems,
		AutoAdvanceSetup: p.AutoAdvanceSetup, Language: p.Language, Region: p.Region}
}

func canonicalGitADE(v any) (gitADESpec, error) {
	fields, err := object(v, []string{"profileName", "platform", "osMajor", "osMinor", "isMandatory", "isSupervised", "isMdmRemovable", "awaitDeviceConfigured", "skipSetupItems"},
		"requireSignIn", "prefillPrimaryAccount", "lockPrimaryAccount", "autoAdvanceSetup", "language", "region")
	var p gitADESpec
	if err != nil || decodeValue(fields, &p) != nil || p.SkipSetupItems == nil {
		return gitADESpec{}, invalid()
	}
	if _, present := fields["autoAdvanceSetup"]; present && p.AutoAdvanceSetup == nil {
		return gitADESpec{}, invalid()
	}
	target, profile := p.target(), p.definition()
	if adesync.ValidateDefinition(target, profile) != nil || p.RequireSignIn && !target.AllowsWebSignIn(profile) ||
		p.LockPrimaryAccount && !p.PrefillPrimaryAccount || p.PrefillPrimaryAccount && (!p.RequireSignIn || p.Platform != "macos" || !p.AwaitDeviceConfigured) {
		return gitADESpec{}, invalid()
	}
	slices.Sort(p.SkipSetupItems)
	return p, nil
}

func canonicalGitAssignment(v any) (gitAssignmentSpec, error) {
	fields, err := object(v, []string{"groupKey", "payloadIdentifier", "revision", "contentDigest"})
	var p gitAssignmentSpec
	if err != nil || decodeValue(fields, &p) != nil || !portableGitKey(p.GroupKey) || strings.TrimSpace(p.PayloadIdentifier) == "" ||
		p.Revision <= 0 || !digestPattern.MatchString(p.ContentDigest) {
		return gitAssignmentSpec{}, invalid()
	}
	// Use the exact identifier shape on both passes. No name or Unicode alias
	// may resolve to a different numbered library row.
	return p, nil
}

type gitFile struct {
	name, kind string
	// optional files count as empty when the commit does not have them.
	optional bool
}

var (
	groupGitFiles    = []gitFile{{name: "groups.json", kind: gitDynamicGroup}}
	portableGitFiles = []gitFile{{name: "groups.json", kind: gitDynamicGroup}, {name: "static-groups.json", kind: staticGroup, optional: true}, {name: "ade-definitions.json", kind: gitADEDefinition}, {name: "profile-assignments.json", kind: gitProfileAssignment},
		{name: "settings.json", kind: gitSetting, optional: true}, {name: "platform-defaults.json", kind: gitPlatformDefault, optional: true}}
	// connectionGitFiles are what a plan can apply. A repository that began with
	// groups alone keeps working, and omission never removes anything.
	connectionGitFiles = []gitFile{{name: "groups.json", kind: gitDynamicGroup}, {name: "static-groups.json", kind: staticGroup, optional: true}, {name: "ade-definitions.json", kind: gitADEDefinition, optional: true}, {name: "profile-assignments.json", kind: gitProfileAssignment, optional: true},
		{name: "settings.json", kind: gitSetting, optional: true}, {name: "platform-defaults.json", kind: gitPlatformDefault, optional: true},
		{name: "package-assignments.json", kind: gitPackageAssignment, optional: true}, {name: "app-store-assignments.json", kind: gitAppStoreAssignment, optional: true}}
)

var errGitFileMissing = errors.New("file is not in the commit")

func fetchGitLayers(get func(string, string) ([]byte, error), commit string, files []gitFile, limits Limits) (map[string]gitLayer, error) {
	dirs := []string{"base", "environments/preprod", "environments/prod"}
	contents := map[string][]byte{}
	var total uint64
	for _, dir := range dirs {
		for _, file := range files {
			path := dir + "/" + file.name
			data, err := get("/contents/"+path+"?ref="+commit, "application/vnd.github.raw+json")
			if errors.Is(err, errGitFileMissing) {
				data, err = []byte("[]"), nil
				if !file.optional {
					err = gitSourceError{cause: GitRefreshNotFound}
				}
			}
			if err != nil {
				return nil, err
			}
			var within bool
			total, within = addWithin(total, uint64(len(data)), fleetBounds.BundleBytes)
			if !within {
				return nil, invalid()
			}
			contents[path] = data
		}
	}
	layers := map[string]gitLayer{}
	kinds := map[string]string{}
	for _, dir := range dirs {
		layer := gitLayer{}
		for _, file := range files {
			path := dir + "/" + file.name
			docs, err := readGitFile(contents[path], path, file.kind, limits)
			if err != nil {
				return nil, err
			}
			for key, doc := range docs {
				if layer[key].Path != "" || kinds[key] != "" && kinds[key] != file.kind {
					return nil, invalid()
				}
				kinds[key], layer[key] = file.kind, doc
			}
		}
		for key, doc := range layers["base"] {
			if _, overridden := layer[key]; !overridden {
				layer[key] = doc
			}
		}
		if uint64(len(layer)) > fleetBounds.ResourceFiles || validateGitAssignmentSlots(layer) != nil {
			return nil, invalid()
		}
		layers[strings.TrimPrefix(dir, "environments/")] = layer
	}
	return layers, nil
}

func validateGitAssignmentSlots(layer gitLayer) error {
	type slot struct{ kind, group, identifier, licence string }
	seen := map[slot]bool{}
	for _, doc := range layer {
		if softwareKind(doc.Resource.Kind) {
			if doc.Resource.DesiredState != "present" {
				continue
			}
			identity := slot{kind: doc.Resource.Kind}
			var err error
			if doc.Resource.Kind == gitPackageAssignment {
				var spec gitPackageSpec
				err = decodeSpec(doc.Resource, &spec)
				identity.group, identity.identifier = spec.GroupKey, spec.InstallerIdentifier
			} else {
				var spec gitAppStoreSpec
				err = decodeSpec(doc.Resource, &spec)
				identity.group, identity.identifier, identity.licence = spec.GroupKey, spec.AdamID, spec.PricingParam
			}
			if err != nil {
				return err
			}
			if seen[identity] {
				return invalid()
			}
			seen[identity] = true
			continue
		}
		if doc.Resource.Kind != gitProfileAssignment {
			continue
		}
		var spec gitAssignmentSpec
		if err := decodeSpec(doc.Resource, &spec); err != nil {
			return err
		}
		identity := slot{kind: gitProfileAssignment, group: spec.GroupKey, identifier: spec.PayloadIdentifier}
		// A group in the same repository must be a static one that stays.
		group := layer[spec.GroupKey]
		if seen[identity] || group.Path != "" && (group.Resource.Kind != staticGroup || group.Resource.DesiredState != "present") {
			return invalid()
		}
		seen[identity] = true
	}
	return nil
}

// PortableGitComparison reports two intended trees and a selected-instance
// observation. It is not a plan artifact and cannot be passed to apply.
type PortableGitComparison struct {
	GitSource
	Commit     string           `json:"commit"`
	ObservedAt string           `json:"observedAt"`
	Resources  []PortableGitRow `json:"resources"`
}

// PortableGitRow identifies both desired inputs and the current target status.
type PortableGitRow struct {
	Kind string `json:"kind"`
	GitGroup
	// Members is set for a static group, as a plan sets it.
	Members *PlanMembers `json:"members,omitempty"`
}

// ComparePortableGit reads fixed files at one commit, then observes the
// selected target in one repeatable-read snapshot. It calls no domain writer.
func (service *Service) ComparePortableGit(ctx context.Context, session *auth.Session, source GitSource, transport http.RoundTripper) (PortableGitComparison, error) {
	if source.Layout != portableGitLayout {
		return PortableGitComparison{}, invalid()
	}
	commit, layers, err := source.fetch(ctx, transport, service.limits)
	if err != nil {
		return PortableGitComparison{}, err
	}
	return service.comparePortableLayers(ctx, session, source, commit, layers)
}

func (service *Service) comparePortableLayers(ctx context.Context, session *auth.Session, source GitSource, commit string, layers map[string]gitLayer) (PortableGitComparison, error) {
	selected := layers[source.Environment]
	out := PortableGitComparison{GitSource: source, Commit: commit, Resources: []PortableGitRow{}}
	actions := make(map[string]string, len(selected))
	members := map[string]*PlanMembers{}
	err := service.read(ctx, session, authz.FleetConfigPlan, func(ctx context.Context, q Queryer) error {
		out.ObservedAt = q.TransactionTimestamp().UTC().Format(time.RFC3339Nano)
		planned := gitLayer{}
		assignments := map[string]gitAssignmentSpec{}
		statics := map[string]serialStaticSpec{}
		for key, doc := range selected {
			switch doc.Resource.Kind {
			case gitDynamicGroup, staticGroup, gitADEDefinition, gitSetting, gitPlatformDefault:
				planned[key] = doc
				if spec, ok := serialSpec(doc.Resource); ok {
					statics[key] = spec
				}
			case gitProfileAssignment:
				var spec gitAssignmentSpec
				if err := decodeSpec(doc.Resource, &spec); err != nil {
					return err
				}
				assignments[key] = spec
			}
		}
		if len(planned) != 0 {
			_, plan, err := service.planGitLayer(ctx, q, planned, commit, nil)
			if err != nil {
				return err
			}
			for _, row := range plan.Entries {
				actions[row.Key] = row.Action
				members[row.Key] = row.Members
				// A setting or default already exists here, so what matters is
				// whether its value differs, not whether Git owns it yet.
				if kind := planned[row.Key].Resource.Kind; kind == gitSetting || kind == gitPlatformDefault {
					actions[row.Key] = "noop"
					if !bytes.Equal(row.Before, row.After) {
						actions[row.Key] = "update"
					}
				}
			}
		}
		return observeGitAssignments(ctx, q, assignments, statics, actions)
	})
	if err != nil {
		return PortableGitComparison{}, err
	}
	union := maps.Clone(layers["preprod"])
	maps.Copy(union, layers["prod"])
	for _, key := range slices.Sorted(maps.Keys(union)) {
		action := actions[key]
		if action == "" {
			action = "unmanaged"
		}
		out.Resources = append(out.Resources, PortableGitRow{Kind: union[key].Resource.Kind,
			Members:  members[key],
			GitGroup: GitGroup{Key: key, Preprod: layers["preprod"].intent(key), Prod: layers["prod"].intent(key), Action: action}})
	}
	return out, nil
}
