package fleetconfig

import (
	"encoding/json"
	"sort"
	"strings"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

const appleBusinessBindingKey = "apple-business-binding"

type appleBusinessSpec struct {
	Name              string `json:"name"`
	ServiceID         string `json:"serviceId"`
	CredentialVersion string `json:"credentialVersion"`
}

type adeProfileSpec struct {
	Name                  string   `json:"name"`
	ServerID              string   `json:"serverId"`
	ProfileUUID           string   `json:"profileUuid"`
	Platform              string   `json:"platform"`
	OSMajor               int      `json:"osMajor"`
	OSMinor               int      `json:"osMinor"`
	IsMandatory           bool     `json:"isMandatory"`
	IsSupervised          bool     `json:"isSupervised"`
	IsMDMRemovable        bool     `json:"isMdmRemovable"`
	AwaitDeviceConfigured bool     `json:"awaitDeviceConfigured"`
	RequireSignIn         bool     `json:"requireSignIn,omitempty"`
	PrefillPrimaryAccount bool     `json:"prefillPrimaryAccount,omitempty"`
	LockPrimaryAccount    bool     `json:"lockPrimaryAccount,omitempty"`
	SkipSetupItems        []string `json:"skipSetupItems"`
	AutoAdvanceSetup      *bool    `json:"autoAdvanceSetup,omitempty"`
	Language              *string  `json:"language,omitempty"`
	Region                *string  `json:"region,omitempty"`
	Retired               *bool    `json:"retired,omitempty"`
	AssignedDeviceIDs     []string `json:"assignedDeviceIds,omitempty"`
	Department            *string  `json:"department,omitempty"`
	SupportPhoneNumber    *string  `json:"supportPhoneNumber,omitempty"`
	SupportEmailAddress   *string  `json:"supportEmailAddress,omitempty"`
}

func (s adeProfileSpec) definition() ade.ProfileDefinition {
	return ade.ProfileDefinition{
		ProfileName: s.Name, IsMandatory: s.IsMandatory, IsSupervised: s.IsSupervised,
		IsMDMRemovable: s.IsMDMRemovable, AwaitDeviceConfigured: s.AwaitDeviceConfigured,
		SkipSetupItems: s.SkipSetupItems, Department: s.Department, SupportPhoneNumber: s.SupportPhoneNumber, SupportEmailAddress: s.SupportEmailAddress,
		AutoAdvanceSetup: s.AutoAdvanceSetup, Language: s.Language, Region: s.Region,
	}
}

type groupRef struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

func (r groupRef) valid() bool {
	return (r.Kind == "StaticGroup" || r.Kind == "DynamicGroup") && validKey(r.Key)
}

type layerPrioritySpec struct {
	Name     string   `json:"name"`
	Group    groupRef `json:"group"`
	Priority int32    `json:"priority"`
}

type editorProfileSpec struct {
	Name                   string           `json:"name"`
	ProfileIdentifier      string           `json:"profileIdentifier"`
	EnrolmentID            string           `json:"enrolmentId,omitempty"`
	Group                  *groupRef        `json:"group,omitempty"`
	PPPC                   []pppcService    `json:"pppc,omitempty"`
	FileVault              *fileVaultPolicy `json:"fileVault,omitempty"`
	RotationIntervalMonths *int             `json:"rotationIntervalMonths,omitempty"`
}

type fileVaultPolicy struct {
	Mode            string `json:"mode"`
	Location        string `json:"location"`
	BypassAttempts  *int64 `json:"deferForceAtUserLoginMaxBypassAttempts,omitempty"`
	DontAskAtLogout bool   `json:"deferDontAskAtUserLogout,omitempty"`
	ShowRecoveryKey bool   `json:"showRecoveryKey,omitempty"`
}

type pppcService struct {
	Name    string      `json:"name"`
	Entries []pppcEntry `json:"entries"`
}

type pppcCodeRequirement string

type pppcEntry struct {
	Identifier                string              `json:"Identifier"`
	IdentifierType            string              `json:"IdentifierType"`
	CodeRequirement           pppcCodeRequirement `json:"CodeRequirement"`
	Allowed                   *bool               `json:"Allowed,omitempty"`
	Authorization             *string             `json:"Authorization,omitempty"`
	StaticCode                *bool               `json:"StaticCode,omitempty"`
	Comment                   *string             `json:"Comment,omitempty"`
	AEReceiverIdentifier      *string             `json:"AEReceiverIdentifier,omitempty"`
	AEReceiverIdentifierType  *string             `json:"AEReceiverIdentifierType,omitempty"`
	AEReceiverCodeRequirement *string             `json:"AEReceiverCodeRequirement,omitempty"`
}

var adeRequired = []string{"name", "serverId", "profileUuid", "platform", "osMajor", "osMinor", "isMandatory", "isSupervised", "isMdmRemovable", "awaitDeviceConfigured", "skipSetupItems"}
var adeOptional = []string{"department", "supportPhoneNumber", "supportEmailAddress", "autoAdvanceSetup", "language", "region", "retired", "assignedDeviceIds", "requireSignIn", "prefillPrimaryAccount", "lockPrimaryAccount"}

func canonicalADEBackupSelection(ids []string) error {
	bounds, err := adeprofile.LimitsV1()
	if err != nil {
		return failure("unavailable")
	}
	if len(ids) > bounds.AssignmentDevices {
		return invalid()
	}
	sort.Strings(ids)
	for i, id := range ids {
		if _, err := aderead.Serial(id); err != nil || (i > 0 && ids[i-1] == id) {
			return invalid()
		}
	}
	return nil
}

func editorProfileName(name string) (string, error) {
	if name == "" || len(name) > profiles.EditorDisplayNameMaxBytes {
		return "", invalid()
	}
	return text(name, profiles.EditorDisplayNameMaxBytes)
}

func canonicalLayerPrioritySpec(v any) (layerPrioritySpec, error) {
	var spec layerPrioritySpec
	if _, err := object(v, []string{"name", "group", "priority"}); err != nil || decodeValue(v, &spec) != nil || display(spec.Name, "") != nil || !spec.Group.valid() {
		return layerPrioritySpec{}, invalid()
	}
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return layerPrioritySpec{}, failure("unavailable")
	}
	if !limits.AllowsGroupLayerPriority(int(spec.Priority)) {
		return layerPrioritySpec{}, invalid()
	}
	return spec, nil
}

func canonicalMDMExportSpec(kind, key string, v any) (any, error) {
	switch kind {
	case "AppleBusinessBinding":
		var s appleBusinessSpec
		if _, err := object(v, []string{"name", "serviceId", "credentialVersion"}); err != nil || decodeValue(v, &s) != nil || key != appleBusinessBindingKey || s.Name != "Apple Business" {
			return nil, invalid()
		}
		if _, _, ok := runtimesettings.ParseAppleBusinessBinding(s.ServiceID + "@" + s.CredentialVersion); !ok {
			return nil, invalid()
		}
		return s, nil
	case "ADEProfile":
		var s adeProfileSpec
		fields, err := object(v, adeRequired, adeOptional...)
		if err != nil || decodeValue(v, &s) != nil || display(s.Name, "") != nil {
			return nil, invalid()
		}
		for _, key := range []string{"requireSignIn", "prefillPrimaryAccount", "lockPrimaryAccount"} {
			if value, present := fields[key]; present {
				if _, ok := value.(bool); !ok {
					return nil, invalid()
				}
			}
		}
		if _, _, ok := runtimesettings.ParseAppleBusinessBinding(s.ServerID + "@ref"); !ok || !ade.ValidProfileIdentifier(s.ProfileUUID) || key != adeProfileKey(s.ServerID, s.ProfileUUID) {
			return nil, invalid()
		}
		t := adesync.Target{Platform: s.Platform, Major: s.OSMajor, Minor: s.OSMinor}
		definition := s.definition()
		if !t.AcceptsProfileDefinition(definition) || s.RequireSignIn && !t.AllowsWebSignIn(definition) ||
			s.LockPrimaryAccount && !s.PrefillPrimaryAccount || s.PrefillPrimaryAccount && (!s.RequireSignIn || s.Platform != "macos" || !s.AwaitDeviceConfigured) ||
			canonicalADEBackupSelection(s.AssignedDeviceIDs) != nil {
			return nil, invalid()
		}
		sort.Strings(s.SkipSetupItems)
		return s, nil
	case "MDMLayerPriority":
		return canonicalLayerPrioritySpec(v)
	case "MDMProfile":
		return canonicalUploadedProfileSpec(v)
	case "MDMEditorProfile":
		var s editorProfileSpec
		if _, err := object(v, []string{"name", "profileIdentifier"}, "enrolmentId", "group", "pppc", "fileVault", "rotationIntervalMonths"); err != nil || decodeValue(v, &s) != nil || s.ProfileIdentifier == "" {
			return nil, invalid()
		}
		if _, err := editorProfileName(s.Name); err != nil {
			return nil, invalid()
		}
		if (s.Group == nil) == (s.EnrolmentID == "") || s.Group != nil && !s.Group.valid() || s.EnrolmentID != "" && !canonicalid.Valid(s.EnrolmentID) {
			return nil, invalid()
		}
		if (len(s.PPPC) == 0) == (s.FileVault == nil) {
			return nil, invalid()
		}
		if s.FileVault != nil {
			m := v.(map[string]any)
			if _, err := object(m["fileVault"], []string{"mode", "location"}, "deferForceAtUserLoginMaxBypassAttempts", "deferDontAskAtUserLogout", "showRecoveryKey"); err != nil || !validFileVaultPolicy(*s.FileVault) {
				return nil, invalid()
			}
			if s.RotationIntervalMonths != nil {
				limits, err := adminapi.FileVaultRotationLimitsV1()
				if err != nil {
					return nil, failure("unavailable")
				}
				minMonths, maxMonths := limits.IntervalMonthsBounds()
				if s.FileVault.Mode == "exclude" || *s.RotationIntervalMonths < minMonths || *s.RotationIntervalMonths > maxMonths {
					return nil, invalid()
				}
			}
		} else if s.RotationIntervalMonths != nil || !validPPPCServices(s.PPPC) {
			return nil, invalid()
		}
		return s, nil
	default:
		return nil, invalid()
	}
}

func validFileVaultPolicy(s fileVaultPolicy) bool {
	if strings.TrimSpace(s.Location) == "" {
		return false
	}
	switch s.Mode {
	case "enforce":
		return true
	case "escrow_only", "exclude":
		return s.BypassAttempts == nil && !s.DontAskAtLogout && !s.ShowRecoveryKey
	default:
		return false
	}
}

// PPPC's dynamic keys are service names, not arbitrary properties. Only the
// services in the generated editor contract may be represented in the bundle.
func validPPPCServices(services []pppcService) bool {
	allowed := map[string]bool{}
	for _, field := range schema.GeneratedPPPCEditorDescriptor.Fields {
		if name, ok := strings.CutPrefix(field.Path, "Services."); ok && !strings.ContainsAny(name, ".[]") {
			allowed[name] = true
		}
	}
	sort.Slice(services, func(i, j int) bool { return services[i].Name < services[j].Name })
	for i, service := range services {
		if !allowed[service.Name] || len(service.Entries) == 0 || i > 0 && services[i-1].Name == service.Name {
			return false
		}
		for _, entry := range service.Entries {
			if entry.Identifier == "" || !pppcIdentifierType(entry.IdentifierType) || strings.TrimSpace(string(entry.CodeRequirement)) == "" || (entry.Allowed == nil) == (entry.Authorization == nil) {
				return false
			}
			if service.Name == "AppleEvents" {
				if entry.AEReceiverIdentifier == nil || *entry.AEReceiverIdentifier == "" || entry.AEReceiverIdentifierType == nil || !pppcIdentifierType(*entry.AEReceiverIdentifierType) || entry.AEReceiverCodeRequirement == nil || strings.TrimSpace(*entry.AEReceiverCodeRequirement) == "" {
					return false
				}
			} else if entry.AEReceiverIdentifier != nil || entry.AEReceiverIdentifierType != nil || entry.AEReceiverCodeRequirement != nil {
				return false
			}
			if entry.Authorization != nil {
				switch *entry.Authorization {
				case "Allow", "Deny", "AllowStandardUserToSetSystemService":
				default:
					return false
				}
			}
		}
	}
	return true
}

func pppcIdentifierType(s string) bool { return s == "bundleID" || s == "path" }

func editorPolicy(kind string, raw []byte, s *editorProfileSpec) error {
	shape := jsonGeneral
	if kind == "pppc" {
		shape = jsonStoredPPPC
	}
	v, err := parseJSONWithShape(raw, shape)
	if err != nil {
		return err
	}
	if kind == "filevault" {
		var policy fileVaultPolicy
		if _, err = object(v, []string{"mode", "location"}, "deferForceAtUserLoginMaxBypassAttempts", "deferDontAskAtUserLogout", "showRecoveryKey"); err != nil || decodeValue(v, &policy) != nil {
			return invalid()
		}
		s.FileVault = &policy
		return nil
	}
	m, err := object(v, []string{"Services"})
	if err != nil {
		return err
	}
	services, ok := m["Services"].(map[string]any)
	if !ok {
		return invalid()
	}
	for name, raw := range services {
		var entries []pppcEntry
		if decodeValue(raw, &entries) != nil {
			return invalid()
		}
		s.PPPC = append(s.PPPC, pppcService{Name: name, Entries: entries})
	}
	sort.Slice(s.PPPC, func(i, j int) bool { return s.PPPC[i].Name < s.PPPC[j].Name })
	return nil
}

func groupsFromMDMResource(r Resource) ([]groupRef, error) {
	switch r.Kind {
	case "MDMEditorProfile":
		var spec editorProfileSpec
		if json.Unmarshal(r.Spec, &spec) != nil {
			return nil, failure("unavailable")
		}
		if spec.Group == nil {
			return nil, nil
		}
		return []groupRef{*spec.Group}, nil
	case "MDMProfile":
		var spec uploadedProfileSpec
		if json.Unmarshal(r.Spec, &spec) != nil {
			return nil, failure("unavailable")
		}
		refs := append([]groupRef{}, spec.Groups...)
		for _, audience := range spec.AllDevices {
			refs = append(refs, audience.ExcludeGroups...)
		}
		return refs, nil
	case "MDMLayerPriority":
		var spec layerPrioritySpec
		if json.Unmarshal(r.Spec, &spec) != nil {
			return nil, failure("unavailable")
		}
		return []groupRef{spec.Group}, nil
	default:
		return nil, nil
	}
}
