package runtimesettings

import "context"

// FeatureState is what an Owner reads about one capability on this server.
type FeatureState string

const (
	// FeatureOn: the capability is live.
	FeatureOn FeatureState = "on"
	// FeatureOff: an Owner turned it off with its setting.
	FeatureOff FeatureState = "off"
	// FeatureNeedsSetup: finished, but waiting for a connection or credential
	// the administrator supplies; Detail says which.
	FeatureNeedsSetup FeatureState = "needs-setup"
	// FeatureUnavailable: refused on this deployment until a named delivery
	// issue lands; Issue names it.
	FeatureUnavailable FeatureState = "unavailable"
	// FeatureUnknown: what decides the state could not be read. It is never a
	// deliberate off; Detail says what the server does meanwhile.
	FeatureUnknown FeatureState = "unknown"
)

// PrerequisiteKind says where a missing prerequisite is supplied.
type PrerequisiteKind string

const (
	// PrerequisiteStartUp: configuration the server reads only when it starts.
	// Keys names what to set; Guide is the operator guide section about it.
	PrerequisiteStartUp PrerequisiteKind = "start-up"
	// PrerequisiteFeature: another row of the list, named by Feature.
	PrerequisiteFeature PrerequisiteKind = "feature"
	// PrerequisiteHost: an operator command on the host. Guide is the operator
	// guide section that gives it.
	PrerequisiteHost PrerequisiteKind = "host"
)

// FeaturePrerequisite is what a feature that needs setup is missing. It names
// configuration keys, never their values.
type FeaturePrerequisite struct {
	Kind    PrerequisiteKind `json:"kind"`
	Feature *string          `json:"feature"`
	Keys    []string         `json:"keys"`
	Guide   *string          `json:"guide"`
}

// StartUpPrerequisite is configuration read when the server starts.
func StartUpPrerequisite(guide string, keys ...string) *FeaturePrerequisite {
	return &FeaturePrerequisite{Kind: PrerequisiteStartUp, Keys: keys, Guide: &guide}
}

// NeedsFeature is a prerequisite that is another row of the list.
func NeedsFeature(id string) *FeaturePrerequisite {
	return &FeaturePrerequisite{Kind: PrerequisiteFeature, Feature: &id, Keys: []string{}}
}

// HostPrerequisite is supplied by an operator command on the host.
func HostPrerequisite(guide string) *FeaturePrerequisite {
	return &FeaturePrerequisite{Kind: PrerequisiteHost, Keys: []string{}, Guide: &guide}
}

// Connector names the console connector that supplies what a feature uses.
// The console reads that connector's own state, the one Settings > Setup and
// the dashboard show, so the feature list never keeps a second copy of it.
type Connector string

const (
	ConnectorPushCertificate     Connector = "push-certificate"
	ConnectorServiceCertificates Connector = "service-certificates"
	ConnectorIdentityProvider    Connector = "identity-provider"
	ConnectorNotificationSink    Connector = "notification-sink"
	ConnectorAppsToken           Connector = "apps-token" // #nosec G101 -- a connector name, not a credential.
)

// FeatureStatus is one row of the Settings > Features list. The server
// composes the list from what it actually mounted, so it cannot claim a
// capability the process does not run.
type FeatureStatus struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	State      FeatureState `json:"state"`
	Detail     string       `json:"detail"`
	SettingKey *string      `json:"settingKey"`
	Issue      *int         `json:"issue"`
	// Prerequisite is what a feature in FeatureNeedsSetup is missing.
	Prerequisite *FeaturePrerequisite `json:"prerequisite"`
	// Connector supplies what the feature uses, when the console manages one.
	Connector *Connector `json:"connector"`
}

// SwitchedFeature reports a feature controlled by a boolean setting: on or
// off as the setting reads now. A setting that cannot be read is unknown, with
// unreadable saying what the server does until it can be.
func SwitchedFeature(ctx context.Context, source Source, id, name, detail, unreadable string, setting Setting[bool]) FeatureStatus {
	key := setting.Key()
	out := FeatureStatus{ID: id, Name: name, State: FeatureOff, Detail: detail, SettingKey: &key}
	enabled, err := setting.Get(ctx, source)
	switch {
	case err != nil:
		out.State, out.Detail = FeatureUnknown, unreadable
	case enabled:
		out.State = FeatureOn
	}
	return out
}
