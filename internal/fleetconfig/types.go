// Package fleetconfig implements the closed, read-only v2 fleet contract.
package fleetconfig

import (
	"encoding/json"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

const APIVersion = "config.brewmdm.io/v2"

type Error struct{ Code string }

func (e Error) Error() string {
	switch e.Code {
	case "invalid-request", "not-found", "instance-mismatch", "identity-kind-conflict", "unrepresentable-resource", "unavailable", "export-round-trip-conflict",
		"stale-plan", "plan-expired", "idempotency-conflict", "resource-in-use", "resource-conflict", "apply-conflict":
		return e.Code
	default:
		return "unavailable"
	}
}

// RepresentationRefusal says why a bundle cannot hold what is configured here.
// Its cause may name a group, never a serial number.
type RepresentationRefusal struct{ cause string }

func (r RepresentationRefusal) Error() string { return r.cause }

// Unwrap keeps the refusal's code for a caller that reports only that.
func (r RepresentationRefusal) Unwrap() error { return failure("unrepresentable-resource") }

func invalid() error            { return Error{Code: "invalid-request"} }
func failure(code string) error { return Error{Code: code} }

type File struct {
	Path    string
	Content []byte
	Symlink bool
}
type Input struct {
	Root  File
	Files []File
}
type Scope struct {
	Mode  string   `json:"mode"`
	Kinds []string `json:"kinds,omitempty"`
	Keys  []string `json:"keys,omitempty"`
}
type Fleet struct {
	APIVersion     string        `json:"apiVersion"`
	Kind           string        `json:"kind"`
	Instance       string        `json:"instance"`
	SourceRevision string        `json:"sourceRevision"`
	Scope          Scope         `json:"scope"`
	Resources      []ResourceRef `json:"resources"`
	Adopt          []AdoptRef    `json:"adopt,omitempty"`
}

// AdoptRef binds one existing group or assignment to a key declared in
// the same bundle. From is imported-<kind>-<id>, as export writes it for a group
// no apply has bound. It names a live identity, so it belongs in a plan for one
// installation and never in Git.
type AdoptRef struct {
	Key  string `json:"key"`
	From string `json:"from"`
}
type ResourceRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Resource struct {
	APIVersion   string          `json:"apiVersion"`
	Kind         string          `json:"kind"`
	Key          string          `json:"key"`
	DesiredState string          `json:"desiredState"`
	Spec         json.RawMessage `json:"spec,omitempty"`
}
type Document struct {
	Path      string
	Resource  Resource
	Canonical []byte
}
type ValidatedBundle struct {
	Fleet        Fleet
	Documents    []Document
	Root         []byte
	Files        []File
	BundleDigest string
}

// LiveResource is a loader-attested resource. Canonical is the closed, present
// resource except for a non-portable static group observed solely for deletion.
// The planner deliberately has no storage or query seam to refresh this evidence.
type LiveResource struct {
	OwnershipObservation []byte
	Path                 string
	Kind                 string
	Key                  string
	Revision             uint64
	Canonical            []byte
	// deleteObservation binds the exact group identity and roster to the
	// snapshot without exposing a non-portable before document.
	deleteObservation []byte
	// witness binds state the document does not show to the observed digest.
	witness string
	// adopting marks an unbound group this bundle binds to Key.
	adopting bool
	// withdrawn marks a bound assignment since removed from its group, or an ADE
	// definition Apple holds no usable profile for. Canonical is then the last one.
	withdrawn bool
	// ID is the internal domain identifier apply mutates. It never appears
	// in canonical resource bytes or plan output.
	ID string
}
type Observation struct {
	Class                string
	Kind                 string
	Key                  string
	Exists               bool
	ObservedRevision     *uint64
	CanonicalObservation []byte
}
type Snapshot struct {
	Instance     string
	Scope        Scope
	GeneratedAt  time.Time
	Resources    []LiveResource
	Dependencies []Observation
	// assignments holds the resolved target of each desired profile assignment.
	assignments map[string]assignmentTarget
	// rosters holds the devices named by each desired static group's serials.
	rosters map[string]groups.SerialRoster
	// appRemovals holds the apps each entry takes off devices. appExits holds
	// the ones that apply has to uninstall itself.
	appRemovals map[string][]PlanAppRemoval
	appExits    []appsbooks.StaticGroupExit
	// software holds the resolved target of each package and App Store assignment.
	software map[string]softwareTarget
	// notes holds what the plan says about an entry beside its documents.
	notes map[string][]string
}
type Limits struct{ MaximumTargets int }

// ServerLimits is the roster bound every serving and offline composition uses.
func ServerLimits() Limits {
	return Limits{MaximumTargets: int(fleetBounds.StaticGroupMembers)} // #nosec G115 -- limits authority bounds the count far below MaxInt.
}

type Codec struct{ Limits Limits }
type Planner struct{}
type Plan struct {
	APIVersion          string      `json:"apiVersion"`
	Instance            string      `json:"instance"`
	SourceRevision      string      `json:"sourceRevision"`
	Scope               Scope       `json:"scope"`
	BundleDigest        string      `json:"bundleDigest"`
	ObservedStateDigest string      `json:"observedStateDigest"`
	GeneratedAt         string      `json:"generatedAt"`
	ExpiresAt           string      `json:"expiresAt"`
	Entries             []PlanEntry `json:"entries"`
	PlanDigest          string      `json:"planDigest"`
}
type PlanEntry struct {
	// RemovedEntries is derived from digest-bound Before/After documents.
	// Saved-plan consumers must ValidatePlanRemovals before displaying this summary.
	RemovedEntries []brewEntry `json:"removedEntries,omitempty"`
	// Members is set for a static group named by serial number, and is digest-bound.
	Members *PlanMembers `json:"members,omitempty"`
	// Notes are the Note codes that apply to this entry, and are digest-bound.
	Notes            []string `json:"notes,omitempty"`
	Path             string   `json:"path"`
	Kind             string   `json:"kind"`
	Key              string   `json:"key"`
	Action           string   `json:"action"`
	Before           []byte   `json:"before"`
	After            []byte   `json:"after"`
	ObservedRevision *uint64  `json:"observedRevision"`
}
