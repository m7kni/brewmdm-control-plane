// Package baseline holds the portable, versioned macOS configuration baseline:
// a manifest of intent for the laptop and unattended-server templates that is
// kept apart from tenant values and raw profile bytes.
//
// A manifest revision is immutable. Its content digest is pinned in the
// append-only published_revisions.lock and Current refuses a manifest whose
// bytes no longer match the pinned digest, so changing a row without minting a new revision fails.
// Tenant values (bundle and team identifiers, code requirements, addresses,
// credential references) live only in a Binding and never in a Manifest.
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ManifestFormat versions the manifest document shape.
const ManifestFormat = "brewmdm.macos-baseline.v1"

// Template is the cohort role a row applies to.
type Template string

const (
	TemplateLaptop Template = "laptop"
	TemplateServer Template = "server"
)

// Templates lists every template in canonical order.
var Templates = []Template{TemplateLaptop, TemplateServer}

func (t Template) valid() bool { return t == TemplateLaptop || t == TemplateServer }

// Disposition is the single authoring outcome of a row.
type Disposition string

const (
	DispositionSupported       Disposition = "supported"
	DispositionScopedException Disposition = "scoped-exception"
	DispositionUnsupported     Disposition = "unsupported"
)

// Route is how a supported row reaches a device.
type Route string

const (
	RouteProfile     Route = "profile"
	RouteDeclaration Route = "declaration"
	RouteNone        Route = "none"
)

// Desired is what a scoped exception asks for in place of the generic row.
type Desired string

const (
	DesiredAbsent  Desired = "absent"
	DesiredReduced Desired = "reduced"
)

// Prerequisite kinds a row may declare. Blocking prerequisites refuse
// publication when unmet; user-session yields a pending outcome instead.
const (
	PrereqInstalledApp = "installed-app"
	PrereqTeamIdentity = "team-identity"
	PrereqCodeIdentity = "code-identity"
	PrereqUserSession  = "user-session"
)

// Placeholders is the closed set of tenant-binding placeholder names a row may
// reference. A value bound to one never enters a manifest, export or diff.
var Placeholders = []string{
	"<bundle-id>",
	"<certificate-ref>",
	"<code-requirement>",
	"<containing-app-bundle-id>",
	"<credential-ref>",
	"<extension-bundle-id>",
	"<private-domain>",
	"<private-path>",
	"<profile-id>",
	"<server-address>",
	"<team-id>",
	"<tenant-value>",
	"<third-party-domain>",
}

func isPlaceholder(name string) bool { return slices.Contains(Placeholders, name) }

// TypedPPPCGrants marks the privacy Services key: its only source is the
// binding's typed PPPC grants, never a free-form bound value.
const TypedPPPCGrants = "pppc-grants"

// EditorCustomPreference marks a row whose payload type has no generated type:
// a third-party preference domain or payload type, bound per tenant as a
// placeholder and validated with the bounded custom-preference validator. The
// row kind is limited to the endpoint-security families (see
// customPreferenceFamilies); its one key carries the whole dictionary as a
// bound JSON object, so no third-party key name is committed.
const EditorCustomPreference = "custom-preference"

// CustomPreferenceKey is the single key path of a custom-preference row.
const CustomPreferenceKey = "PreferenceDictionary"

// KeyIntent is one payload key the row manages. Exactly one of Placeholder,
// Typed, Bool or Int is set: a generic product value is a literal, a tenant
// value is a placeholder bound per tenant, and a typed key is built only from
// validated typed binding records.
type KeyIntent struct {
	Path        string `json:"path"`
	Placeholder string `json:"placeholder,omitempty"`
	Typed       string `json:"typed,omitempty"`
	Bool        *bool  `json:"bool,omitempty"`
	Int         *int64 `json:"int,omitempty"`
}

// Exception records an intentional, owned deviation for one cohort.
type Exception struct {
	Owner   string   `json:"ownedBy"`
	Reason  string   `json:"reason"`
	Cohort  Template `json:"cohort"`
	Review  string   `json:"review"`
	Desired Desired  `json:"desired"`
}

// Unsupported names the missing platform grant or product capability.
type Unsupported struct {
	Missing string `json:"missing"`
	Reason  string `json:"reason"`
}

// Row is one assessed family for one template.
type Row struct {
	Key            string      `json:"key"`
	Family         string      `json:"family"`
	Template       Template    `json:"template"`
	Disposition    Disposition `json:"disposition"`
	Route          Route       `json:"route"`
	PayloadType    string      `json:"payloadType,omitempty"`
	SchemaSelector string      `json:"schemaSelector,omitempty"`
	Channel        string      `json:"channel,omitempty"`
	Scope          string      `json:"scope,omitempty"`
	Enrollment     string      `json:"enrollment,omitempty"`
	OSFloor        string      `json:"osFloor,omitempty"`
	Supervised     bool        `json:"supervised,omitempty"`
	Editor         string      `json:"editor,omitempty"`
	Evidence       string      `json:"evidence"`
	Keys           []KeyIntent `json:"keys,omitempty"`
	Prerequisites  []string    `json:"prerequisites,omitempty"`
	// Requires lists placeholders a prerequisite needs that are not payload
	// keys, such as the containing app whose installation is checked.
	Requires    []string     `json:"requires,omitempty"`
	Exception   *Exception   `json:"exception,omitempty"`
	Unsupported *Unsupported `json:"unsupported,omitempty"`
}

// Delivers reports whether the row emits a payload for its template.
func (r Row) Delivers() bool {
	switch r.Disposition {
	case DispositionSupported:
		return true
	case DispositionScopedException:
		return r.Exception != nil && r.Exception.Desired == DesiredReduced
	default:
		return false
	}
}

// PlaceholderNames returns the sorted, unique placeholders the row needs bound.
func (r Row) PlaceholderNames() []string {
	var names []string
	if isPlaceholder(r.PayloadType) {
		names = append(names, r.PayloadType)
	}
	for _, key := range r.Keys {
		if key.Placeholder != "" && !slices.Contains(names, key.Placeholder) {
			names = append(names, key.Placeholder)
		}
	}
	for _, placeholder := range r.Requires {
		if !slices.Contains(names, placeholder) {
			names = append(names, placeholder)
		}
	}
	slices.Sort(names)
	return names
}

func (r Row) hasPrerequisite(kind string) bool { return slices.Contains(r.Prerequisites, kind) }

// Manifest is one immutable baseline revision.
type Manifest struct {
	Format   string `json:"format"`
	Revision string `json:"revision"`
	Rows     []Row  `json:"rows"`
}

var (
	revisionPattern = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}$`)
	digestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// canonical returns a deep copy with rows in key order.
func (m Manifest) canonical() Manifest {
	out := Manifest{Format: m.Format, Revision: m.Revision, Rows: make([]Row, len(m.Rows))}
	for i, row := range m.Rows {
		row.Keys = slices.Clone(row.Keys)
		row.Prerequisites = slices.Clone(row.Prerequisites)
		row.Requires = slices.Clone(row.Requires)
		if row.Exception != nil {
			exception := *row.Exception
			row.Exception = &exception
		}
		if row.Unsupported != nil {
			unsupported := *row.Unsupported
			row.Unsupported = &unsupported
		}
		out.Rows[i] = row
	}
	slices.SortFunc(out.Rows, func(a, b Row) int { return strings.Compare(a.Key, b.Key) })
	return out
}

// Digest is the content digest of the canonical manifest encoding.
func (m Manifest) Digest() (string, error) {
	encoded, err := json.Marshal(m.canonical())
	if err != nil {
		return "", fmt.Errorf("encode baseline manifest: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Row returns the row with key.
func (m Manifest) Row(key string) (Row, bool) {
	for _, row := range m.Rows {
		if row.Key == key {
			return row, true
		}
	}
	return Row{}, false
}

// RowsFor returns the template's rows in key order.
func (m Manifest) RowsFor(template Template) []Row {
	var rows []Row
	for _, row := range m.canonical().Rows {
		if row.Template == template {
			rows = append(rows, row)
		}
	}
	return rows
}

// Current returns the current published revision after proving its bytes still
// match the registered digest and that it passes manifest validation.
func Current() (Manifest, error) {
	return Published(currentRevision)
}

// Published returns one registered revision, verified against its digest.
func Published(revision string) (Manifest, error) {
	build, ok := revisionBuilders[revision]
	want, registered := publishedDigest(revision)
	if !ok || !registered {
		return Manifest{}, fmt.Errorf("baseline revision %q is not published", revision)
	}
	manifest := build()
	got, err := manifest.Digest()
	if err != nil {
		return Manifest{}, err
	}
	if got != want {
		return Manifest{}, fmt.Errorf("baseline revision %q content changed without a new revision", revision)
	}
	if problems := ValidateManifest(manifest); len(problems) > 0 {
		return Manifest{}, fmt.Errorf("baseline revision %q is invalid: %s", revision, problems[0])
	}
	return manifest, nil
}
