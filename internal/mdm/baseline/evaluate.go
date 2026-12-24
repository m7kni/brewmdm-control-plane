package baseline

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Outcome classifies a refusal for the owner preview.
type Outcome string

const (
	// OutcomeRefused blocks publication until the row or binding is corrected.
	OutcomeRefused Outcome = "refused"
	// OutcomeUnsupportedGrant names a grant macOS gives no MDM path for.
	OutcomeUnsupportedGrant Outcome = "unsupported-grant"
	// OutcomeUserActionRequired names a grant only the user can complete.
	OutcomeUserActionRequired Outcome = "user-action-required"
)

// Refusal is one precise, value-free reason a row cannot be published.
// Detail is drawn only from closed sets (placeholder names, Apple service
// names); it never carries a bound value.
type Refusal struct {
	Row     string  `json:"row"`
	Target  string  `json:"target"`
	Reason  string  `json:"reason"`
	Detail  string  `json:"detail,omitempty"`
	Outcome Outcome `json:"outcome"`
}

// identityReasons are validateIdentity's codes; a receiver failure is the same
// code with a "receiver-" prefix.
var identityReasons = []string{
	"code-identity-ambiguous", "code-identity-stale", "code-identity-unobserved",
	"code-requirement-identifier-mismatch", "code-requirement-malformed", "code-requirement-mismatch",
	"code-requirement-missing", "code-requirement-team-mismatch", "identity-identifier-invalid", "identity-type-invalid",
}

// refusalReasons is the closed vocabulary a refusal reason may use.
var refusalReasons = func() map[string]bool {
	reasons := map[string]bool{}
	for _, reason := range []string{
		"binding-ambiguous", "binding-missing", "binding-unexpected", "channel-mismatch",
		"custom-preference-domain-invalid", "custom-preference-validator-unavailable", "custom-preference-values-invalid", "not-legal-for-target",
		"pppc-authorization-invalid", "pppc-authorization-not-in-service-range", "pppc-grant-not-available-to-mdm",
		"pppc-grant-requires-user-consent", "pppc-grant-unexpected", "pppc-grants-missing", "pppc-receiver-identity-forbidden",
		"pppc-receiver-identity-required", "pppc-service-unknown", "pppc-service-unsupported-on-target",
		"prerequisite-app-ambiguous", "prerequisite-app-missing", "prerequisite-team-mismatch", "prerequisite-team-missing",
		"scope-mismatch", "target-invalid",
	} {
		reasons[reason] = true
	}
	for _, reason := range identityReasons {
		reasons[reason] = true
		reasons["receiver-"+reason] = true
	}
	return reasons
}()

// safe reports whether every refusal field is drawn from its closed set.
func (r Refusal) safe(rowKey string) bool {
	if r.Row != rowKey || !refusalReasons[r.Reason] {
		return false
	}
	switch r.Outcome {
	case OutcomeRefused, OutcomeUnsupportedGrant, OutcomeUserActionRequired:
	default:
		return false
	}
	if r.Target != "binding" && r.Target != "" {
		template, channel, ok := strings.Cut(r.Target, "/")
		if !ok || !Template(template).valid() || (channel != "device" && channel != "user") {
			return false
		}
	}
	if r.Detail == "" || isPlaceholder(r.Detail) || r.Detail == "device" || r.Detail == "user" || r.Detail == "system" {
		return true
	}
	_, known := pppcAuthorizations(r.Detail)
	return known
}

func (s State) known() bool {
	switch s {
	case StateDesired, StateReduced, StateExcluded, StateUnsupported, StatePendingUserSession, StateBlocked:
		return true
	}
	return false
}

func (r Refusal) Error() string {
	message := fmt.Sprintf("baseline row %s (%s): %s", r.Row, r.Target, r.Reason)
	if r.Detail != "" {
		message += " " + r.Detail
	}
	return message + " [" + string(r.Outcome) + "]"
}

// State is the evaluated effective-state category of a row. None of these
// claims installation: device-produced evidence is a separate observation.
type State string

const (
	StateDesired            State = "desired-not-observed"
	StateReduced            State = "reduced-not-observed"
	StateExcluded           State = "excluded"
	StateUnsupported        State = "unsupported-not-effective"
	StatePendingUserSession State = "pending-user-session"
	StateBlocked            State = "blocked"
)

// BoundValue is one tenant value for one row placeholder.
type BoundValue struct {
	Row         string `json:"row"`
	Placeholder string `json:"placeholder"`
	Value       string `json:"value"`
}

// Binding is one tenant-binding revision: every private value the manifest
// refers to by placeholder. It is never exported.
type Binding struct {
	Revision int64        `json:"revision"`
	Values   []BoundValue `json:"values"`
	PPPC     []PPPCGrant  `json:"pppc"`
}

func (b Binding) digest() (string, error) {
	canonical := Binding{Revision: b.Revision, Values: slices.Clone(b.Values), PPPC: slices.Clone(b.PPPC)}
	slices.SortFunc(canonical.Values, func(x, y BoundValue) int {
		return strings.Compare(x.Row+"\x00"+x.Placeholder+"\x00"+x.Value, y.Row+"\x00"+y.Placeholder+"\x00"+y.Value)
	})
	slices.SortFunc(canonical.PPPC, func(x, y PPPCGrant) int {
		return strings.Compare(grantSortKey(x), grantSortKey(y))
	})
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", errors.New("encode baseline binding")
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// grantSortKey is a total order over every grant field, receiver included.
func grantSortKey(grant PPPCGrant) string {
	encoded, err := json.Marshal(grant)
	if err != nil {
		return ""
	}
	return string(encoded)
}

func (b Binding) value(row, placeholder string) (string, int) {
	var found string
	count := 0
	for _, bound := range b.Values {
		if bound.Row == row && bound.Placeholder == placeholder {
			found = bound.Value
			count++
		}
	}
	return found, count
}

// InstalledApp is a device-reported installed application identity.
type InstalledApp struct {
	BundleID string
	TeamID   string
}

// DeviceFacts are the target Mac's observed prerequisites.
type DeviceFacts struct {
	InstalledApps []InstalledApp
	Observed      []ObservedCode
	UserSession   bool
}

// Inputs is one target Mac's evaluation request.
type Inputs struct {
	Template Template
	// Device is the device-channel target. User is the user-channel target and
	// is nil when the Mac has no user channel (an unattended server).
	Device   schema.Target
	User     *schema.Target
	Facts    DeviceFacts
	Evidence map[string][]string
}

// RowResult is one row's evaluated outcome.
type RowResult struct {
	Row         string
	Family      string
	Disposition Disposition
	State       State
	Refusals    []Refusal
	Evidence    []string
}

// Evaluation is a revision-consistent preview of one template on one Mac.
type Evaluation struct {
	Template         Template
	ManifestRevision string
	ManifestDigest   string
	BindingRevision  int64
	bindingDigest    string
	rows             []RowResult
	refusalCount     int
	// sealed is set only by Evaluate. Export refuses an Evaluation that was
	// assembled by hand, however well its identity fields match.
	sealed bool
}

// Rows returns a copy of the evaluated rows.
func (e Evaluation) Rows() []RowResult {
	rows := make([]RowResult, len(e.rows))
	for i, row := range e.rows {
		row.Refusals = slices.Clone(row.Refusals)
		row.Evidence = slices.Clone(row.Evidence)
		rows[i] = row
	}
	return rows
}

// ErrEvidenceID refuses an evidence identifier that is not a redacted id.
var ErrEvidenceID = errors.New("baseline evidence id is not a redacted identifier")

// ErrPreviewStale refuses a publish whose manifest or binding changed since preview.
var ErrPreviewStale = errors.New("baseline preview is stale: manifest or binding changed since preview")

// ErrNotPublishable refuses a preview token for an evaluation with refusals.
var ErrNotPublishable = errors.New("baseline evaluation has refusals and cannot be published")

var evidencePattern = regexp.MustCompile(`^ev-[0-9a-f]{16}$`)

// Refusals returns every refusal in row order.
func (e Evaluation) Refusals() []Refusal {
	var refusals []Refusal
	for _, row := range e.rows {
		refusals = append(refusals, row.Refusals...)
	}
	return refusals
}

// Publishable reports whether no row refused.
// The refusal count is fixed when Evaluate runs, so dropping rows from an
// evaluation can never make a refused preview publishable.
func (e Evaluation) Publishable() bool {
	return e.ManifestDigest != "" && e.refusalCount == 0 && len(e.Refusals()) == 0
}

func previewToken(manifestRevision, manifestDigest string, template Template, bindingRevision int64, bindingDigest string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{"brewmdm.macos-baseline.preview.v1", manifestRevision, manifestDigest, string(template), strconv.FormatInt(bindingRevision, 10), bindingDigest}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// PreviewToken binds a publishable preview to the manifest digest and the
// binding revision and digest it evaluated. A refused evaluation has none.
func (e Evaluation) PreviewToken() (string, error) {
	if !e.Publishable() {
		return "", ErrNotPublishable
	}
	return previewToken(e.ManifestRevision, e.ManifestDigest, e.Template, e.BindingRevision, e.bindingDigest), nil
}

// CheckPublish refuses a publish unless the manifest and binding are exactly
// those the preview token evaluated.
func CheckPublish(token string, m Manifest, b Binding, template Template) error {
	manifestDigest, err := m.Digest()
	if err != nil {
		return err
	}
	bindingDigest, err := b.digest()
	if err != nil {
		return err
	}
	want := previewToken(m.Revision, manifestDigest, template, b.Revision, bindingDigest)
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(want)) != 1 {
		return ErrPreviewStale
	}
	return nil
}

// Evaluate validates one template of the manifest against a binding and one
// Mac's targets and facts. Refusals never fall back: an unknown target, an
// unbound placeholder, a missing prerequisite or a mismatched code identity
// blocks the row.
func Evaluate(m Manifest, b Binding, in Inputs) (Evaluation, error) {
	if !in.Template.valid() {
		return Evaluation{}, errors.New("baseline template is unknown")
	}
	if problems := ValidateManifest(m); len(problems) > 0 {
		return Evaluation{}, fmt.Errorf("baseline manifest is invalid: %s", problems[0])
	}
	manifestDigest, err := m.Digest()
	if err != nil {
		return Evaluation{}, err
	}
	bindingDigest, err := b.digest()
	if err != nil {
		return Evaluation{}, err
	}
	for key, ids := range in.Evidence {
		if row, ok := m.Row(key); !ok || row.Template != in.Template {
			return Evaluation{}, ErrEvidenceID
		}
		for _, id := range ids {
			if !evidencePattern.MatchString(id) {
				return Evaluation{}, ErrEvidenceID
			}
		}
	}
	evaluation := Evaluation{Template: in.Template, ManifestRevision: m.Revision, ManifestDigest: manifestDigest, BindingRevision: b.Revision, bindingDigest: bindingDigest}
	rows := m.RowsFor(in.Template)
	unexpected := unexpectedBindings(rows, b)
	for _, row := range rows {
		result := RowResult{Row: row.Key, Family: row.Family, Disposition: row.Disposition, Evidence: slices.Sorted(slices.Values(in.Evidence[row.Key]))}
		switch {
		case row.Disposition == DispositionUnsupported:
			result.State = StateUnsupported
		case row.Disposition == DispositionScopedException && row.Exception.Desired == DesiredAbsent:
			result.State = StateExcluded
		default:
			result.State, result.Refusals = evaluateDelivering(row, b, in)
		}
		result.Refusals = append(result.Refusals, unexpected[row.Key]...)
		if len(result.Refusals) > 0 {
			result.State = StateBlocked
		}
		evaluation.rows = append(evaluation.rows, result)
	}
	if extra := unexpected[""]; len(extra) > 0 {
		evaluation.rows = append(evaluation.rows, RowResult{Row: "binding", Family: "binding", State: StateBlocked, Refusals: extra})
	}
	evaluation.refusalCount = len(evaluation.Refusals())
	evaluation.sealed = true
	return evaluation, nil
}

// unexpectedBindings refuses any bound value or grant the template's
// delivering rows do not declare, so a binding cannot smuggle extra payload.
// A binding is per template; a value for another template's row is refused.
func unexpectedBindings(rows []Row, b Binding) map[string][]Refusal {
	inTemplate := map[string]Row{}
	for _, row := range rows {
		inTemplate[row.Key] = row
	}
	out := map[string][]Refusal{}
	refuse := func(key, reason string) {
		// The key is tenant-supplied: it is echoed only when it is a row of
		// this template, otherwise the refusal attaches to the binding itself.
		if _, ok := inTemplate[key]; !ok {
			key = ""
		}
		out[key] = append(out[key], Refusal{Row: keyOrBinding(key), Target: "binding", Reason: reason, Outcome: OutcomeRefused})
	}
	for _, bound := range b.Values {
		row, ok := inTemplate[bound.Row]
		if !ok || !row.Delivers() || !slices.Contains(row.PlaceholderNames(), bound.Placeholder) {
			refuse(bound.Row, "binding-unexpected")
		}
	}
	for _, grant := range b.PPPC {
		row, ok := inTemplate[grant.Row]
		if !ok || !row.Delivers() || !row.hasPrerequisite(PrereqCodeIdentity) {
			refuse(grant.Row, "pppc-grant-unexpected")
		}
	}
	return out
}

func keyOrBinding(key string) string {
	if key == "" {
		return "binding"
	}
	return key
}

func evaluateDelivering(row Row, b Binding, in Inputs) (State, []Refusal) {
	state := StateDesired
	if row.Disposition == DispositionScopedException {
		state = StateReduced
	}
	var refusals []Refusal
	targetLabel := string(row.Template) + "/" + row.Channel
	refuse := func(reason, detail string, outcome Outcome) {
		refusals = append(refusals, Refusal{Row: row.Key, Target: targetLabel, Reason: reason, Detail: detail, Outcome: outcome})
	}
	for _, placeholder := range row.PlaceholderNames() {
		value, count := b.value(row.Key, placeholder)
		switch {
		case count == 0 || value == "":
			refuse("binding-missing", placeholder, OutcomeRefused)
		case count > 1:
			refuse("binding-ambiguous", placeholder, OutcomeRefused)
		}
	}
	var target schema.Target
	switch row.Channel {
	case "device":
		target = in.Device
	case "user":
		if in.User == nil {
			return StatePendingUserSession, refusals
		}
		target = *in.User
	}
	if err := schema.ValidateTarget(target); err != nil || target.OS != "macOS" {
		refuse("target-invalid", "", OutcomeRefused)
		return StateBlocked, refusals
	}
	if target.Channel != row.Channel {
		refuse("channel-mismatch", row.Channel, OutcomeRefused)
		return StateBlocked, refusals
	}
	if target.Scope != row.Scope {
		refuse("scope-mismatch", row.Scope, OutcomeRefused)
	}
	if err := validateAgainstSchema(row, target); err != nil {
		refuse("not-legal-for-target", "", OutcomeRefused)
	}
	if row.Editor == EditorCustomPreference {
		if reason, detail := checkCustomPreference(row, b); reason != "" {
			refuse(reason, detail, OutcomeRefused)
		}
	}
	if row.hasPrerequisite(PrereqInstalledApp) || row.hasPrerequisite(PrereqTeamIdentity) {
		bundle, bundleCount := b.value(row.Key, "<containing-app-bundle-id>")
		team, teamCount := b.value(row.Key, "<team-id>")
		switch {
		case row.hasPrerequisite(PrereqInstalledApp) && bundleCount == 1:
			app, found := installedApp(in.Facts.InstalledApps, bundle)
			switch {
			case found == appMissing:
				refuse("prerequisite-app-missing", "<containing-app-bundle-id>", OutcomeRefused)
			case found == appAmbiguous:
				refuse("prerequisite-app-ambiguous", "<containing-app-bundle-id>", OutcomeRefused)
			case row.hasPrerequisite(PrereqTeamIdentity) && teamCount == 1 && app.TeamID != team:
				refuse("prerequisite-team-mismatch", "<team-id>", OutcomeRefused)
			}
		case !row.hasPrerequisite(PrereqInstalledApp) && teamCount == 1:
			if !slices.ContainsFunc(in.Facts.InstalledApps, func(app InstalledApp) bool { return app.TeamID == team }) {
				refuse("prerequisite-team-missing", "<team-id>", OutcomeRefused)
			}
		}
	}
	if row.hasPrerequisite(PrereqCodeIdentity) {
		grants := 0
		for _, grant := range b.PPPC {
			if grant.Row != row.Key {
				continue
			}
			grants++
			if reason, detail, outcome := validatePPPCGrant(grant, target, in.Facts.Observed, b.Revision); reason != "" {
				refuse(reason, detail, outcome)
			}
		}
		if grants == 0 {
			refuse("pppc-grants-missing", "", OutcomeRefused)
		}
	}
	if len(refusals) > 0 {
		return StateBlocked, refusals
	}
	if row.hasPrerequisite(PrereqUserSession) && !in.Facts.UserSession {
		return StatePendingUserSession, nil
	}
	return state, nil
}

type appFact int

const (
	appMissing appFact = iota
	appFound
	appAmbiguous
)

// installedApp finds the reported app. Duplicate reports that disagree on the
// signing team are ambiguous and never resolved by first match.
func installedApp(apps []InstalledApp, bundle string) (InstalledApp, appFact) {
	var found InstalledApp
	state := appMissing
	for _, app := range apps {
		if app.BundleID != bundle {
			continue
		}
		if state == appFound && app.TeamID != found.TeamID {
			return InstalledApp{}, appAmbiguous
		}
		found, state = app, appFound
	}
	return found, state
}
