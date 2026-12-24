package softwareupdate

import (
	"slices"
	"sort"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// Preview is the read-only effective update view. Nothing here is a declaration
// or a command; it explains what the already-published policies resolve to.
type Preview struct {
	AsOf      time.Time      `json:"asOf"`
	Complete  bool           `json:"complete"`
	Catalogue CatalogueState `json:"catalogue"`
	Policies  []PolicyView   `json:"policies"`
	Roles     []RoleView     `json:"roles"`
	Devices   []DeviceView   `json:"devices"`
	// Latest is each cohort's enforce-latest intent resolved against the same
	// catalogue and clock and the cohort's own devices: one hardware group per
	// highest installable OS version, each with its specific version, its source
	// release date, the delay and the deadline, or why it is held, retained,
	// pending or unresolved, plus the devices no group could place.
	Latest []RoleLatestResolution `json:"latest"`
}

// CatalogueState is "current" when a snapshot exists and the latest reserved
// poll succeeded, "unknown" when it failed or has not completed, and
// "unavailable" when there is none. No age threshold is invented;
// fetchedAt is reported so the reader can judge age.
type CatalogueState struct {
	State         string     `json:"state"`
	FetchedAt     *time.Time `json:"fetchedAt"`
	LastErrorCode *string    `json:"lastErrorCode"`
}

// PolicyRef names one published policy revision. A device carries the revision
// in effect on it, which can differ from the workload's current desired head
// after an audited override retained the prior state.
type PolicyRef struct {
	WorkloadID string `json:"workloadId"`
	RevisionID string `json:"revisionId"`
}
type PolicyView struct {
	WorkloadID      string             `json:"workloadId"`
	RevisionID      string             `json:"revisionId"`
	Head            bool               `json:"head"`
	Revision        string             `json:"revision"`
	DeclarationID   string             `json:"declarationId"`
	Identifier      string             `json:"identifier"`
	DeclarationType string             `json:"declarationType"`
	Kind            string             `json:"kind"`
	Valid           bool               `json:"valid"`
	Roles           []string           `json:"roles"`
	IncludeGroups   []string           `json:"includeGroups"`
	ExcludeGroups   []string           `json:"excludeGroups"`
	Enforcement     *EnforcementPolicy `json:"enforcement"`
	Settings        *SettingsPolicy    `json:"settings"`
	DeviceCount     int                `json:"deviceCount"`
}
type BootstrapCounts struct {
	NotRequired int `json:"notRequired"`
	Escrowed    int `json:"escrowed"`
	Missing     int `json:"missing"`
	Unknown     int `json:"unknown"`
}
type RoleView struct {
	Role                     string          `json:"role"`
	DeviceCount              int             `json:"deviceCount"`
	DelayDays                []int64         `json:"delayDays"`
	DelayUnspecified         int             `json:"delayUnspecified"`
	DelayUnknown             int             `json:"delayUnknown"`
	DelayPerClass            int             `json:"delayPerClass"`
	DelayNotApplicable       int             `json:"delayNotApplicable"`
	Deadlines                []string        `json:"deadlines"`
	EnforcementConflicts     int             `json:"enforcementConflicts"`
	NotificationsEnabled     int             `json:"notificationsEnabled"`
	NotificationsSuppressed  int             `json:"notificationsSuppressed"`
	NotificationsUnspecified int             `json:"notificationsUnspecified"`
	NotificationsUnknown     int             `json:"notificationsUnknown"`
	Bootstrap                BootstrapCounts `json:"bootstrap"`
}
type DeadlineView struct {
	LocalDateTime string `json:"localDateTime"`
	Basis         string `json:"basis"`
}
type EnforcementState struct {
	State    string      `json:"state"`
	Policies []PolicyRef `json:"policies"`
}
type OSView struct {
	State   string  `json:"state"`
	Version *string `json:"version"`
	Build   *string `json:"build"`
}
type ApplicabilityView struct {
	State           string   `json:"state"`
	Reason          string   `json:"reason"`
	TargetOSVersion *string  `json:"targetOSVersion"`
	CandidateBuilds []string `json:"candidateBuilds"`
}
type BootstrapView struct {
	State             string     `json:"state"`
	Required          *bool      `json:"required"`
	Escrowed          bool       `json:"escrowed"`
	EscrowValidity    string     `json:"escrowValidity"`
	BlocksEnforcement bool       `json:"blocksEnforcement"`
	ObservedAt        *time.Time `json:"observedAt"`
}

// TargetView preserves each effective target's own deadline and evidence.
type TargetView struct {
	Policy             PolicyRef         `json:"policy"`
	TargetOSVersion    string            `json:"targetOSVersion"`
	TargetBuildVersion *string           `json:"targetBuildVersion"`
	Deadline           DeadlineView      `json:"deadline"`
	Applicability      ApplicabilityView `json:"applicability"`
}

// BehaviourView states which update behaviours are in force on one device. The
// two fields are independent: hiding the interactive reminder never switches
// enforcement off, and a reminder setting alone enforces nothing.
//
// Enforcement is "active" (one or more readable targets), "none", "conflict"
// (two enforcements for one target) or "unknown" (an unreadable policy).
// Notifications describes the enforcement notifications the settings choose:
// "all"; "final-hour-and-restart-countdown" when the settings hide the rest
// (the pinned Apple schema: false shows only the notification one hour before
// the deadline and the restart countdown); "unspecified" when the settings are
// silent; "not-applicable" when no enforcement exists, because the setting only
// governs enforcement notifications; "conflict" and "unknown" as for the policy.
type BehaviourView struct {
	Enforcement   string `json:"enforcement"`
	Notifications string `json:"notifications"`
}
type DeviceView struct {
	Targets    []TargetView `json:"targets"`
	DelayState string       `json:"delayState"`
	// Deferrals are the deferral periods of the single settings policy in effect.
	// DelayState is "configured" when every per-class period that is set agrees (DelayDays
	// is then that period), "per-class" when per-class periods are set otherwise,
	// and "not-applicable" when only the combined period is set (macOS ignores it).
	Deferrals *DeferralDays `json:"deferrals"`
	// DelayReason is set when the settings carry a combined period, which macOS
	// does not honour.
	DelayReason *string `json:"delayReason"`
	// OutsideCohort lists effective policies whose retained revision names roles
	// that exclude this device's role and has no explicit per-device inclusion
	// for it. It compares only the stored roles and exceptions of the revision in
	// effect: not the workload's current head, and not group membership. The
	// device moved cohort, or a refused change retained the earlier policy.
	OutsideCohort  []PolicyRef       `json:"outsideCohort"`
	Behaviour      BehaviourView     `json:"behaviour"`
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Role           string            `json:"role"`
	Policies       []PolicyRef       `json:"policies"`
	Enforcement    EnforcementState  `json:"enforcement"`
	Notifications  string            `json:"notifications"`
	DelayDays      *int64            `json:"delayDays"`
	Deadline       *DeadlineView     `json:"deadline"`
	OS             OSView            `json:"os"`
	Applicability  ApplicabilityView `json:"applicability"`
	BootstrapToken BootstrapView     `json:"bootstrapToken"`
	UpdateRefusal  string            `json:"updateRefusal,omitempty"`
	OSObservedAt   *time.Time        `json:"osObservedAt,omitempty"`
	InstallState   *Evidence[string] `json:"installState,omitempty"`

	// NeedsDeclarativeEnablement identifies a recoverable refusal without parsing its wording.
	NeedsDeclarativeEnablement bool `json:"needsDeclarativeEnablement,omitempty"`
}

type PolicyInput struct {
	RevisionID                                                       string
	Head                                                             bool
	WorkloadID, Revision, DeclarationID, Identifier, DeclarationType string
	Roles, IncludeGroups, ExcludeGroups                              []string
	// Exceptions are the workload's explicit per-device inclusions and
	// exclusions, keyed by device (enrolment) id. An inclusion overrides the
	// role selection, so the roles alone do not say who the policy targets.
	Exceptions map[string]bool
	Payload    []byte
}
type DeviceInput struct {
	ID, Name, Role string
	// LatestGroup is the Mac's winning explicit policy, not a hardware group.
	// With no matching override, the issued Role remains the default.
	LatestGroup             string
	UpdateRefusal           string
	Effective               []PolicyRef
	Facts                   *DeviceUpdateFacts
	BootstrapTokenRequired  *bool
	BootstrapFactObservedAt *time.Time
	BootstrapEscrowed       bool

	NeedsDeclarativeEnablement bool
}
type PreviewInput struct {
	Now                        time.Time
	Catalogue                  *Catalogue
	CatalogueFetchedAt         *time.Time
	CatalogueLastError         *string
	CatalogueCurrent           *bool
	BootstrapFactsMaxAge       time.Duration
	Policies                   []PolicyInput
	Devices                    []DeviceInput
	Complete                   bool
	Latest                     []RoleLatestInput
	MacLatestDeviceListPartial bool
}

// BuildPreview is pure. Missing or unreadable evidence is always reported as
// unknown; no state here is a prediction that an update will install.
func BuildPreview(in PreviewInput) Preview {
	result := Preview{AsOf: in.Now, Complete: in.Complete, Catalogue: CatalogueState{State: "unavailable"}, Policies: []PolicyView{}, Roles: []RoleView{}, Devices: []DeviceView{}, Latest: []RoleLatestResolution{}}
	if in.Catalogue != nil {
		result.Catalogue = CatalogueState{State: "current", FetchedAt: in.CatalogueFetchedAt, LastErrorCode: in.CatalogueLastError}
		if in.CatalogueLastError != nil || in.CatalogueCurrent == nil || !*in.CatalogueCurrent {
			result.Catalogue.State = "unknown"
		}
	}
	parsed := map[PolicyRef]Policy{}
	types := map[PolicyRef]string{}
	policyRoles := map[PolicyRef][]string{}
	policyExceptions := map[PolicyRef]map[string]bool{}
	for _, input := range in.Policies {
		types[PolicyRef{input.WorkloadID, input.RevisionID}] = input.DeclarationType
		policyRoles[PolicyRef{input.WorkloadID, input.RevisionID}] = input.Roles
		policyExceptions[PolicyRef{input.WorkloadID, input.RevisionID}] = input.Exceptions
		view := PolicyView{WorkloadID: input.WorkloadID, RevisionID: input.RevisionID, Head: input.Head, Revision: input.Revision, DeclarationID: input.DeclarationID, Identifier: input.Identifier, DeclarationType: input.DeclarationType, Kind: "unrecognised", Roles: nonNil(input.Roles), IncludeGroups: nonNil(input.IncludeGroups), ExcludeGroups: nonNil(input.ExcludeGroups)}
		if policy, err := ParsePolicy(input.DeclarationType, input.Payload); err == nil {
			parsed[PolicyRef{input.WorkloadID, input.RevisionID}] = policy
			view.Valid, view.Kind, view.Enforcement, view.Settings = true, string(policy.Kind), policy.Enforcement, policy.Settings
		}
		result.Policies = append(result.Policies, view)
	}
	counts := map[PolicyRef]int{}
	roles := map[string]*RoleView{}
	for _, name := range LatestRoles {
		roles[name] = &RoleView{Role: name, DelayDays: []int64{}, Deadlines: []string{}}
	}
	delays := map[string]map[int64]bool{}
	deadlines := map[string]map[string]bool{}
	for _, input := range in.Devices {
		device := buildDevice(in, input, parsed, types, policyRoles, policyExceptions)
		for _, ref := range device.Policies {
			counts[ref]++
		}
		result.Devices = append(result.Devices, device)
		role := roles[device.Role]
		if role == nil {
			role = &RoleView{Role: device.Role, DelayDays: []int64{}, Deadlines: []string{}}
			roles[device.Role] = role
		}
		if delays[device.Role] == nil {
			delays[device.Role], deadlines[device.Role] = map[int64]bool{}, map[string]bool{}
		}
		role.DeviceCount++
		if device.DelayState == "unknown" || device.DelayState == "conflict" {
			role.DelayUnknown++
		} else if device.DelayState == "per-class" {
			role.DelayPerClass++
		} else if device.DelayState == "not-applicable" {
			role.DelayNotApplicable++
		} else if device.DelayDays == nil {
			role.DelayUnspecified++
		} else {
			delays[device.Role][*device.DelayDays] = true
		}
		for _, target := range device.Targets {
			deadlines[device.Role][target.Deadline.LocalDateTime] = true
		}
		if device.Enforcement.State == "conflict" {
			role.EnforcementConflicts++
		}
		switch device.Notifications {
		case "enabled":
			role.NotificationsEnabled++
		case "suppressed":
			role.NotificationsSuppressed++
		case "unspecified":
			role.NotificationsUnspecified++
		case "unknown":
			role.NotificationsUnknown++
		}
		switch device.BootstrapToken.State {
		case "not-required":
			role.Bootstrap.NotRequired++
		case "escrowed":
			role.Bootstrap.Escrowed++
		case "missing":
			role.Bootstrap.Missing++
		case "not-applicable":
		default:
			role.Bootstrap.Unknown++
		}
	}
	for i := range result.Policies {
		result.Policies[i].DeviceCount = counts[PolicyRef{result.Policies[i].WorkloadID, result.Policies[i].RevisionID}]
	}
	for _, name := range append(slices.Clone(LatestRoles), "unknown") {
		role := roles[name]
		if role == nil {
			continue
		}
		for days := range delays[name] {
			role.DelayDays = append(role.DelayDays, days)
		}
		for deadline := range deadlines[name] {
			role.Deadlines = append(role.Deadlines, deadline)
		}
		sort.Slice(role.DelayDays, func(i, j int) bool { return role.DelayDays[i] < role.DelayDays[j] })
		sort.Strings(role.Deadlines)
		result.Roles = append(result.Roles, *role)
	}
	result.Latest = buildLatestPreview(in, result.Catalogue.State)
	if len(in.Latest) > 0 && len(result.Latest) != len(in.Latest) {
		result.Complete = false
	}
	for _, item := range result.Latest {
		if item.Error != "" {
			result.Complete = false
		}
	}
	return result
}

// buildLatestPreview resolves the enforce-latest intents only against a current
// catalogue. A stale, failed or missing one shows each cohort unresolved with the
// reason, never a fresh guess. A cohort with devices shows no target at all,
// since the role's one stored prior is not a target its hardware can all run.
func buildLatestPreview(in PreviewInput, catalogueState string) []RoleLatestResolution {
	if len(in.Latest) == 0 {
		return []RoleLatestResolution{}
	}
	catalogueUnavailable := in.Catalogue == nil || catalogueState != "current"
	inputs := make([]RoleLatestInput, 0, len(in.Latest))
	shown := make([]RoleLatestResolution, 0, len(in.Latest))
	for _, input := range in.Latest {
		if input.Devices == nil {
			input.Devices = latestDevices(in.Devices, input.Role)
		}
		if catalogueUnavailable || (in.MacLatestDeviceListPartial && input.Role != LatestIOSRole) {
			reason := "the update catalogue is " + catalogueState + ", so the target is not resolved"
			if !catalogueUnavailable {
				reason = "the device list is partial, so the target is not resolved"
			}
			shown = append(shown, RoleLatestResolution{Role: input.Role, Intent: input.Intent.Normalized(), Resolution: LatestResolution{State: LatestUnresolved, Reason: reason, Effective: unresolvedPrior(input)}, Groups: []LatestGroup{}, HeldDevices: []LatestHeldDevice{}})
			continue
		}
		inputs = append(inputs, input)
	}
	if len(inputs) > 0 {
		latest, err := ResolveLatestRoles(*in.Catalogue, in.Now, inputs)
		if err != nil {
			return []RoleLatestResolution{}
		}
		shown = append(shown, latest...)
	}
	sort.Slice(shown, func(i, j int) bool { return shown[i].Role < shown[j].Role })
	return shown
}

// latestDevices are the previewed devices of one cohort, as enforce-latest
// groups them: by the hardware identifier and OS version their reported facts
// carry. A device with no usable facts has neither, and so is held, never
// grouped on a guess. The list is non-nil even when the cohort has no device.
func latestDevices(devices []DeviceInput, role string) []LatestDevice {
	result := []LatestDevice{}
	for _, device := range devices {
		if latestDeviceScope(device) == role {
			result = append(result, latestDevice(device))
		}
	}
	return result
}

func latestDeviceScope(device DeviceInput) string {
	if device.Role != LatestIOSRole && device.LatestGroup != "" {
		return device.LatestGroup
	}
	return device.Role
}

func latestDevice(device DeviceInput) LatestDevice {
	item := LatestDevice{ID: device.ID, Refusal: device.UpdateRefusal}
	if device.Facts != nil {
		if document, err := validatedDocument(*device.Facts); err == nil {
			if hardware, err := hardwareItem(document, latestFamily(device.Role)); err == nil && hardware.State == "reported" && hardware.Value != nil {
				item.Hardware = *hardware.Value
			}
			if version, err := itemEvidence[string](document, "device.operating-system.version"); err == nil && version.State == "reported" && version.Value != nil {
				item.OSVersion = *version.Value
			}
		}
	}
	return item
}

func nonNilRefs(values []PolicyRef) []PolicyRef {
	if values == nil {
		return []PolicyRef{}
	}
	return values
}
func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
func buildDevice(in PreviewInput, input DeviceInput, parsed map[PolicyRef]Policy, types map[PolicyRef]string, policyRoles map[PolicyRef][]string, policyExceptions map[PolicyRef]map[string]bool) DeviceView {
	device := DeviceView{Targets: []TargetView{}, OutsideCohort: []PolicyRef{}, DelayState: "unspecified", ID: input.ID, Name: input.Name, Role: input.Role, Policies: nonNilRefs(input.Effective), Enforcement: EnforcementState{State: "none", Policies: []PolicyRef{}}, Notifications: "unspecified", OS: OSView{State: "unknown"}}
	mobile := device.Role == LatestIOSRole
	if mobile && (in.CatalogueCurrent == nil || !*in.CatalogueCurrent || in.CatalogueLastError != nil) {
		in.Catalogue = nil
	}
	if !slices.Contains(LatestRoles, device.Role) {
		device.Role = "unknown"
	}
	if input.Facts != nil {
		facts := *input.Facts
		facts.family = latestFamily(device.Role)
		input.Facts = &facts
	}
	device.UpdateRefusal = input.UpdateRefusal
	device.NeedsDeclarativeEnablement = input.NeedsDeclarativeEnablement
	var enforcing []PolicyRef
	var settings []*SettingsPolicy
	unreadable, unreadableSettings := false, false
	for _, ref := range input.Effective {
		policy, ok := parsed[ref]
		switch {
		case !ok:
			// An unreadable settings declaration is not an enforcement and must not
			// hide one. Any other type (an enforcement, an unrecognised software
			// update type, or a ref whose type is not known at all) cannot be
			// shown not to be an enforcement, so it leaves enforcement unknown.
			if types[ref] != SettingsDeclarationType {
				unreadable = true
			}
			if types[ref] != EnforcementDeclarationType {
				unreadableSettings = true
			}
		case policy.Kind == PolicyEnforcement:
			enforcing = append(enforcing, ref)
		case policy.Kind == PolicySettings:
			settings = append(settings, policy.Settings)
		}
	}
	var enforcement *EnforcementPolicy
	conflict := false
	for i, ref := range enforcing {
		p := parsed[ref].Enforcement
		device.Targets = append(device.Targets, TargetView{Policy: ref, TargetOSVersion: p.TargetOSVersion, TargetBuildVersion: p.TargetBuildVersion, Deadline: DeadlineView{LocalDateTime: p.TargetLocalDateTime, Basis: p.DeadlineBasis}, Applicability: applicability(in, "single", p, input.Facts)})
		for _, prior := range enforcing[:i] {
			q := parsed[prior].Enforcement
			if updateenforcement.SameTarget(updateenforcement.Enforcement{TargetOSVersion: p.TargetOSVersion, TargetBuildVersion: p.TargetBuildVersion}, updateenforcement.Enforcement{TargetOSVersion: q.TargetOSVersion, TargetBuildVersion: q.TargetBuildVersion}) {
				conflict = true
			}
		}
	}
	switch {
	case unreadable:
		device.Enforcement.State = "unknown"
	case conflict:
		device.Enforcement = EnforcementState{State: "conflict", Policies: enforcing}
	case len(enforcing) > 1:
		device.Enforcement = EnforcementState{State: "multiple", Policies: enforcing}
	case len(enforcing) == 1:
		device.Enforcement = EnforcementState{State: "single", Policies: enforcing}
		enforcement = parsed[enforcing[0]].Enforcement
		device.Deadline = &DeadlineView{LocalDateTime: enforcement.TargetLocalDateTime, Basis: enforcement.DeadlineBasis}
	}
	switch {
	case unreadableSettings:
		device.Notifications, device.DelayState = "unknown", "unknown"
	case len(settings) > 1:
		device.Notifications, device.DelayState = "conflict", "conflict"
	case len(settings) == 1:
		device.Notifications = settings[0].Notifications
		deferrals := settings[0].Deferrals
		device.Deferrals = &deferrals
		if mobile {
			// iOS uses only the combined deferral. It does not interpret Mac's per-class periods.
			if deferrals.Combined != nil {
				device.DelayDays, device.DelayState = deferrals.Combined, "configured"
			} else if deferrals.Major != nil || deferrals.Minor != nil || deferrals.System != nil {
				reason := "per-class-periods-not-supported-on-ios"
				device.DelayReason, device.DelayState = &reason, "not-applicable"
			}
			break
		}
		// On macOS the per-class periods decide. A single delay is reported
		// only when every per-class period that is set carries the same value.
		if deferrals.Combined != nil {
			reason := "combined-period-not-supported-on-macos"
			device.DelayReason = &reason
		}
		var perClass []int64
		for _, days := range []*int64{deferrals.Major, deferrals.Minor, deferrals.System} {
			if days != nil {
				perClass = append(perClass, *days)
			}
		}
		switch {
		case len(perClass) > 0:
			device.DelayState = "per-class"
			if !slices.ContainsFunc(perClass, func(days int64) bool { return days != perClass[0] }) {
				days := perClass[0]
				device.DelayDays, device.DelayState = &days, "configured"
			}
		case deferrals.Combined != nil:
			device.DelayState = "not-applicable"
		}
	}
	device.Behaviour = behaviourOf(device)
	if device.Role != "unknown" {
		for _, ref := range input.Effective {
			if included, ok := policyExceptions[ref][input.ID]; ok && included {
				// An explicit inclusion overrides the role selection.
				continue
			}
			if roles := policyRoles[ref]; len(roles) > 0 && !slices.Contains(roles, device.Role) {
				device.OutsideCohort = append(device.OutsideCohort, ref)
			}
		}
	}
	if input.Facts != nil {
		if document, err := validatedDocument(*input.Facts); err == nil {
			version, _ := itemEvidence[string](document, "device.operating-system.version")
			build, _ := itemEvidence[string](document, "device.operating-system.build-version")
			if version.State == "reported" && version.Value != nil && (mobile || (build.State == "reported" && build.Value != nil)) {
				device.OS = OSView{State: "reported", Version: version.Value, Build: build.Value}
				if mobile {
					device.OSObservedAt = version.ObservedAt
				}
			}
			if mobile {
				if state, err := itemEvidence[string](document, "softwareupdate.install-state"); err == nil && state.State == "reported" {
					device.InstallState = &state
				}
			}
		}
	}
	device.Applicability = applicability(in, device.Enforcement.State, enforcement, input.Facts)
	if mobile {
		device.BootstrapToken = BootstrapView{State: "not-applicable", EscrowValidity: "not-applicable"}
	} else {
		device.BootstrapToken = bootstrapView(in, input)
	}
	return device
}

// behaviourOf derives the two independent behaviours from the already-resolved
// enforcement state and notification setting; it reads nothing else.
func behaviourOf(device DeviceView) BehaviourView {
	view := BehaviourView{Enforcement: "none", Notifications: device.Notifications}
	switch device.Enforcement.State {
	case "single", "multiple":
		view.Enforcement = "active"
	case "conflict", "unknown":
		view.Enforcement = device.Enforcement.State
	}
	switch {
	case device.Notifications == "unknown" || device.Notifications == "conflict":
	case view.Enforcement == "unknown":
		view.Notifications = "unknown"
	case view.Enforcement == "none":
		// The setting only governs enforcement notifications.
		view.Notifications = "not-applicable"
	case device.Notifications == "enabled":
		view.Notifications = "all"
	case device.Notifications == "suppressed":
		view.Notifications = "final-hour-and-restart-countdown"
	}
	return view
}
func bootstrapView(in PreviewInput, input DeviceInput) BootstrapView {
	view := BootstrapView{State: "unknown", Required: input.BootstrapTokenRequired, Escrowed: input.BootstrapEscrowed, EscrowValidity: "unverified", BlocksEnforcement: true, ObservedAt: input.BootstrapFactObservedAt}
	switch {
	case in.Now.IsZero() || in.BootstrapFactsMaxAge <= 0 || input.BootstrapFactObservedAt == nil || input.BootstrapFactObservedAt.After(in.Now) || in.Now.Sub(*input.BootstrapFactObservedAt) > in.BootstrapFactsMaxAge:
		view.Required = nil
	case input.BootstrapTokenRequired == nil:
	case !*input.BootstrapTokenRequired:
		view.State, view.BlocksEnforcement = "not-required", false
	case input.BootstrapEscrowed:
		view.State, view.BlocksEnforcement = "escrowed", false
	default:
		view.State = "missing"
	}
	return view
}
func unknownApplicability(reason string, target *string) ApplicabilityView {
	return ApplicabilityView{State: "unknown", Reason: reason, TargetOSVersion: target, CandidateBuilds: []string{}}
}
func applicability(in PreviewInput, enforcementState string, enforcement *EnforcementPolicy, facts *DeviceUpdateFacts) ApplicabilityView {
	switch enforcementState {
	case "none":
		return ApplicabilityView{State: "no-enforcement", Reason: "no-enforcement-policy", CandidateBuilds: []string{}}
	case "multiple":
		return unknownApplicability("multiple-targets-see-targets", nil)
	case "conflict":
		return unknownApplicability("multiple-enforcements", nil)
	case "unknown":
		return unknownApplicability("policy-unreadable", nil)
	}
	target := &enforcement.TargetOSVersion
	if in.Catalogue == nil {
		return unknownApplicability("catalogue-unavailable", target)
	}
	if facts == nil {
		return unknownApplicability("device-facts-unavailable", target)
	}
	choice := TargetChoice{ProductVersion: enforcement.TargetOSVersion, BuildSelection: "version-only"}
	if enforcement.TargetBuildVersion != nil {
		found := false
		for _, release := range in.Catalogue.Releases {
			if facts.family != "" && release.OSFamily != facts.family {
				continue
			}
			if cmp, err := compareVersions(release.ProductVersion, enforcement.TargetOSVersion); err != nil || cmp != 0 || release.Build != *enforcement.TargetBuildVersion {
				continue
			}
			found = true
			if release.PrerequisiteBuild != nil {
				build := release.Build
				choice = TargetChoice{ProductVersion: enforcement.TargetOSVersion, BuildSelection: "supplemental-build", Build: &build, ProductVersionExtra: release.ProductVersionExtra, PrerequisiteBuild: release.PrerequisiteBuild}
			}
		}
		if !found {
			return unknownApplicability("target-build-not-in-catalogue", target)
		}
	}
	withCatalogue := *facts
	withCatalogue.Catalogue, withCatalogue.At = *in.Catalogue, in.Now
	disposition, err := ClassifyMember(withCatalogue, choice)
	if err != nil {
		return ApplicabilityView{State: "unknown", Reason: err.Error(), TargetOSVersion: target, CandidateBuilds: []string{}}
	}
	switch disposition {
	case DispositionCompliant:
		return ApplicabilityView{State: "compliant", Reason: "device-at-target", TargetOSVersion: target, CandidateBuilds: []string{}}
	case DispositionAlreadyNewer:
		return ApplicabilityView{State: "already-newer", Reason: "device-os-newer-than-target", TargetOSVersion: target, CandidateBuilds: []string{}}
	}
	releases, err := ApplicableReleases(*in.Catalogue, withCatalogue, in.Now)
	if err != nil {
		return ApplicabilityView{State: "unknown", Reason: err.Error(), TargetOSVersion: target, CandidateBuilds: []string{}}
	}
	builds := map[string]bool{}
	for _, candidate := range releases {
		if cmp, err := compareVersions(candidate.Release.ProductVersion, enforcement.TargetOSVersion); err != nil || cmp != 0 || !candidate.Available {
			continue
		}
		if enforcement.TargetBuildVersion != nil && candidate.Release.Build != *enforcement.TargetBuildVersion {
			continue
		}
		if candidate.Release.PrerequisiteBuild != nil && (candidate.PrerequisiteSatisfied == nil || !*candidate.PrerequisiteSatisfied) {
			continue
		}
		builds[candidate.Release.Build] = true
	}
	if len(builds) == 0 {
		return ApplicabilityView{State: "not-applicable", Reason: "no-available-release-for-device", TargetOSVersion: target, CandidateBuilds: []string{}}
	}
	view := ApplicabilityView{State: "applicable", Reason: "catalogue-release-available", TargetOSVersion: target, CandidateBuilds: []string{}}
	for build := range builds {
		view.CandidateBuilds = append(view.CandidateBuilds, build)
	}
	sort.Strings(view.CandidateBuilds)
	return view
}
