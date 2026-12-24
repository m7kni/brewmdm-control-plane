package pkgcatalogue

import (
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// OptionalPackagePrerequisites describes the inputs to route selection.
// None of these inputs alone is authority to publish or install.
type OptionalPackagePrerequisites struct {
	Target                  schema.Target
	Capabilities            declarative.ClientCapabilities
	RequiredAssignment      bool
	DDMEnabled              bool
	PinnedApprovalFreeOffer bool
	ManagementAppAvailable  bool
	PrivateDeliveryReady    bool
}

// System-view target eligibility codes describe only the Mac and its current DDM capability.
const (
	SystemViewTargetEligible               = "eligible"
	SystemViewTargetUnsupported            = "unsupported-target"
	SystemViewTargetSupervisionUnconfirmed = "supervision-unconfirmed"
	SystemViewTargetUnsupportedView        = "system-view-unsupported"
	SystemViewTargetDeclarationUnavailable = "declaration-unavailable"
)

func (in OptionalPackagePrerequisites) targetEligibility() string {
	switch {
	case in.Target.OS != "macOS" || in.Target.Channel != "device":
		return SystemViewTargetUnsupported
	case !in.Target.SupervisionKnown || !in.Target.Supervised:
		return SystemViewTargetSupervisionUnconfirmed
	case schema.Validate(schema.FamilyDeclaration, string(appsbooks.PackageDeclaration), in.Target) != nil:
		return SystemViewTargetUnsupported
	case !declarative.SupportsPackageSystemView(in.Target.OSVersion):
		return SystemViewTargetUnsupportedView
	case !in.DDMEnabled || !in.Capabilities.Permits("configuration", string(appsbooks.PackageDeclaration)) ||
		!in.Capabilities.Permits("activation", "com.apple.activation.simple"):
		return SystemViewTargetDeclarationUnavailable
	default:
		return SystemViewTargetEligible
	}
}

// QualifyPackageRoute selects a route to consider, not a transfer of title
// ownership. In particular, neither command nor companion may run beside an
// existing declaration owner, even if this calculation now prefers them.
func QualifyPackageRoute(in OptionalPackagePrerequisites) (route, reason string) {
	if in.RequiredAssignment {
		return "required-command", ""
	}
	if eligibility := in.targetEligibility(); eligibility != SystemViewTargetEligible {
		if eligibility == SystemViewTargetUnsupportedView {
			return "companion", "management-app-unavailable"
		}
		return "companion", eligibility
	}
	switch {
	case !in.PinnedApprovalFreeOffer:
		return "companion", "offer-not-eligible"
	case !in.ManagementAppAvailable:
		return "companion", "management-app-unavailable"
	case !in.PrivateDeliveryReady:
		return "companion", "private-delivery-unavailable"
	default:
		return "system-view", ""
	}
}

// DeclaredPackageRevision is the evidence key of one immutable publication.
// Its identifier must not be reused for a later publication: package.list has
// no declaration server token. Generation and timestamps are server values.
type DeclaredPackageRevision struct {
	Revision, Enrolment, Generation uuid.UUID
	Configuration, Activation       string
	InstallerVersion, AppVersion    string
	PublishedAt                     time.Time
}

// PackageProgress is device-reported progress for one immutable catalogue
// revision. AppVersionObserved means inventory observed the target version;
// it does not prove which installer supplied those files.
type PackageProgress struct {
	Revision           uuid.UUID
	PackageState       string
	PackageObservedAt  *time.Time
	AppVersionObserved bool
}

// Observe requires the caller's current-generation, same-enrolment projection
// and inventory for this title's bundle and selected version field. It ignores
// an absent, invalid, ambiguous or pre-publication package observation.
func (p DeclaredPackageRevision) Observe(enrolment, generation uuid.UUID, facts statusfacts.Item, app Observation, now time.Time, limits Limits) PackageProgress {
	out := PackageProgress{Revision: p.Revision}
	if p.Revision == uuid.Nil || p.Enrolment == uuid.Nil || p.Enrolment != enrolment || p.Generation == uuid.Nil || p.Generation != generation {
		return out
	}
	packages, err := facts.PackageList()
	if err != nil {
		return out
	}
	entry := packages.ForDeclaration(p.Configuration, p.PublishedAt)
	if entry == nil || entry.ObservedAt.After(now) {
		return out
	}
	if entry.State != nil {
		out.PackageState = *entry.State
		out.PackageObservedAt = &entry.ObservedAt
	}
	installedVersion := entry.InstalledVersion()
	out.AppVersionObserved = installedVersion != nil && *installedVersion == p.InstallerVersion &&
		p.AppVersion != "" && app.State == "reported" && app.Version != nil && *app.Version == p.AppVersion &&
		app.ObservedAt != nil && app.ObservedAt.After(entry.ObservedAt) && !app.ObservedAt.After(now) &&
		limits.InventoryFreshness > 0 && !app.ObservedAt.Before(now.Add(-limits.InventoryFreshness))
	return out
}

// WithdrawalReported accepts status removal, not a timer or a missing
// package.list row. Call with the locked exact publication being withdrawn and
// the receipt supplied inside the status-ingestion transaction. The caller
// must persist any ownership transition there; this predicate makes no writes.
func (p DeclaredPackageRevision) WithdrawalReported(tx pgx.Tx, scope *mdmboundary.TargetMutationScope, withdrawnAt time.Time, receipt *declarative.StatusReceipt) bool {
	if p.Revision == uuid.Nil || p.Enrolment == uuid.Nil || p.Generation == uuid.Nil || p.Configuration == "" || p.Activation == "" ||
		p.Configuration == p.Activation || p.PublishedAt.IsZero() || !withdrawnAt.After(p.PublishedAt) ||
		receipt == nil || receipt.AuthenticationGeneration() != p.Generation || !receipt.FirstReceivedAt().After(withdrawnAt) {
		return false
	}
	for _, category := range []string{"configurations", "activations", "assets", "management"} {
		if !receipt.DeclarationAbsent(tx, scope, p.Enrolment, category, p.Configuration) ||
			!receipt.DeclarationAbsent(tx, scope, p.Enrolment, category, p.Activation) {
			return false
		}
	}
	return true
}
