package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// Managed package catalogue facts (#1132). Each names the item as its subject
// and the browser session or agent credential that acted. None records a request body, a package
// download location or verifier text.
const (
	MDMPackageCatalogueItemCreated      FoundationEventName = "mdm.package-catalogue.item-created"
	MDMPackageCatalogueItemRenamed      FoundationEventName = "mdm.package-catalogue.item-renamed"
	MDMPackageCatalogueItemRetired      FoundationEventName = "mdm.package-catalogue.item-retired"
	MDMPackageCatalogueRevisionRetired  FoundationEventName = "mdm.package-catalogue.revision-retired"
	MDMPackageCatalogueRevisionAdmitted FoundationEventName = "mdm.package-catalogue.revision-admitted"
	MDMPackageCatalogueRevisionRefused  FoundationEventName = "mdm.package-catalogue.revision-refused"
	MDMPackageCatalogueRevisionApproved FoundationEventName = "mdm.package-catalogue.revision-approved"
	MDMPackageCatalogueRevisionPromoted FoundationEventName = "mdm.package-catalogue.revision-promoted"
	// The assignment facts (#1132 AC4) name the assignment, its target and its
	// version policy; a fixed assignment also names its revision.
	MDMPackageCatalogueAssignmentSet       FoundationEventName = "mdm.package-catalogue.assignment-set"
	MDMPackageCatalogueAssignmentWithdrawn FoundationEventName = "mdm.package-catalogue.assignment-withdrawn"
	MDMPackageCatalogueDeliveryRetried     FoundationEventName = "mdm.package-catalogue.delivery-retried"
	// The route fact (#1710) names the delivery route the item moved to and the
	// one it left.
	MDMPackageCatalogueDeliveryRouteChanged FoundationEventName = "mdm.package-catalogue.delivery-route-changed"
	MDMPackageCataloguePatcherLabelChanged  FoundationEventName = "mdm.package-catalogue.patcher-label-changed"
	// The scripts fact (#2944) names every attached script and the exact revision
	// that was approved. It carries no script name or text.
	MDMPackageCatalogueScriptsChanged       FoundationEventName = "mdm.package-catalogue.scripts-changed"
	MDMPackageCatalogueReleaseSourceChanged FoundationEventName = "mdm.package-catalogue.release-source-changed"
	MDMPackageCatalogueReleaseChecked       FoundationEventName = "mdm.package-catalogue.release-checked"
	MDMPackageCatalogueCuratedPolicyChanged FoundationEventName = "mdm.package-catalogue.curated-policy-changed"
	MDMPackageCatalogueCuratedPolicyApplied FoundationEventName = "mdm.package-catalogue.curated-policy-applied"
	MDMPackageCatalogueScheduledStage       FoundationEventName = "mdm.package-catalogue.scheduled-stage"
)

// MDMPackageCatalogueRefusalReason reports whether reason is in the closed
// refusal vocabulary. It is a switch, not a map literal, so the audit key
// enumeration does not read these values as audit data keys.
func MDMPackageCatalogueRefusalReason(reason string) bool {
	switch reason {
	case "format", "integrity", "signature", "trust", "publisher", "identity", "target", "size", "declared-digest",
		// An import from a vendor URL that delivered no package, and one
		// refused because the URL led to a non-public address (#1606).
		"source-unavailable", "source-address":
		return true
	default:
		return false
	}
}

// CatalogueScript is one approved script revision; the zero value is no script.
type CatalogueScript struct {
	ID       uuid.UUID
	Revision int64
}

func (s CatalogueScript) valid() bool {
	return (s.ID == uuid.Nil) == (s.Revision == 0) && s.Revision >= 0
}

// members are the audit values: null for no script.
func (s CatalogueScript) members() (id, revision any) {
	if s.ID == uuid.Nil {
		return nil, nil
	}
	return s.ID.String(), s.Revision
}

// MDMPackageCatalogue is one catalogue fact. Event selects which of the
// optional fields apply; NewMDMPackageCatalogue validates the combination.
type MDMPackageCatalogue struct {
	Event                  FoundationEventName
	Actor                  uuid.UUID
	Session                uuid.UUID
	AgentCredential        uuid.UUID // token ID of an agent grant, instead of Session
	AgentUse               uuid.UUID // exact admitted use for events that require it
	CuratedTitleID         string
	PolicyChange           uuid.UUID
	Policy                 string
	Item                   uuid.UUID
	Revision               uuid.UUID
	PreviousRevision       uuid.UUID
	RevisionNumber         int64
	PackageSHA256          []byte
	PackageSize            int64
	InstallerIdentifier    string
	PublisherTeamID        string
	TargetBundleIdentifier string
	Reason                 string
	Assignment             uuid.UUID
	Delivery               uuid.UUID
	TargetKind             string
	Target                 uuid.UUID
	VersionPolicy          string
	DeliveryRoute          string
	PreviousDeliveryRoute  string
	PatcherLabel           *string
	PreviousPatcherLabel   *string
	ScriptStep             uuid.UUID
	PreInstallScript       CatalogueScript
	PostInstallScript      CatalogueScript
	UninstallScript        CatalogueScript
	Configured             bool
	Status                 string
	At                     time.Time
}

type mdmPackageCatalogueEntry struct{ fact MDMPackageCatalogue }

func (mdmPackageCatalogueEntry) auditEntry() {}

// NewMDMPackageCatalogue validates the closed fact set.
func NewMDMPackageCatalogue(fact MDMPackageCatalogue) (Entry, error) {
	if !validMDMPackageCatalogue(fact) {
		return nil, errors.New("invalid MDM package catalogue audit")
	}
	return mdmPackageCatalogueEntry{fact}, nil
}

// catalogueDeliveryRoute is the closed route vocabulary. It is a switch, not a
// map literal, so the audit key enumeration does not read these values as keys.
func catalogueDeliveryRoute(route string) bool {
	switch route {
	case "command", "declaration", "patcher":
		return true
	default:
		return false
	}
}

func catalogueText(value string) bool {
	return value != "" && len(value) <= 255 && utf8.ValidString(value)
}

var curatedTitleSlug = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func validMDMPackageCatalogue(f MDMPackageCatalogue) bool {
	if f.Actor == uuid.Nil || f.Item == uuid.Nil || !validAuditOccurredAt(f.At) {
		return false
	}
	if f.Event == MDMPackageCatalogueScheduledStage {
		if f.Session != uuid.Nil || f.AgentCredential != uuid.Nil || f.AgentUse != uuid.Nil || f.Policy != "" || f.PolicyChange == uuid.Nil || f.PreviousRevision == uuid.Nil || len(f.CuratedTitleID) > 64 || !curatedTitleSlug.MatchString(f.CuratedTitleID) {
			return false
		}
		if f.Reason != "" {
			return f.Revision == uuid.Nil && f.PackageSHA256 == nil && (f.Reason == "source-unavailable" || f.Reason == "source-address" || f.Reason == "unsupported")
		}
		return f.Revision != uuid.Nil && f.Revision != f.PreviousRevision && len(f.PackageSHA256) == 32
	}
	if (f.Session == uuid.Nil) == (f.AgentCredential == uuid.Nil) {
		return false
	}
	if f.Event == MDMPackageCatalogueCuratedPolicyChanged || f.Event == MDMPackageCatalogueCuratedPolicyApplied {
		if (f.AgentUse != uuid.Nil) != (f.AgentCredential != uuid.Nil) || f.PolicyChange == uuid.Nil || len(f.CuratedTitleID) > 64 || !curatedTitleSlug.MatchString(f.CuratedTitleID) {
			return false
		}
		if f.Event == MDMPackageCatalogueCuratedPolicyChanged {
			return (f.Policy == "manual" || f.Policy == "follow-latest") && f.Revision == uuid.Nil && f.PreviousRevision == uuid.Nil && f.PackageSHA256 == nil
		}
		return f.Policy == "follow-latest" && f.Revision != uuid.Nil && f.PreviousRevision != f.Revision && len(f.PackageSHA256) == 32
	}
	if f.PolicyChange != uuid.Nil || f.CuratedTitleID != "" || f.Policy != "" {
		return false
	}
	retirement := f.Event == MDMPackageCatalogueItemRetired || f.Event == MDMPackageCatalogueRevisionRetired
	if retirement {
		return (f.Revision != uuid.Nil) == (f.Event == MDMPackageCatalogueRevisionRetired) &&
			(f.AgentUse != uuid.Nil) == (f.AgentCredential != uuid.Nil) && f.PackageSHA256 == nil
	}
	if f.Event == MDMPackageCataloguePatcherLabelChanged {
		before, after := f.PreviousPatcherLabel, f.PatcherLabel
		return (f.AgentUse != uuid.Nil) == (f.AgentCredential != uuid.Nil) && f.Revision == uuid.Nil && f.PackageSHA256 == nil &&
			(before == nil || catalogueText(*before)) && (after == nil || catalogueText(*after)) &&
			((before == nil) != (after == nil) || before != nil && after != nil && *before != *after)
	}
	if f.Event == MDMPackageCatalogueDeliveryRouteChanged {
		return (f.AgentUse != uuid.Nil) == (f.AgentCredential != uuid.Nil) && f.Revision == uuid.Nil && f.PackageSHA256 == nil &&
			catalogueDeliveryRoute(f.DeliveryRoute) && catalogueDeliveryRoute(f.PreviousDeliveryRoute) && f.DeliveryRoute != f.PreviousDeliveryRoute
	}
	if f.Event == MDMPackageCatalogueScriptsChanged {
		return (f.AgentUse != uuid.Nil) == (f.AgentCredential != uuid.Nil) && f.Revision == uuid.Nil && f.PackageSHA256 == nil &&
			f.PreInstallScript.valid() && f.PostInstallScript.valid() && f.UninstallScript.valid()
	}
	if f.Event == MDMPackageCatalogueReleaseSourceChanged || f.Event == MDMPackageCatalogueReleaseChecked {
		if (f.AgentUse != uuid.Nil) != (f.AgentCredential != uuid.Nil) || f.Revision != uuid.Nil || f.PackageSHA256 != nil {
			return false
		}
		if f.Event == MDMPackageCatalogueReleaseSourceChanged {
			return f.Status == "" && f.Reason == ""
		}
		return (f.Status == "observed" && f.Reason == "") ||
			(f.Status == "failed" && (f.Reason == "source-unavailable" || f.Reason == "source-address"))
	}
	if f.AgentUse != uuid.Nil {
		return false
	}
	digest := len(f.PackageSHA256) == 32
	switch f.Event {
	case MDMPackageCatalogueItemCreated:
		// A files-only definitions item has no inventory target and says so.
		target := (f.DeliveryRoute == "" && catalogueText(f.TargetBundleIdentifier)) || (f.DeliveryRoute == "definitions" && f.TargetBundleIdentifier == "")
		return catalogueText(f.InstallerIdentifier) && target && len(f.PublisherTeamID) == 10
	case MDMPackageCatalogueItemRenamed:
		return f.Revision == uuid.Nil && f.PackageSHA256 == nil
	case MDMPackageCatalogueRevisionAdmitted:
		return f.Revision != uuid.Nil && f.RevisionNumber > 0 && f.RevisionNumber < 1e9 && f.PackageSize > 0 && digest
	case MDMPackageCatalogueRevisionRefused:
		return MDMPackageCatalogueRefusalReason(f.Reason) && (f.PackageSHA256 == nil || digest)
	case MDMPackageCatalogueRevisionApproved:
		return f.Revision != uuid.Nil && digest
	case MDMPackageCatalogueRevisionPromoted:
		return f.Revision != uuid.Nil && digest && f.PreviousRevision != f.Revision
	case MDMPackageCatalogueAssignmentSet:
		policy := (f.VersionPolicy == "fixed" && f.Revision != uuid.Nil) || (f.VersionPolicy == "follow-approved" && f.Revision == uuid.Nil)
		return f.Assignment != uuid.Nil && f.Target != uuid.Nil && (f.TargetKind == "enrolment" || f.TargetKind == "group") && policy && f.PackageSHA256 == nil
	case MDMPackageCatalogueAssignmentWithdrawn:
		return f.Assignment != uuid.Nil && f.Revision == uuid.Nil && f.PackageSHA256 == nil
	case MDMPackageCatalogueDeliveryRetried:
		return f.Revision != uuid.Nil && f.Target != uuid.Nil && (f.Delivery != uuid.Nil) != (f.ScriptStep != uuid.Nil) && f.PackageSHA256 == nil
	default:
		return false
	}
}

func (e mdmPackageCatalogueEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validMDMPackageCatalogue(f) {
		return postgresAuditRecord{}, errors.New("invalid MDM package catalogue audit")
	}
	data := map[string]any{"schemaVersion": 1, "itemId": f.Item.String()}
	if f.AgentCredential != uuid.Nil {
		data["agentCredentialId"] = f.AgentCredential.String()
	} else if f.Session != uuid.Nil {
		data["sessionId"] = f.Session.String()
	}
	if f.AgentUse != uuid.Nil {
		data["agentUseId"] = f.AgentUse.String()
	}
	if f.Revision != uuid.Nil {
		data["revisionId"] = f.Revision.String()
	}
	if f.PackageSHA256 != nil {
		data["packageSha256"] = hex.EncodeToString(f.PackageSHA256)
	}
	switch f.Event {
	case MDMPackageCatalogueItemCreated:
		data["installerIdentifier"], data["publisherTeamId"] = f.InstallerIdentifier, f.PublisherTeamID
		if f.DeliveryRoute != "" {
			data["deliveryRoute"] = f.DeliveryRoute
		} else {
			data["targetBundleIdentifier"] = f.TargetBundleIdentifier
		}
	case MDMPackageCatalogueRevisionAdmitted:
		data["revisionNumber"], data["packageSize"] = f.RevisionNumber, f.PackageSize
	case MDMPackageCatalogueRevisionRefused:
		data["reason"] = f.Reason
	case MDMPackageCatalogueScheduledStage:
		data["curatedTitleId"], data["policyChangeId"], data["previousRevisionId"] = f.CuratedTitleID, f.PolicyChange.String(), f.PreviousRevision.String()
		if f.Reason != "" {
			data["reason"] = f.Reason
		}
	case MDMPackageCatalogueCuratedPolicyChanged, MDMPackageCatalogueCuratedPolicyApplied:
		data["curatedTitleId"], data["policyChangeId"], data["policy"] = f.CuratedTitleID, f.PolicyChange.String(), f.Policy
		fallthrough
	case MDMPackageCatalogueRevisionPromoted:
		if f.PreviousRevision != uuid.Nil {
			data["previousRevisionId"] = f.PreviousRevision.String()
		}
	case MDMPackageCatalogueAssignmentSet:
		data["assignmentId"], data["targetKind"], data["targetId"], data["versionPolicy"] = f.Assignment.String(), f.TargetKind, f.Target.String(), f.VersionPolicy
	case MDMPackageCatalogueAssignmentWithdrawn:
		data["assignmentId"] = f.Assignment.String()
	case MDMPackageCatalogueDeliveryRetried:
		data["enrolmentId"] = f.Target.String()
		if f.ScriptStep != uuid.Nil {
			data["scriptStepId"] = f.ScriptStep.String()
		} else {
			data["deliveryId"] = f.Delivery.String()
		}
		if f.Assignment != uuid.Nil {
			data["assignmentId"] = f.Assignment.String()
		}
	case MDMPackageCataloguePatcherLabelChanged:
		data["patcherLabel"], data["previousPatcherLabel"] = f.PatcherLabel, f.PreviousPatcherLabel
	case MDMPackageCatalogueDeliveryRouteChanged:
		data["deliveryRoute"], data["previousDeliveryRoute"] = f.DeliveryRoute, f.PreviousDeliveryRoute
	case MDMPackageCatalogueScriptsChanged:
		data["preinstallScriptId"], data["preinstallScriptRevision"] = f.PreInstallScript.members()
		data["postinstallScriptId"], data["postinstallScriptRevision"] = f.PostInstallScript.members()
		data["uninstallScriptId"], data["uninstallScriptRevision"] = f.UninstallScript.members()
	case MDMPackageCatalogueReleaseSourceChanged:
		data["configured"] = f.Configured
	case MDMPackageCatalogueReleaseChecked:
		data["status"] = f.Status
		if f.Reason != "" {
			data["reason"] = f.Reason
		}
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(f.Event), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, subject: pgtype.UUID{Bytes: f.Item, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
