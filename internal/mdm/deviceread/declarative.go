package deviceread

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// readAgentPackageHistory keeps the current-first order from the shared reader
// and sheds oldest history first when the remaining response budget is smaller.
func readAgentPackageHistory(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, maximum uint64, budget *declarativeReadBudget) ([]appinstall.AgentPackageStatus, bool, error) {
	items, truncated, err := appinstall.ReadAgentPackages(ctx, tx, enrolment, maximum)
	if err != nil {
		return nil, false, err
	}
	size := 2 // JSON array brackets.
	for i, item := range items {
		encoded, err := json.Marshal(item)
		if err != nil {
			return nil, false, err
		}
		size += len(encoded)
		if i > 0 {
			size++ // JSON separator.
		}
		if size > budget.remaining {
			return items[:i], true, nil
		}
	}
	return items, truncated, nil
}

type MDMDeclarative struct {
	Status   string                  `json:"status"`
	Channels []MDMDeclarativeChannel `json:"channels"`
}
type MDMDeclarativeChannel struct {
	MaintenanceRetries      []string                        `json:"maintenanceRetries,omitempty"`
	AgentPackages           []appinstall.AgentPackageStatus `json:"agentPackages"`
	AgentPackagesTruncated  bool                            `json:"agentPackagesTruncated,omitempty"`
	EnrolmentID             string                          `json:"enrolmentId"`
	Channel                 string                          `json:"channel"`
	Enabled                 bool                            `json:"enabled"`
	EnabledAt               *time.Time                      `json:"enabledAt"`
	EnabledBy               *string                         `json:"enabledBy"`
	EnabledByDisplayName    *string                         `json:"enabledByDisplayName"`
	SupervisionKnown        bool                            `json:"supervisionKnown"`
	Supervised              *bool                           `json:"supervised"`
	PreSyncRefusal          MDMPreSyncRefusal               `json:"preSyncRefusal"`
	Capabilities            string                          `json:"capabilities"`
	ManifestWithheld        bool                            `json:"manifestWithheld"`
	ManifestRecomputeFailed *time.Time                      `json:"manifestRecomputeFailedAt"`
	ManifestEvaluationKind  *string                         `json:"manifestEvaluationKind,omitempty"`
	AssignedCount           int                             `json:"assignedCount"`
	LastReportAt            *time.Time                      `json:"lastReportAt"`
	LastFullReportAt        *time.Time                      `json:"lastFullReportAt"`
	// StatusEntriesDropped counts the entries left out of the reports applied
	// since the last full report was applied. It is absent when nothing was.
	StatusEntriesDropped int64                   `json:"statusEntriesDropped,omitempty"`
	Drift                string                  `json:"drift"`
	Declarations         []MDMDeclarationState   `json:"declarations"`
	Receipts             []MDMDeclarativeReceipt `json:"receipts"`
	StatusFacts          []MDMDeclarativeFact    `json:"statusFacts"`
	InventoryFacts       []MDMDeclarativeFact    `json:"inventoryFacts"`
	DeviceFacts          statusfacts.DeviceFacts `json:"deviceFacts"`
}
type MDMPreSyncRefusal struct {
	Refused bool    `json:"refused"`
	Reason  *string `json:"reason"`
}
type MDMDeclarativeReceipt struct {
	CommandUUID  string     `json:"commandUuid"`
	QueueID      string     `json:"queueId"`
	RequestedAt  time.Time  `json:"requestedAt"`
	QueueStage   string     `json:"queueStage"`
	ResultStage  *string    `json:"resultStage"`
	ReceivedAt   *time.Time `json:"receivedAt"`
	FailureStage *string    `json:"failureStage"`
}
type MDMDeclarativeFact struct {
	Path       string          `json:"path"`
	Value      json.RawMessage `json:"value"`
	Source     string          `json:"source"`
	ObservedAt time.Time       `json:"observedAt"`
}

// MDMDeclarationState carries the server-classified drift word and the device's
// own active/valid report. It deliberately has no server-token field: a token is
// an unsalted hash of the declaration payload, so exposing it to a fleet.read
// caller would let that caller confirm guesses of owner-only payload values.
type MDMDeclarationState struct {
	Identifier  string   `json:"identifier"`
	Class       string   `json:"class"`
	State       string   `json:"state"`
	Active      *bool    `json:"active"`
	Valid       *string  `json:"valid"`
	ReasonCodes []string `json:"reasonCodes"`
}
type DeclarationSent struct{ ServerToken string }
type DeclarationReported struct {
	ServerToken string
	Active      bool
	Valid       string
	// Class decides whether the active state counts (statusfacts.DeclarationReportedActive).
	Class string
}

// classifyDeclarationDrift implements the packet's total precedence ordering.
func classifyDeclarationDrift(sent *DeclarationSent, reported *DeclarationReported) string {
	if sent == nil {
		return "unexpected"
	}
	if reported == nil {
		return "pending"
	}
	if sent.ServerToken != reported.ServerToken {
		return "stale-token"
	}
	if reported.Valid != "valid" {
		return "invalid"
	}
	if !statusfacts.DeclarationReportedActive(reported.Class, reported.Active) {
		return "inactive"
	}
	return "matched"
}

// countsAsDrift reports whether one declaration's drift state makes its channel
// drifting. A declaration the server derives does not until the device has
// fetched its current revision: no operator changed anything, so a deploy that
// adds or revises one must not turn the fleet drifting. Once fetched it counts
// like any other, and so does an earlier revision the device did not find valid.
func countsAsDrift(class, identifier, state string, reported *DeclarationReported) bool {
	switch {
	case state == "matched":
		return false
	case !declarative.ServerDerived(class, identifier):
		return true
	case state == "pending":
		return false
	default:
		return state != "stale-token" || reported.Valid != "valid"
	}
}

// targetedCount is how many declarations a manifest sends because they were
// assigned. A declaration the server derives does not target a channel.
func targetedCount(sent map[string]sentDeclaration) int {
	count := 0
	for _, value := range sent {
		if !declarative.ServerDerived(value.class, value.identifier) {
			count++
		}
	}
	return count
}

// Additional read assembly lives in service.go so its database boundary stays
// adjacent to the existing MDM projection.

// The four declaration-drift verdicts of the fleet read. in-sync, drifting and
// unreported are the device evidence's converged, drifting and unreported
// words; not-targeted says the Mac has nothing assigned and nothing sent, so
// there is nothing to drift from.
const (
	DriftVerdictInSync      = "in-sync"
	DriftVerdictDrifting    = "drifting"
	DriftVerdictUnreported  = "unreported"
	DriftVerdictNotTargeted = "not-targeted"
)

// MacOSDriftVerdict is one active macOS enrolment's declaration-drift verdict.
// It carries no declaration identifier, token or payload: those stay on the
// device evidence.
type MacOSDriftVerdict struct {
	EnrolmentID   string     `json:"enrolmentId"`
	Channel       string     `json:"channel"`
	Verdict       string     `json:"verdict"`
	AssignedCount int        `json:"assignedCount"`
	LastReportAt  *time.Time `json:"lastReportAt"`
}

// MacOSDriftVerdictPage is one ascending-enrolment-UUID keyset page. NextCursor
// is null on the last page and the last returned enrolment identifier otherwise.
type MacOSDriftVerdictPage struct {
	Items      []MacOSDriftVerdict `json:"items"`
	NextCursor *string             `json:"nextCursor"`
}

// declarationDrift is the one drift derivation: it classifies every sent and
// every reported declaration with classifyDeclarationDrift and reads the
// channel as drifting when countsAsDrift says any does. The device evidence read
// (buildMDMDeclarativeChannel) applies the same rules; a test keeps the two equal.
// A report that is absent or unreadable is unreported, never converged. The
// second result is how many assigned declarations the manifest sends.
func declarationDrift(manifestRaw, reportedRaw json.RawMessage) (string, int, error) {
	var manifest declarative.Manifest
	if len(manifestRaw) > 0 {
		if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
			return "", 0, err
		}
	}
	var reported declarativeReported
	reportedAvailable := len(reportedRaw) > 0 && json.Unmarshal(reportedRaw, &reported) == nil
	if !reportedAvailable {
		reported = declarativeReported{}
	}
	sent := sentDeclarations(manifest)
	observed := reportedDeclarations(reported)
	if !reportedAvailable {
		return "unreported", targetedCount(sent), nil
	}
	for key, sentValue := range sent {
		observedValue, hasReported := observed[key]
		sentCopy := sentValue.sent
		var right *DeclarationReported
		if hasReported {
			reportedCopy := observedValue.reported
			right = &reportedCopy
		}
		if countsAsDrift(sentValue.class, sentValue.identifier, classifyDeclarationDrift(&sentCopy, right), right) {
			return "drifting", targetedCount(sent), nil
		}
	}
	for key, observedValue := range observed {
		if _, hasSent := sent[key]; !hasSent {
			reportedCopy := observedValue.reported
			if countsAsDrift(observedValue.class, observedValue.identifier, classifyDeclarationDrift(nil, &reportedCopy), &reportedCopy) {
				return "drifting", targetedCount(sent), nil
			}
		}
	}
	return "converged", targetedCount(sent), nil
}

// driftVerdict maps the device evidence drift word onto the fleet verdict. An
// unreported channel is never in-sync. Only a Mac with nothing assigned and
// nothing sent that is not showing unexpected declarations is not-targeted.
func driftVerdict(drift string, assignedCount, sentCount int) string {
	if drift != "drifting" && assignedCount == 0 && sentCount == 0 {
		return DriftVerdictNotTargeted
	}
	switch drift {
	case "converged":
		return DriftVerdictInSync
	case "drifting":
		return DriftVerdictDrifting
	default:
		return DriftVerdictUnreported
	}
}

// ReadMacOSDriftVerdicts reads one page of drift verdicts for the active macOS
// enrolments (the same active state the enrolment list reports), after the
// given enrolment identifier, in one statement: manifest, current-generation
// reported declarations, assignment count and last report join per enrolment
// row, so the query count does not grow with the page. pageItems bounds the
// page. A manifest that cannot be read leaves that enrolment unreported.
func ReadMacOSDriftVerdicts(ctx context.Context, tx pgx.Tx, after uuid.UUID, pageItems uint64) (MacOSDriftVerdictPage, error) {
	page := MacOSDriftVerdictPage{Items: []MacOSDriftVerdict{}}
	if pageItems == 0 || pageItems > 1<<20 {
		return page, ErrInvalidInput
	}
	rows, err := tx.Query(ctx, `
SELECT e.id, target.channel,
       (SELECT count(*) FROM mdm_declaration_assignments assignment WHERE assignment.enrolment_id = e.id),
       manifest.manifest,
       CASE WHEN `+statusfacts.CurrentGenerationLastReportPredicate("ingest")+` THEN ingest.last_report_at END,
       facts.value
FROM mdm_enrolments e
JOIN mdm_enrolment_validation_target target ON target.enrolment_id = e.id
LEFT JOIN mdm_enrolment_declaration_manifests manifest ON manifest.enrolment_id = e.id
LEFT JOIN mdm_declaration_status_ingest ingest ON ingest.enrolment_id = e.id
LEFT JOIN mdm_declaration_status_facts facts ON facts.enrolment_id = e.id AND facts.path = 'management.declarations'
 AND `+statusfacts.UsableStatusFactPredicate("facts")+`
WHERE e.id > $1 AND target.platform = 'macos' AND `+enrolmentStateExpression+` = 'active'
ORDER BY e.id LIMIT $2`, after, int64(pageItems)+1)
	if err != nil {
		return MacOSDriftVerdictPage{Items: []MacOSDriftVerdict{}}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var item MacOSDriftVerdict
		var manifestRaw, reportedRaw json.RawMessage
		var lastReport *time.Time
		if err := rows.Scan(&id, &item.Channel, &item.AssignedCount, &manifestRaw, &lastReport, &reportedRaw); err != nil {
			return MacOSDriftVerdictPage{Items: []MacOSDriftVerdict{}}, ErrUnavailable
		}
		item.EnrolmentID = id.String()
		item.LastReportAt = utcTime(lastReport)
		drift, sent, derr := declarationDrift(manifestRaw, reportedRaw)
		if derr != nil {
			drift, sent = "unreported", 1
		}
		item.Verdict = driftVerdict(drift, item.AssignedCount, sent)
		page.Items = append(page.Items, item)
	}
	if rows.Err() != nil {
		return MacOSDriftVerdictPage{Items: []MacOSDriftVerdict{}}, ErrUnavailable
	}
	if uint64(len(page.Items)) > pageItems {
		page.Items = page.Items[:pageItems]
		last := page.Items[len(page.Items)-1].EnrolmentID
		page.NextCursor = &last
	}
	return page, nil
}
