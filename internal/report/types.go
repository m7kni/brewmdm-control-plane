// Package report generates product-facing, read-only fleet reports.
package report

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

var (
	ErrInvalidInput = errors.New("report input is invalid")
	ErrUnavailable  = errors.New("report generation is unavailable")
	ErrGap          = errors.New("report fact is unavailable from retained state")
)

// Type identifies the closed v1 report vocabulary.
type Type string

const (
	CompliancePosture      Type = "compliance-posture"
	SoftwareInventory      Type = "software-inventory"
	PolicyViolations       Type = "policy-violations"
	OperationOutcomes      Type = "operation-outcomes"
	EndpointUpdateVariants Type = "endpoint-update-variants"
	// PatchCompliance is how far behind the fleet is on vulnerability fixes
	// and how fast it patches, against the Owner's remediation deadlines.
	PatchCompliance Type = "patch-compliance"
	// TitlePatch shows current version evidence for native catalogue assignments.
	TitlePatch Type = "title-patch"
	// CustomAttributes shows typed reported inventory in an on-demand snapshot.
	CustomAttributes Type = "custom-attributes"
)

// Types is the closed report vocabulary in presentation order.
var Types = []Type{CompliancePosture, SoftwareInventory, PolicyViolations, OperationOutcomes, EndpointUpdateVariants, PatchCompliance, TitlePatch, CustomAttributes}

// ScopeClass says whether a report can be derived from current authorised
// device rows or stays fleet-wide.
type ScopeClass uint8

const (
	ScopeFiltered ScopeClass = iota + 1
	ScopeFleetWide
)

// ReportAccess describes the scope boundary and secondary data capability
// required for a limited caller to generate one report type.
type ReportAccess struct {
	Scope               ScopeClass
	SecondaryCapability authz.Capability
}

// AccessFor returns the scope classification and secondary capability for kind.
func AccessFor(kind Type) (ReportAccess, bool) {
	switch kind {
	case CompliancePosture:
		return ReportAccess{Scope: ScopeFiltered, SecondaryCapability: authz.PolicyRead}, true
	case SoftwareInventory:
		return ReportAccess{Scope: ScopeFiltered, SecondaryCapability: authz.FleetRead}, true
	case PolicyViolations:
		return ReportAccess{Scope: ScopeFiltered, SecondaryCapability: authz.PolicyRead}, true
	case OperationOutcomes:
		return ReportAccess{Scope: ScopeFiltered, SecondaryCapability: authz.OperationsRead}, true
	case EndpointUpdateVariants:
		return ReportAccess{Scope: ScopeFiltered, SecondaryCapability: authz.EndpointUpdateRead}, true
	case PatchCompliance:
		return ReportAccess{Scope: ScopeFleetWide}, true
	case TitlePatch:
		return ReportAccess{Scope: ScopeFiltered, SecondaryCapability: authz.FleetRead}, true
	case CustomAttributes:
		return ReportAccess{Scope: ScopeFiltered, SecondaryCapability: authz.CustomAttributesRead}, true
	default:
		return ReportAccess{}, false
	}
}

// Schedulable identifies the subset supported by schedule storage and digests.
func Schedulable(value Type) bool {
	return value != TitlePatch && value != CustomAttributes && Known(value)
}

// Known reports whether value names a report in the closed vocabulary.
func Known(value Type) bool {
	for _, known := range Types {
		if value == known {
			return true
		}
	}
	return false
}

// Window is a UTC half-open interval: [Start, End).
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Inputs make report generation a pure function of explicit time and the
// state visible to its read-only transaction.
type Inputs struct {
	Type        Type      `json:"type"`
	Window      Window    `json:"window"`
	GeneratedAt time.Time `json:"generatedAt"`
	TitleID     string    `json:"titleId,omitempty"` // Optional catalogue item UUID for TitlePatch.
}

// Availability says whether the requested window is fully represented by the
// retained state. A clipped report never manufactures a zero-valued result.
type Availability struct {
	Complete         bool       `json:"complete"`
	RetentionHorizon *time.Time `json:"retentionHorizon,omitempty"`
	Notice           string     `json:"notice"`
}

// Row is a report fact using only JSON-compatible values. Each row includes a
// "kind" key so JSON and CSV adapters can preserve its closed meaning.
type Row map[string]any

// Document is the immutable result of one generation invocation.
type Document struct {
	Type          Type                   `json:"type"`
	Window        Window                 `json:"window"`
	GeneratedAt   time.Time              `json:"generatedAt"`
	Availability  Availability           `json:"availability"`
	Rows          []Row                  `json:"rows"`
	DevicePosture *DevicePostureSnapshot `json:"devicePosture,omitempty"`
	// RowsOmitted marks a scheduled report that is over the row maximum and
	// kept only its counts. An on-demand report has pages instead.
	RowsOmitted bool `json:"rowsOmitted,omitempty"`
}

// Limits is the protocol-derived HTTP projection. Composition supplies every
// value explicitly, so this package cannot introduce a numeric product default.
type Limits struct {
	MaximumWindowSeconds          uint64 `json:"maximumWindowSeconds"`
	DefaultWindowSeconds          uint64 `json:"defaultWindowSeconds"`
	MaximumRowsPerReport          uint64 `json:"maximumRowsPerReport"`
	MaximumExportBytes            uint64 `json:"maximumExportBytes"`
	ScheduleCadenceMinimumSeconds uint64 `json:"scheduleCadenceMinimumSeconds"`
	DefaultScheduleCadenceSeconds uint64 `json:"defaultScheduleCadenceSeconds"`
	MaximumRecipientsPerSchedule  uint64 `json:"maximumRecipientsPerSchedule"`
}

// Metadata is the report-discovery payload consumed by the HTTP route and UI.
type Metadata struct {
	Types  []Type `json:"types"`
	Limits Limits `json:"limits"`
}

func ReportMetadata(limits Limits) (Metadata, error) {
	if limits.MaximumWindowSeconds == 0 || limits.DefaultWindowSeconds == 0 || limits.MaximumRowsPerReport == 0 || limits.MaximumExportBytes == 0 || limits.ScheduleCadenceMinimumSeconds == 0 || limits.DefaultScheduleCadenceSeconds == 0 || limits.MaximumRecipientsPerSchedule == 0 {
		return Metadata{}, ErrInvalidInput
	}
	return Metadata{Types: append([]Type(nil), Types...), Limits: limits}, nil
}

// Generator produces a read-only product report.
type Generator interface {
	Generate(context.Context, Inputs) (Document, error)
}

// OnDemandGenerator answers a person or an agent: JSON in pages, and a CSV of
// every row.
type OnDemandGenerator interface {
	Page(ctx context.Context, input Inputs, cursor string, bounds PageBounds) ([]byte, error)
	ExportCSV(ctx context.Context, input Inputs) (*CSVExport, error)
}

// Schedule is the durable product selection which a future schedule store
// owns. Limits and persistence deliberately stay outside this core seam.
type Schedule struct {
	ID                        string
	Types                     []Type
	TitleID                   string // Required for a due TitlePatch input; not yet selectable in storage.
	Window                    Window
	Cadence                   time.Duration
	RecipientEmailIdentityIDs []string
}

// DueSchedule binds a due time to a schedule without deciding its delivery.
type DueSchedule struct {
	Schedule        Schedule
	DueAt           time.Time
	LeaseGeneration int64
}

// DigestIntent is the product payload handed to the existing transactional
// outbox writer. It contains no sender implementation or network behaviour.
type DigestIntent struct {
	ScheduleID                string
	DueAt                     time.Time
	Documents                 []Document
	RecipientEmailIdentityIDs []string
}

// ScheduleStore is the persistence seam for schedule management and claiming.
type ScheduleStore interface {
	NextDue(context.Context, time.Time) (DueSchedule, bool, error)
	MarkEnqueued(context.Context, pgx.Tx, string, time.Time, int64) error
}

// DigestOutboxWriter adapts report delivery to the existing outbox.
type DigestOutboxWriter interface {
	EnqueueReportDigest(context.Context, pgx.Tx, DigestIntent) error
}
