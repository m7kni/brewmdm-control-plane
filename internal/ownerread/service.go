// Package ownerread provides the closed Owner-facing Wave 2 projections.
package ownerread

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/actorname"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/emailaddress"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentactivity"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/openfindings"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrForbidden    = errors.New("owner read authority is unavailable")
	ErrNotFound     = errors.New("owner read resource is unavailable")
	ErrInvalidInput = errors.New("owner read input is invalid")
	ErrUnavailable  = errors.New("owner read service is unavailable")
)

// Service accepts pageItems from the integration-owned limits source. It has
// no fallback because a numeric bound belongs only to that source.
type Service struct {
	pool          *pgxpool.Pool
	pageItems     uint64
	responseBytes uint64
	emailIndex    EmailIndex
	// policyKeys tells a lost policy signing key from one that still opens.
	policyKeys policy.WrappingKeyProvider
}

// EmailIndex derives the blind index under which a verified directory contact
// address is stored. The process-owned envelope manager is the implementation.
type EmailIndex interface {
	EmailBlindIndex(ctx context.Context, canonicalEmail []byte) ([32]byte, error)
}

// SetEmailIndex attaches the blind-index derivation that lets a device search
// match a full verified email address. Without it, search matches no email.
func (service *Service) SetEmailIndex(index EmailIndex) error {
	if service == nil || index == nil || service.emailIndex != nil {
		return ErrUnavailable
	}
	service.emailIndex = index
	return nil
}

func NewService(pool *pgxpool.Pool, pageItems, responseBytes uint64) *Service {
	return &Service{pool: pool, pageItems: pageItems, responseBytes: responseBytes}
}

// WithPolicyKeys lets the reader try the policy signing keys. Without it, every
// key before a change that was not signed counts as lost.
func (service *Service) WithPolicyKeys(keys policy.WrappingKeyProvider) *Service {
	service.policyKeys = keys
	return service
}

type Device struct {
	DeviceName *string `json:"deviceName,omitempty"`
	// A present null is an operator clear, not an omitted projection.
	LogicalName               **string                    `json:"logicalName,omitempty"`
	ModelName                 *string                     `json:"modelName,omitempty"`
	ID                        string                      `json:"id"`
	Name                      string                      `json:"name"`
	Placement                 *string                     `json:"placement"`
	Platform                  string                      `json:"platform"`
	AuthorityStatus           string                      `json:"authorityStatus"`
	Liveness                  *string                     `json:"liveness"`
	LastSeenAt                time.Time                   `json:"lastSeenAt"`
	CreatedAt                 time.Time                   `json:"createdAt"`
	RevokedAt                 *time.Time                  `json:"revokedAt"`
	RetiredAt                 *time.Time                  `json:"retiredAt"`
	RetiredByOwnerUserID      *string                     `json:"retiredByOwnerUserId"`
	EnrollmentApprovalSource  string                      `json:"enrollmentApprovalSource"`
	ApprovingOwnerDisplayName *string                     `json:"approvingOwnerDisplayName,omitempty"`
	ApprovingOwnerUserID      *string                     `json:"approvingOwnerUserId"`
	EndpointUpdateVariant     string                      `json:"endpointUpdateVariant"`
	SourceVersions            *SourceVersions             `json:"sourceVersions"`
	UpdateRing                *string                     `json:"updateRing,omitempty"`
	LivenessEvaluation        *LivenessEvaluation         `json:"livenessEvaluation,omitempty"`
	Facts                     *DeviceFactsSummary         `json:"facts"`
	DDMFacts                  *statusfacts.EnrolmentFacts `json:"ddmFacts"`
	MDMEnrolment              *MDMEnrolmentSummary        `json:"mdmEnrolment"`
	RuntimeSurfaceStatus      *RuntimeSurfaceStatus       `json:"runtimeSurfaceStatus"`
	LinuxFormulaExecutor      *bool                       `json:"linuxFormulaExecutor,omitempty"`
	ScriptReadiness           **ScriptReadiness           `json:"scriptReadiness,omitempty"` // Detail only; null for non-Macs.
	CheckInHours              string                      `json:"checkInHours,omitempty"`
	PostureChanges            []FleetPostureChange        `json:"postureChanges,omitempty"`
	Disk                      *FleetDiskSample            `json:"disk,omitempty"`
	ScopedPolicyPublications  []time.Time                 `json:"scopedPolicyPublications,omitempty"`
	// Operator metadata columns, present only with fleet.metadata.read.
	AssignedUser *string `json:"assignedUser,omitempty"`
	AssetTag     *string `json:"assetTag,omitempty"`
	Department   *string `json:"department,omitempty"`
	Location     *string `json:"location,omitempty"`
}

// MDMEnrolmentSummary is evidence from one correlated device channel. A
// correlation attributes observations; it does not establish endpoint ownership.
type MDMEnrolmentSummary struct {
	Status      string                        `json:"status"`
	Supervised  *bool                         `json:"supervised"`
	EnrolmentID *string                       `json:"enrolmentId,omitempty"`
	Inactivity  *enrolmentactivity.Inactivity `json:"inactivity,omitempty"`
}

// RuntimeSurfaceStatus is the explicit current status reported by the daemon.
// It is not synthesized from endpoint liveness, polling, or a local socket.
type RuntimeSurfaceStatus struct {
	State      string    `json:"state"`
	ReportedAt time.Time `json:"reportedAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// DeviceFactsSummary is the bounded fleet-list projection of the broad facts
// document. The full document remains available from the device facts route.
// Status uses the same database-time cutoff returned with the fleet read, but
// remains distinct from endpoint liveness.
type DeviceFactsSummary struct {
	ObservationID   string    `json:"observationId"`
	CollectedAt     time.Time `json:"collectedAt"`
	AcceptedAt      time.Time `json:"acceptedAt"`
	Status          string    `json:"status"`
	OSVersion       string    `json:"osVersion"`
	OSBuild         string    `json:"osBuild"`
	ModelIdentifier *string   `json:"modelIdentifier"`
	MarketingName   *string   `json:"marketingName"`
	Architecture    string    `json:"architecture"`
	SerialNumber    *string   `json:"serialNumber"`
	// DistributionID is present, possibly null, on a Linux summary only.
	DistributionID json.RawMessage `json:"distributionId,omitempty"`
}

// ObservedTap is a read-only projection over package identities already
// retained in current inventory. It grants no package or tap admission.
type ObservedTap struct {
	Name     string `json:"name"`
	Devices  uint64 `json:"devices"`
	Packages uint64 `json:"packages"`
}

type ObservedTapPage struct {
	Items     []ObservedTap `json:"items"`
	Truncated bool          `json:"truncated"`
}

// LivenessEvaluation identifies the durable runtime policy and database-time
// cutoff used to classify authority-active endpoints in one read result.
type LivenessEvaluation struct {
	PolicyRevision uint64    `json:"policyRevision"`
	EvaluatedAt    time.Time `json:"evaluatedAt"`
	StaleCutoff    time.Time `json:"staleCutoff"`
}

// SourceVersions is the most recently accepted inventory source metadata. It
// is observational only; neither enrollment nor operation authorization reads
// these values.
type SourceVersions struct {
	AgentVersion    string  `json:"agentVersion"`
	HomebrewVersion string  `json:"homebrewVersion"`
	WorkbrewVersion *string `json:"workbrewVersion"`
}

type DevicePage struct {
	ReadOnlyFields     []string            `json:"readOnlyFields,omitempty"`
	Items              []Device            `json:"items"`
	NextCursor         *string             `json:"nextCursor"`
	LivenessEvaluation LivenessEvaluation  `json:"livenessEvaluation"`
	CheckInWindow      *FleetCheckInWindow `json:"checkInWindow,omitempty"`
}

// ListQuery is the closed, normalized set of list controls. Route adapters
// reject unknown or malformed controls before authentication; services repeat
// the closed validation so direct callers cannot widen a projection.
type ListQuery struct {
	Search    string
	Sort      string
	Direction string
	Cursor    string
	Filters   map[string]string
}

// DepthQuery is the closed console list grammar used by Fleet’s retained and
// current projections. The route layer rejects malformed URL encodings before
// authentication; the service repeats normalization for direct callers.
// Cursors carry a fixed-size fingerprint of the normalized query so they
// cannot traverse another result set.
type DepthQuery = ListQuery

type InventoryItem struct {
	Kind              string   `json:"kind"`
	Tap               *string  `json:"tap"`
	Token             string   `json:"token"`
	InstalledVersions []string `json:"installedVersions"`
	CurrentVersion    *string  `json:"currentVersion"`
	Outdated          bool     `json:"outdated"`
}

type InventoryPage struct {
	DeviceID                  string                                               `json:"deviceId"`
	CollectedAt               time.Time                                            `json:"collectedAt"`
	AcceptedAt                time.Time                                            `json:"acceptedAt"`
	CatalogueMetadata         []protocol.HomebrewInventoryCatalogueMetadataEntryV2 `json:"catalogueMetadata"`
	CatalogueMetadataComplete bool                                                 `json:"catalogueMetadataComplete"`
	Items                     []InventoryItem                                      `json:"items"`
	ItemsComplete             bool                                                 `json:"itemsComplete"`
	NextCursor                *string                                              `json:"nextCursor"`
}

type InventoryHistoryItem struct {
	ObservationID       string    `json:"observationId"`
	CollectedAt         time.Time `json:"collectedAt"`
	AcceptedAt          time.Time `json:"acceptedAt"`
	LastSeenCollectedAt time.Time `json:"lastSeenCollectedAt"`
	LastSeenAcceptedAt  time.Time `json:"lastSeenAcceptedAt"`
	AgentVersion        string    `json:"agentVersion"`
	HomebrewVersion     string    `json:"homebrewVersion"`
	WorkbrewVersion     *string   `json:"workbrewVersion"`
	ProjectionOutcome   string    `json:"projectionOutcome"`
	ChangesComplete     bool      `json:"changesComplete"`
}

type InventoryHistoryPage struct {
	DeviceID   string                 `json:"deviceId"`
	Items      []InventoryHistoryItem `json:"items"`
	NextCursor *string                `json:"nextCursor"`
}

// InventoryPackageChange is the readable package delta shared by adjacent
// history points and a net comparison between two points.
type InventoryPackageChange struct {
	Kind                        string   `json:"kind"`
	Identity                    string   `json:"identity"`
	ChangeKind                  string   `json:"changeKind"`
	BeforeInstalledVersions     []string `json:"beforeInstalledVersions"`
	AfterInstalledVersions      []string `json:"afterInstalledVersions"`
	BeforeInstalledVersionCount uint64   `json:"beforeInstalledVersionCount"`
	AfterInstalledVersionCount  uint64   `json:"afterInstalledVersionCount"`
	VersionsComplete            bool     `json:"versionsComplete"`
	cursorObservationID         string
	cursorOrdinal               int64
}

type InventoryHistoryDiff struct {
	DeviceID          string                   `json:"deviceId"`
	FromObservationID string                   `json:"fromObservationId"`
	ToObservationID   string                   `json:"toObservationId"`
	ChangesComplete   bool                     `json:"changesComplete"`
	Changes           []InventoryPackageChange `json:"changes"`
	NextCursor        *string                  `json:"nextCursor"`
}

type PackageCurrentDevice struct {
	DeviceID        string    `json:"deviceId"`
	DeviceName      string    `json:"deviceName"`
	FirstObservedAt time.Time `json:"firstObservedAt"`
}

type PackageCurrentDevicePage struct {
	Kind       string                 `json:"kind"`
	Identity   string                 `json:"identity"`
	Items      []PackageCurrentDevice `json:"items"`
	NextCursor *string                `json:"nextCursor"`
}

type PackageHistoryEvent struct {
	DeviceID                    string    `json:"deviceId"`
	DeviceName                  string    `json:"deviceName"`
	ObservationID               string    `json:"observationId"`
	ChangeKind                  string    `json:"changeKind"`
	OccurredAt                  time.Time `json:"occurredAt"`
	BeforeInstalledVersions     []string  `json:"beforeInstalledVersions"`
	AfterInstalledVersions      []string  `json:"afterInstalledVersions"`
	BeforeInstalledVersionCount uint64    `json:"beforeInstalledVersionCount"`
	AfterInstalledVersionCount  uint64    `json:"afterInstalledVersionCount"`
	VersionsComplete            bool      `json:"versionsComplete"`
}

type PackageHistoryEventPage struct {
	Kind       string                `json:"kind"`
	Identity   string                `json:"identity"`
	Items      []PackageHistoryEvent `json:"items"`
	NextCursor *string               `json:"nextCursor"`
}

type ComplianceHistoryItem struct {
	ExecutionID       string               `json:"executionId"`
	Operation         string               `json:"operation"`
	TargetKind        string               `json:"targetKind"`
	TargetIdentity    string               `json:"targetIdentity"`
	EffectiveRevision uint64               `json:"effectiveRevision"`
	Outcome           string               `json:"outcome"`
	Status            string               `json:"status"`
	AcceptedAt        time.Time            `json:"acceptedAt"`
	Clearance         *ComplianceClearance `json:"clearance,omitempty"`
}

type ComplianceClearance struct {
	ActorUserID string    `json:"actorUserId"`
	ClearedAt   time.Time `json:"clearedAt"`
	Reason      string    `json:"reason"`
}

type ComplianceHistoryPage struct {
	DeviceID   string                  `json:"deviceId"`
	Items      []ComplianceHistoryItem `json:"items"`
	NextCursor *string                 `json:"nextCursor"`
}

type TimelineItem struct {
	Kind       string    `json:"kind"`
	OccurredAt time.Time `json:"occurredAt"`
	eventID    string
}

type TimelinePage struct {
	DeviceID   string         `json:"deviceId"`
	Items      []TimelineItem `json:"items"`
	NextCursor *string        `json:"nextCursor"`
}

type PolicySection struct {
	Admission  string   `json:"admission"`
	Allowed    []string `json:"allowed"`
	Required   []string `json:"required"`
	Prohibited []string `json:"prohibited"`
}

type AdministratorContact struct {
	Email string `json:"email"`
}

// PolicyPackageReference is a closed, console-safe package identity from the
// signed active policy terms.
type PolicyPackageReference struct {
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
}

type Policy struct {
	ID                     *string                     `json:"id"`
	Revision               uint64                      `json:"revision"`
	ActivatedAt            *time.Time                  `json:"activatedAt"`
	ActivatedByOwnerUserID *string                     `json:"activatedByOwnerUserId"`
	Formulae               PolicySection               `json:"formulae"`
	Casks                  PolicySection               `json:"casks"`
	AdministratorContact   *AdministratorContact       `json:"administratorContact"`
	ForbiddenLicences      []string                    `json:"forbiddenLicences"`
	ForbiddenPackages      []PolicyPackageReference    `json:"forbiddenPackages"`
	AllowedTaps            []string                    `json:"allowedTaps"`
	TapTrustTerms          []protocol.TapTrustPairV1   `json:"tapTrustTerms"`
	UpgradeSafety          *policy.UpgradeSafetyIntent `json:"upgradeSafety,omitempty"`
}

type PolicyResponse struct {
	Policy Policy `json:"policy"`
}

// ListDevices returns the globally scoped collection of classified devices.
// Rows without a signed platform cannot be represented by the Fleet response.
// Authorization is authoritative inside the same read-only PostgreSQL transaction as the read.
func (service *Service) ListDevices(ctx context.Context, session auth.Session, cursor string) (DevicePage, error) {
	decoded, err := parseDeviceCursor(cursor)
	if err != nil {
		return DevicePage{}, ErrInvalidInput
	}
	var result DevicePage
	err = service.withAuthorizedActor(ctx, session, authz.FleetRead, func(tx pgx.Tx, actor auth.Actor, capabilities readPermissions) error {
		scope, err := resolveDeviceListScope(ctx, tx, actor, capabilities, nil)
		if err != nil {
			return err
		}
		evaluationState, err := livenessEvaluation(ctx, tx, decoded.Evaluation, decoded.EvaluationSignature)
		if err != nil {
			return err
		}
		evaluation := evaluationState.Evaluation
		result.LivenessEvaluation = evaluation
		rows, err := tx.Query(ctx, scope.cte(6)+`
			SELECT endpoint.id, endpoint.name, endpoint.placement, endpoint.platform,
			       endpoint.status,
			       CASE WHEN endpoint.status = 'active' THEN
			           CASE WHEN endpoint.last_seen_at < $5 THEN 'stale' ELSE 'current' END
			       ELSE NULL::text END,
			       endpoint.last_seen_at, endpoint.created_at, endpoint.revoked_at,
			       endpoint.enrollment_approval_source, endpoint.enrollment_approving_owner_user_id,
			       endpoint.endpoint_update_variant,
			       endpoint.retired_at, endpoint.retired_by_owner_user_id,
			       CASE WHEN $4::boolean`+scope.fieldFilter("ring")+` THEN endpoint.update_ring ELSE NULL::text END,
			       fact_observation.id::text, fact_observation.collected_at, fact_observation.accepted_at,
			       CASE WHEN fact_observation.id IS NULL THEN NULL::text WHEN fact_observation.collected_at < $5 THEN 'stale' ELSE 'current' END,
			       fact_observation.facts #>> '{operatingSystem,version}', fact_observation.facts #>> '{operatingSystem,build}',
			       fact_observation.facts #>> '{hardware,modelIdentifier}', fact_observation.facts #>> '{hardware,marketingName}',
			       fact_observation.facts #>> '{hardware,architecture}', fact_observation.facts #>> '{hardware,serialNumber}',
			       fact_observation.facts ->> 'platform', fact_observation.facts #>> '{operatingSystem,distributionId}'
			FROM managed_endpoints AS endpoint
			LEFT JOIN device_fact_heads AS fact_head ON fact_head.device_id = endpoint.id
			LEFT JOIN device_fact_observations AS fact_observation ON fact_observation.id = fact_head.observation_id
			WHERE endpoint.platform IS NOT NULL
			  AND ($1::timestamptz IS NULL OR (endpoint.created_at, endpoint.id) < ($1, $2::uuid))
			  `+scope.filter()+`
			ORDER BY endpoint.created_at DESC, endpoint.id DESC
			LIMIT $3`, scope.args(decoded.createdAt, decoded.id, service.queryLimit(), scope.ring.available(), evaluation.StaleCutoff)...)
		if err != nil {
			return fmt.Errorf("list devices: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanDeviceWithRing(rows)
			if err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate devices: %w", err)
		}
		selected := result.Items
		result.Items, result.NextCursor = pageDevices(result.Items, service.pageItems, evaluation, evaluationState.SigningKey)
		return service.attachDeviceProjection(ctx, tx, result.Items, deviceProjection{sourceVersions: selected, inactivity: !capabilities.delegated})
	})
	if err != nil {
		return DevicePage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []Device{}
	}
	return result, nil
}

// ComplianceRoster admits only the two newest-first reads that feed the
// compliance counts. Keeping the view in Filters binds it to the cursor.
func (q ListQuery) ComplianceRoster() bool {
	if q.Filters["view"] != "compliance" || q.Sort != "createdAt" || q.Direction != "desc" || q.Search != "" {
		return false
	}
	return len(q.Filters) == 1 || (len(q.Filters) == 2 && q.Filters["policyDeviation"] == "true")
}

// ListDevicesQuery is the server-ordered Fleet projection of classified devices. Its cursor binds
// the normalized controls and the authorised view, so neither can change
// between pages.
func (service *Service) ListDevicesQuery(ctx context.Context, session auth.Session, query ListQuery) (DevicePage, error) {
	roster := query.ComplianceRoster()
	query, err := normalizeDeviceListQuery(query)
	if err != nil || (roster && (session.ReadGrant != nil || session.AgentGrant != nil || session.SelectedGrant != nil)) {
		return DevicePage{}, ErrInvalidInput
	}
	view := fleetConsoleView
	if session.ReadGrant != nil || session.SelectedGrant != nil {
		view = fleetScopedView
	}
	cursor, err := parseBoundListCursor(query.Cursor, query, view)
	if err != nil {
		return DevicePage{}, ErrInvalidInput
	}
	var result DevicePage
	err = service.withAuthorizedActor(ctx, session, authz.FleetRead, func(tx pgx.Tx, actor auth.Actor, capabilities readPermissions) error {
		reads := deviceFilterReads(query.Filters)
		if query.Sort == "ring" || query.Filters["ring"] != "" {
			if capabilities.delegated {
				return ErrForbidden
			}
			reads = append(reads, authz.FleetRingRead)
		}
		if err := requireDeviceFilterReads(ctx, tx, session, reads); err != nil {
			return err
		}
		scope, err := resolveDeviceListScope(ctx, tx, actor, capabilities, reads)
		if err != nil {
			return err
		}
		evaluationState, err := livenessEvaluationWithSignature(ctx, tx, cursor.Evaluation, cursor.EvaluationSignature, func(key []byte) string {
			return boundListCursorSignature(key, cursor, view)
		})
		if err != nil {
			return err
		}
		evaluation := evaluationState.Evaluation
		result.LivenessEvaluation = evaluation
		tags := capabilities.field(authz.FleetMetadataManage, nil)
		ring := capabilities.field(authz.FleetRingManage, nil)
		if len(tags.ids) > 0 || len(ring.ids) > 0 {
			facts, err := secrettarget.AccessFacts(ctx, tx, session.UserID)
			if err != nil {
				return ErrUnavailable
			}
			if facts["operator.tags"] && len(tags.ids) > 0 {
				result.ReadOnlyFields = append(result.ReadOnlyFields, "tags")
			}
			if facts["ring"] && len(ring.ids) > 0 {
				result.ReadOnlyFields = append(result.ReadOnlyFields, "updateRing")
			}
		}
		canReadRing := scope.ring.available()
		order, err := deviceOrderClause(query.Sort, query.Direction)
		if err != nil {
			return ErrInvalidInput
		}
		search := escapeILIKE(query.Search)
		// A matching row would disclose metadata even though the response does
		// not carry those fields. Delegate only the same current fields as the
		// device details and custodian reads, never notes or private OIDC data.
		metadataSearch := ""
		if search != "" && scope.metadata.available() {
			metadataSearch = deviceMetadataSearchSQL
		}
		// A verified contact address is stored encrypted, so only a whole address
		// can match, by blind index, and only for a holder of the metadata read.
		var emailIndex any
		if metadataSearch != "" && service.emailIndex != nil {
			if canonical, err := emailaddress.Canonical(query.Search); err == nil {
				index, err := service.emailIndex.EmailBlindIndex(ctx, []byte(canonical))
				if err != nil {
					return ErrUnavailable
				}
				emailIndex = index[:]
			}
		}
		detailFilterSQL, detailFilterArgs := deviceDetailFilterSQL(query.Filters, 29+scope.slots())
		keyset, keyArgs := deviceKeyset(query, cursor)
		// Without search or filters, seek a page of visible devices before
		// joining facts. Apply scope before LIMIT so hidden devices never
		// consume page slots, even when creation times tie.
		endpointSource := "managed_endpoints"
		scopeFilter := scope.filter()
		if query.Sort == "createdAt" && search == "" && (len(query.Filters) == 0 || (roster && len(query.Filters) == 1)) {
			endpointSource = `(SELECT * FROM managed_endpoints AS endpoint
				WHERE endpoint.platform IS NOT NULL ` + keyset + ` ` + scopeFilter + `
				ORDER BY ` + order + ` LIMIT $19)`
			scopeFilter = ""
		}
		// Display names are loaded for the selected page below. Only a text
		// search needs those joins while selecting candidates.
		nameJoins, nameSearch := "", ""
		informationEnrolment := "NULL::uuid"
		if search != "" {
			nameJoins = mdminventory.AgentNames
			// Both searches require the same unambiguous device channel.
			informationEnrolment = "names.information_enrolment_id"
			nameSearch = `OR identity_names.device_name ILIKE '%' || $1 || '%' ESCAPE E'\\'
                   OR identity_names.logical_name ILIKE '%' || $1 || '%' ESCAPE E'\\'`
		}
		var behindActiveRelease []uuid.UUID
		if query.Filters["agentReleaseMismatch"] == "true" {
			behindActiveRelease, err = agentVersionsBehindActiveRelease(ctx, tx)
			if err != nil {
				return err
			}
		}
		pageItems := service.pageItems
		if roster {
			limits, err := adminapi.LimitsV1()
			if err != nil {
				return ErrUnavailable
			}
			pageItems = limits.CompliancePageItems
		}
		// Materialise a selected group's current IDs once. A correlated
		// membership check can walk the entire fleet to fill a short page.
		rows, err := tx.Query(ctx, scope.cte(29)+`
			SELECT endpoint.id, endpoint.name, endpoint.placement, endpoint.platform,
			       endpoint.status,
			       CASE WHEN endpoint.status = 'active' THEN
			           CASE
			               WHEN endpoint.first_authoritative_activity_at IS NULL THEN 'never-seen'
			               WHEN endpoint.last_seen_at < $10 THEN 'stale'
			               ELSE 'current'
			           END
			       ELSE NULL::text END,
			       endpoint.last_seen_at, endpoint.created_at, endpoint.revoked_at,
			       endpoint.enrollment_approval_source, endpoint.enrollment_approving_owner_user_id,
			       endpoint.endpoint_update_variant,
			       endpoint.retired_at, endpoint.retired_by_owner_user_id,
			       CASE WHEN $5::boolean`+scope.fieldFilter("ring")+` THEN endpoint.update_ring ELSE NULL::text END,
			       fact_observation.id::text, fact_observation.collected_at, fact_observation.accepted_at,
			       CASE WHEN fact_observation.id IS NULL THEN NULL::text WHEN fact_observation.collected_at < $10 THEN 'stale' ELSE 'current' END,
			       fact_observation.facts #>> '{operatingSystem,version}', fact_observation.facts #>> '{operatingSystem,build}',
			       fact_observation.facts #>> '{hardware,modelIdentifier}', fact_observation.facts #>> '{hardware,marketingName}',
			       fact_observation.facts #>> '{hardware,architecture}', fact_observation.facts #>> '{hardware,serialNumber}',
			       fact_observation.facts ->> 'platform', fact_observation.facts #>> '{operatingSystem,distributionId}'
			FROM `+endpointSource+` AS endpoint
			LEFT JOIN device_fact_heads AS fact_head ON fact_head.device_id = endpoint.id
			LEFT JOIN device_fact_observations AS fact_observation ON fact_observation.id = fact_head.observation_id
			`+nameJoins+`
			WHERE endpoint.platform IS NOT NULL
			  AND ($1::text = '' `+nameSearch+`
			       OR endpoint.id::text ILIKE '%' || $1 || '%' ESCAPE E'\\'
			       OR endpoint.name ILIKE '%' || $1 || '%' ESCAPE E'\\'
			       OR COALESCE(endpoint.placement, '') ILIKE '%' || $1 || '%' ESCAPE E'\\'
			       OR endpoint.status ILIKE '%' || $1 || '%' ESCAPE E'\\'
			       OR COALESCE(fact_observation.facts #>> '{hardware,serialNumber}', '') ILIKE '%' || $1 || '%' ESCAPE E'\\'
			       OR (endpoint.platform = 'macos' AND (
			           (fact_observation.facts #>> '{hardware,marketingName}') ILIKE '%' || $1 || '%' ESCAPE E'\\'
			           OR (fact_observation.facts #>> '{hardware,modelIdentifier}') ILIKE '%' || $1 || '%' ESCAPE E'\\'))
			       OR ($22::boolean AND EXISTS (SELECT 1 FROM mdm_inventory_facts f`+mdminventory.AcknowledgedInformationJoins+`
			          WHERE f.enrolment_id=`+informationEnrolment+`
			            AND f.request_type='DeviceInformation' AND f.path=ANY($21::text[])
			            AND (`+mdminventory.InformationSearchText+`) ILIKE '%' || $1 || '%' ESCAPE E'\\'))
			       OR (TRUE`+scope.fieldFilter("metadata")+` AND (FALSE`+metadataSearch+`
			       OR ($28::bytea IS NOT NULL AND EXISTS (SELECT 1 FROM device_directory_assignments email_assignment
			          JOIN oidc_identities email_identity ON email_identity.issuer = email_assignment.provider AND email_identity.subject = email_assignment.subject_id
			          JOIN user_email_identities email_contact ON email_contact.user_id = email_identity.user_id
			          WHERE email_assignment.device_id = endpoint.id AND email_assignment.ended_at IS NULL AND email_assignment.kind = 'user'
			            AND email_contact.blind_index_version = 1 AND email_contact.blind_index = $28
			            AND email_contact.source = 'oidc' AND email_contact.state = 'verified')))))
			  AND ($2::text = '' OR endpoint.status = $2)
			  AND ($3::text = '' OR endpoint.placement = $3)
			  AND ($4::text = '' OR (endpoint.platform = 'macos' AND endpoint.update_ring = $4))
			  AND ($9::text = '' OR (
			       endpoint.status = 'active'
			       AND CASE
			           WHEN endpoint.first_authoritative_activity_at IS NULL THEN 'never-seen'
			           WHEN endpoint.last_seen_at < $10 THEN 'stale'
			           ELSE 'current'
			       END = $9
			  ))
			  AND ($11::boolean IS NULL OR endpoint.id = ANY($20::uuid[]))
			  `+scopeFilter+`
			  AND ($12::boolean IS NULL OR (endpoint.status = 'active' AND EXISTS (
			       SELECT 1
			       FROM device_homebrew_compliance_state AS dashboard_compliance
			       WHERE dashboard_compliance.device_id = endpoint.id
			         AND dashboard_compliance.status = 'non-compliant'
			  )))
			  AND ($13::boolean IS NULL OR (endpoint.retired_at IS NOT NULL) = $13)
			  AND ($14::text = '' OR EXISTS (
			       SELECT 1 FROM device_homebrew_inventory_current_packages AS licence_package
			       WHERE licence_package.device_id = endpoint.id
			         AND licence_package.kind = 'formula' AND licence_package.license = $14
			  ))
			  AND ($23::text = '' OR fact_observation.facts #>> '{operatingSystem,version}' = $23)
			  AND ($24::boolean IS NULL OR (`+deviceMDMChannelSQL("bool_and(e.supervised)")+`) = $24)
			  AND ($25::text = '' OR EXISTS (`+deviceMDMChannelSQL("1")+` AND e.enrolment_type = $25))
			  AND ($26::text = '' OR `+deviceAssignedUserSQL+`)
			  AND ($27::uuid IS NULL OR endpoint.id = ANY (ARRAY(
			       SELECT filter_member.endpoint_id FROM device_groups AS filter_group
			       JOIN device_group_memberships AS filter_member
			         ON filter_member.group_id = filter_group.id AND filter_member.revision = filter_group.current_revision
			       WHERE filter_group.id = $27`+scope.groupFilter()+`
			  )))
			  `+detailFilterSQL+`
			  AND (NOT $15::boolean OR EXISTS (
			       SELECT 1 FROM device_homebrew_inventory_current_packages AS unknown_licence_package
			       WHERE unknown_licence_package.device_id = endpoint.id
			         AND unknown_licence_package.kind = 'formula' AND unknown_licence_package.license IS NULL
			  ))
			  AND ($16::text = '' OR endpoint.id IN (
			       `+openfindings.Subjects+`
			       SELECT vulnerability_finding.device_id FROM subjects AS vulnerability_finding
			       WHERE vulnerability_finding.kind = $16
			         AND CASE WHEN vulnerability_finding.tap_key = '' THEN vulnerability_finding.token ELSE vulnerability_finding.tap_key || '/' || vulnerability_finding.token END = $17
			         AND ($18::text = '' OR vulnerability_finding.advisory_id = $18)
			  ))
			  `+keyset+`
			ORDER BY `+order+`
			LIMIT $19`, append(scope.args(append([]any{search, query.Filters["status"], query.Filters["placement"], query.Filters["ring"], canReadRing}, append(keyArgs, query.Filters["liveness"], evaluation.StaleCutoff, optionalTrueFilter(query.Filters["agentReleaseMismatch"]), optionalTrueFilter(query.Filters["policyDeviation"]), optionalBoolFilter(query.Filters["retired"]), query.Filters["license"], query.Filters["licenseUnknown"] == "true", query.Filters["vulnerabilityKind"], query.Filters["vulnerabilityIdentity"], query.Filters["vulnerabilityAdvisoryId"], pageItems+1, behindActiveRelease, mdminventory.AdditionalInformationPaths(), !capabilities.delegated, query.Filters["osVersion"], optionalBoolFilter(query.Filters["supervised"]), query.Filters["enrolmentType"], escapeILIKE(query.Filters["user"]), optionalUUIDFilter(query.Filters["group"]), emailIndex)...)...), detailFilterArgs...)...)
		if err != nil {
			return fmt.Errorf("list queried devices: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanDeviceWithRing(rows)
			if err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate queried devices: %w", err)
		}
		selected := result.Items
		if uint64(len(result.Items)) > pageItems {
			result.Items = result.Items[:pageItems]
			last := result.Items[len(result.Items)-1]
			nextCursor := deviceListCursorFromItem(query.Sort, last)
			if deviceSortKeySQL(query.Sort) != "" {
				key, err := deviceSortKey(ctx, tx, query.Sort, last.ID)
				if err != nil {
					return err
				}
				nextCursor.Key, nextCursor.Null = "", key == nil
				if key != nil {
					nextCursor.Key = *key
				}
			}
			nextCursor.Evaluation = evaluation
			next := encodeBoundListCursor(nextCursor, query, view, evaluationState.SigningKey)
			result.NextCursor = &next
		}
		if err := service.attachDeviceProjection(ctx, tx, result.Items, deviceProjection{sourceVersions: selected, inactivity: !capabilities.delegated, metadata: scope.metadata, user: scope.user}); err != nil {
			return err
		}
		if roster {
			// A large projection can reach the response limit before the row
			// limit. Resume at the last returned row, including on a short
			// final page. The counts do not need the Fleet history charts.
			for len(result.Items) > 0 {
				fits, err := fitsJSONResponse(result, service.responseBytes)
				if err != nil || fits {
					return err
				}
				result.Items = result.Items[:len(result.Items)/2]
				if len(result.Items) == 0 {
					return ErrUnavailable
				}
				next := deviceListCursorFromItem(query.Sort, result.Items[len(result.Items)-1])
				next.Evaluation = evaluation
				encoded := encodeBoundListCursor(next, query, view, evaluationState.SigningKey)
				result.NextCursor = &encoded
			}
			return nil
		}
		if !capabilities.delegated {
			return attachCheckInHistory(ctx, tx, &result, evaluationState.TransactionAt, scope.user, capabilities.field(authz.PolicyRead, scope.qualified))
		}
		return nil
	})
	if err != nil {
		return DevicePage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []Device{}
	}
	return result, nil
}

// deviceMDMChannelSQL selects from the active device-channel enrolments of the
// endpoint, the same set the list's MDM enrolment summary reads.
func deviceMDMChannelSQL(selected string) string {
	return `SELECT ` + selected + ` FROM mdm_agent_device_correlations AS c
			       JOIN mdm_enrolments AS e ON e.device_channel_id = c.device_channel_id
			        AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
			       WHERE c.agent_device_id = endpoint.id AND c.status='verified'`
}

// deviceAssignedUserSQL matches the current custodian label and the live
// directory assignment, the sources of the assigned user column.
const deviceAssignedUserSQL = `(EXISTS (SELECT 1 FROM device_custodian_assignments custodian
        WHERE custodian.device_id = endpoint.id AND custodian.effective_until IS NULL
          AND custodian.label ILIKE '%' || $26 || '%' ESCAPE E'\\')
    OR EXISTS (SELECT 1 FROM device_directory_assignments a ` + deviceassignment.AssignmentDirectoryJoinSQL + `
        WHERE a.device_id = endpoint.id AND a.ended_at IS NULL
          AND (a.label ILIKE '%' || $26 || '%' ESCAPE E'\\'
            OR s.user_name ILIKE '%' || $26 || '%' ESCAPE E'\\'
            OR s.display_name ILIKE '%' || $26 || '%' ESCAPE E'\\')))`

// deviceDetailFilterSQL holds the clauses that read the operator details, and
// their arguments numbered from first. It names device_details columns only
// when a filter asks, so an unfiltered list does not depend on them.
func deviceDetailFilterSQL(filters map[string]string, first int) (string, []any) {
	var sql strings.Builder
	var args []any
	add := func(clause string, value any) {
		args = append(args, value)
		sql.WriteString(strings.ReplaceAll(clause, "@", "$"+strconv.Itoa(first+len(args)-1)))
	}
	if tag := filters["tag"]; tag != "" {
		add(`AND EXISTS (SELECT 1 FROM device_details AS tag_details, unnest(tag_details.tags) AS device_tag
			       WHERE tag_details.device_id = endpoint.id AND lower(device_tag) = lower(@::text))
`, tag)
	}
	if platform := filters["platform"]; platform != "" {
		add(`AND endpoint.platform = @::text
`, platform)
	}
	if days := optionalDaysFilter(filters["warrantyEndsWithinDays"]); days != nil {
		add(`AND EXISTS (SELECT 1 FROM device_details AS warranty_details
			       WHERE warranty_details.device_id = endpoint.id
			         AND warranty_details.warranty_end - (clock_timestamp() AT TIME ZONE 'UTC')::date BETWEEN 0 AND @::int)
`, days)
	}
	if days := optionalDaysFilter(filters["leaseEndsWithinDays"]); days != nil {
		add(`AND EXISTS (SELECT 1 FROM device_details AS lease_details
			       WHERE lease_details.device_id = endpoint.id
			         AND lease_details.lease_end - (clock_timestamp() AT TIME ZONE 'UTC')::date BETWEEN 0 AND @::int)
`, days)
	}
	return sql.String(), args
}

// optionalDaysFilter reads a whole number of days that fits the SQL integer, or
// nil when the filter is absent or is not one.
func optionalDaysFilter(value string) any {
	days, err := strconv.ParseUint(value, 10, 31)
	if err != nil {
		return nil
	}
	return int32(days)
}

func optionalBoolFilter(value string) any {
	if value == "" {
		return nil
	}
	return value == "true"
}

func optionalUUIDFilter(value string) any {
	if parsed, err := canonicalid.Read(value); err == nil {
		return parsed
	}
	return nil
}

// queueDeviceMetadata fills the operator metadata columns of one page. The
// caller holds fleet.metadata.read; the assigned user is the live directory
// assignment, else the current custodian label.
func queueDeviceMetadata(batch *pgx.Batch, devices []Device, ids []uuid.UUID, positions map[uuid.UUID]int, include deviceProjection) {
	batch.Queue(`
		SELECT ids.id, details.asset_tag, details.department, details.location,
		       COALESCE(CASE a.kind WHEN 'user' THEN COALESCE(s.display_name, s.user_name) WHEN 'label' THEN a.label WHEN 'shared' THEN 'Shared device' END, custodian.label)
		FROM unnest($1::uuid[]) AS ids(id)
		LEFT JOIN device_details AS details ON details.device_id = ids.id
		LEFT JOIN device_custodian_assignments AS custodian ON custodian.device_id = ids.id AND custodian.effective_until IS NULL
		LEFT JOIN device_directory_assignments AS a ON a.device_id = ids.id AND a.ended_at IS NULL `+deviceassignment.AssignmentDirectoryJoinSQL+`
		WHERE $2::boolean OR ids.id IN (SELECT m.endpoint_id FROM public.access_rows($3::uuid,$4::uuid[],false,NULL::uuid[]) s
		JOIN device_groups g ON g.id=s.group_id JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision)`, ids, include.metadata.fleet, include.user, include.metadata.ids).Query(func(rows pgx.Rows) error {
		for rows.Next() {
			var id uuid.UUID
			var assetTag, department, location, assigned *string
			if err := rows.Scan(&id, &assetTag, &department, &location, &assigned); err != nil {
				return err
			}
			device := &devices[positions[id]]
			device.AssetTag, device.Department, device.Location, device.AssignedUser = assetTag, department, location, assigned
		}
		return rows.Err()
	})
}

// deviceListScope filters a device list in the service transaction using
// QualifyForList and a single once-evaluated access_rows CTE, never relying
// solely on the HTTP narrowed flag.
type deviceListScope struct {
	user           uuid.UUID
	qualified      []uuid.UUID
	tokenGroups    []uuid.UUID
	restricted     bool
	ring, metadata fieldAccess
}

func resolveDeviceListScope(ctx context.Context, tx pgx.Tx, actor auth.Actor, permissions readPermissions, reads []authz.Capability) (deviceListScope, error) {
	qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("ownerread.devices.list", append([]authz.Capability{authz.FleetRead}, reads...)...))
	if err != nil {
		return deviceListScope{}, readAuthorityError(err)
	}
	restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return deviceListScope{}, ErrUnavailable
	}
	return deviceListScope{user: actor.Principal.UserID, qualified: qualified, tokenGroups: actor.TokenGroups, restricted: restricted,
		ring: permissions.field(authz.FleetRingRead, qualified), metadata: permissions.field(authz.FleetMetadataRead, qualified)}, nil
}

// cte evaluates access_rows once when either devices or fields have limits.
func (scope deviceListScope) cte(start int) string {
	if scope.slots() == 0 {
		return ""
	}
	fields := ""
	if scope.mixed() {
		fields = fmt.Sprintf(", assignment_id = ANY($%d::uuid[]) AS ring, assignment_id = ANY($%d::uuid[]) AS metadata", start+3, start+4)
	}
	return fmt.Sprintf(`WITH access_scope AS MATERIALIZED (
		SELECT fleet, group_id%s
		FROM public.access_rows($%d::uuid, $%d::uuid[], false, $%d::uuid[])
	) `, fields, start, start+1, start+2)
}

// filter keeps the published membership query independent of the candidate
// endpoint so PostgreSQL can hash the visible IDs once for the page.
func (scope deviceListScope) filter() string {
	if !scope.restricted {
		return ""
	}
	return `AND (
		EXISTS (SELECT 1 FROM access_scope WHERE fleet)
		OR endpoint.id IN (
			SELECT member.endpoint_id
			FROM access_scope AS scope
			JOIN device_groups AS scope_group ON scope_group.id = scope.group_id
			JOIN device_group_memberships AS member
			  ON member.group_id = scope_group.id AND member.revision = scope_group.current_revision
		)
	)`
}

// groupFilter constrains an explicit group filter to permitted groups when
// the caller is restricted, keeping fleet-wide queries free of access_scope.
func (scope deviceListScope) groupFilter() string {
	if !scope.restricted {
		return ""
	}
	return `
			         AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet)
			              OR EXISTS (SELECT 1 FROM access_scope WHERE group_id = filter_group.id))`
}

// slots is the number of arguments args adds after the list arguments.
func (scope deviceListScope) slots() int {
	if scope.mixed() {
		return 5
	}
	if !scope.restricted {
		return 0
	}
	return 3
}

func (scope deviceListScope) args(values ...any) []any {
	if scope.slots() == 0 {
		return values
	}
	values = append(values, scope.user, scope.qualified, scope.tokenGroups)
	if scope.mixed() {
		return append(values, scope.ring.ids, scope.metadata.ids)
	}
	return values
}

const deviceMetadataSearchSQL = `
    OR EXISTS (SELECT 1 FROM device_details details WHERE details.device_id = endpoint.id
        AND (details.asset_tag ILIKE '%' || $1 || '%' ESCAPE E'\\'
          OR details.department ILIKE '%' || $1 || '%' ESCAPE E'\\'
          OR details.location ILIKE '%' || $1 || '%' ESCAPE E'\\'
          OR EXISTS (SELECT 1 FROM unnest(details.tags) AS device_tag WHERE device_tag ILIKE '%' || $1 || '%' ESCAPE E'\\')))
    OR EXISTS (SELECT 1 FROM device_custodian_assignments custodian
        WHERE custodian.device_id = endpoint.id AND custodian.effective_until IS NULL
          AND custodian.label ILIKE '%' || $1 || '%' ESCAPE E'\\')
    OR EXISTS (SELECT 1 FROM device_directory_assignments a ` + deviceassignment.AssignmentDirectoryJoinSQL + `
        WHERE a.device_id = endpoint.id AND a.ended_at IS NULL
          AND (a.label ILIKE '%' || $1 || '%' ESCAPE E'\\'
            OR s.user_name ILIKE '%' || $1 || '%' ESCAPE E'\\'
            OR s.display_name ILIKE '%' || $1 || '%' ESCAPE E'\\'))`

// deviceFilterReads names the authority, beyond fleet.read, that reads the
// answer of each device list filter elsewhere: the dashboard's release mismatch
// tile and the vulnerability reads. A filter answers device by device, so
// without it the list would disclose the answer to a holder of fleet.read alone.
// The ring filter is checked beside the ring column it belongs to.
func deviceFilterReads(filters map[string]string) []authz.Capability {
	var reads []authz.Capability
	if filters["agentReleaseMismatch"] != "" {
		reads = append(reads, authz.EndpointUpdateRead)
	}
	if filters["vulnerabilityKind"] != "" {
		reads = append(reads, authz.VulnerabilitiesRead)
	}
	if filters["user"] != "" {
		reads = append(reads, authz.FleetMetadataRead)
	}
	if filters["group"] != "" {
		reads = append(reads, authz.DeviceGroupsRead)
	}
	if filters["tag"] != "" || filters["warrantyEndsWithinDays"] != "" || filters["leaseEndsWithinDays"] != "" {
		reads = append(reads, authz.FleetMetadataRead)
	}
	return reads
}

// requireDeviceFilterReads checks deviceFilterReads in the caller's snapshot. A
// grant carries one operation, so its issuer's current capabilities bound what
// its filters may disclose.
func requireDeviceFilterReads(ctx context.Context, tx pgx.Tx, session auth.Session, reads []authz.Capability) error {
	if len(reads) == 0 {
		return nil
	}
	if session.AgentGrant != nil {
		err := auth.RequireAgentGrant(ctx, tx, session, authz.FleetRead, false, reads...)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	if session.ReadGrant != nil || session.SelectedGrant != nil {
		return ErrForbidden
	}
	return nil
}

func agentVersionsBehindActiveRelease(ctx context.Context, tx pgx.Tx) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		SELECT endpoint.id, observation.agent_version, resolved.release_version
		FROM managed_endpoints AS endpoint
		JOIN device_homebrew_inventory_heads AS head ON head.device_id = endpoint.id
		JOIN homebrew_inventory_observations AS observation
		  ON observation.device_id = head.device_id AND observation.observation_id = head.observation_id
		JOIN LATERAL (
			SELECT release.release_version
			FROM endpoint_update_releases AS release
			JOIN endpoint_update_rollout_rings AS rollout
			  ON rollout.release_id = release.id AND rollout.ring = endpoint.update_ring
			WHERE rollout.state = 'active' AND release.endpoint_update_variant = endpoint.endpoint_update_variant
			ORDER BY release.created_at DESC, release.id DESC
			LIMIT 1
		) AS resolved ON true
		WHERE endpoint.status = 'active' AND endpoint.platform = 'macos'`)
	if err != nil {
		return nil, fmt.Errorf("list active agent versions: %w", err)
	}
	defer rows.Close()
	result := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		var agentVersion, releaseVersion string
		if err := rows.Scan(&id, &agentVersion, &releaseVersion); err != nil {
			return nil, fmt.Errorf("scan active agent version: %w", err)
		}
		if dashboardVersionPrecedes(agentVersion, releaseVersion) {
			result = append(result, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active agent versions: %w", err)
	}
	return result, nil
}

func (service *Service) Device(ctx context.Context, session auth.Session, deviceID string) (Device, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return Device{}, ErrInvalidInput
	}
	var result Device
	err = service.withAuthorizedActor(ctx, session, authz.FleetRead, func(tx pgx.Tx, actor auth.Actor, capabilities readPermissions) error {
		decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("ownerread.device", authz.FleetRead),
			devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result == auth.Invisible {
			return ErrNotFound
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		canReadRing := !capabilities.delegated
		if canReadRing {
			ringDecision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("ownerread.device.ring", authz.FleetRead, authz.FleetRingRead),
				devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id})
			if err != nil {
				return ErrUnavailable
			}
			canReadRing = ringDecision.Result == auth.Permit
		}
		evaluationState, err := livenessEvaluation(ctx, tx, LivenessEvaluation{}, "")
		if err != nil {
			return err
		}
		evaluation := evaluationState.Evaluation
		row := tx.QueryRow(ctx, `
			SELECT endpoint.id, endpoint.name, endpoint.placement, endpoint.platform,
			       endpoint.status,
			       CASE WHEN endpoint.status = 'active' THEN
			           CASE WHEN endpoint.last_seen_at < $3 THEN 'stale' ELSE 'current' END
			       ELSE NULL::text END,
			       endpoint.last_seen_at, endpoint.created_at, endpoint.revoked_at,
			       endpoint.enrollment_approval_source, endpoint.enrollment_approving_owner_user_id,
			       endpoint.endpoint_update_variant,
			       endpoint.retired_at, endpoint.retired_by_owner_user_id,
			       CASE WHEN $2::boolean THEN endpoint.update_ring ELSE NULL::text END,
			       fact_observation.id::text, fact_observation.collected_at, fact_observation.accepted_at,
			       CASE WHEN fact_observation.id IS NULL THEN NULL::text WHEN fact_observation.collected_at < $3 THEN 'stale' ELSE 'current' END,
			       fact_observation.facts #>> '{operatingSystem,version}', fact_observation.facts #>> '{operatingSystem,build}',
			       fact_observation.facts #>> '{hardware,modelIdentifier}', fact_observation.facts #>> '{hardware,marketingName}',
			       fact_observation.facts #>> '{hardware,architecture}', fact_observation.facts #>> '{hardware,serialNumber}',
			       fact_observation.facts ->> 'platform', fact_observation.facts #>> '{operatingSystem,distributionId}'
			FROM managed_endpoints AS endpoint
			LEFT JOIN device_fact_heads AS fact_head ON fact_head.device_id = endpoint.id
			LEFT JOIN device_fact_observations AS fact_observation ON fact_observation.id = fact_head.observation_id
			WHERE endpoint.id = $1`, id, canReadRing, evaluation.StaleCutoff)
		item, err := scanDeviceWithRing(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read device: %w", err)
		}
		item.LivenessEvaluation = &evaluation
		result = item
		mdmItems := []Device{result}
		if err := service.attachDeviceProjection(ctx, tx, mdmItems, deviceProjection{enrolmentID: !capabilities.delegated}); err != nil {
			return err
		}
		result = mdmItems[0]
		result.ApprovingOwnerDisplayName, err = actorname.Resolve(ctx, tx, item.ApprovingOwnerUserID)
		if err != nil {
			return err
		}
		result.SourceVersions, err = sourceVersions(ctx, tx, id)
		if err != nil {
			return err
		}
		result.RuntimeSurfaceStatus, err = runtimeSurfaceStatus(ctx, tx, id.String())
		if err != nil {
			return err
		}
		if item.Platform == "linux" {
			ready := false
			if item.AuthorityStatus == "active" {
				ready, err = deviceauthority.HasLinuxFormulaExecutor(ctx, tx, id)
				if err != nil {
					return err
				}
			}
			result.LinuxFormulaExecutor = &ready
		}
		var readiness *ScriptReadiness
		if item.Platform == "macos" {
			readiness, err = service.readScriptReadiness(ctx, tx, id)
			if err != nil {
				return err
			}
		}
		result.ScriptReadiness = &readiness
		return nil
	})
	if err != nil {
		return Device{}, classify(err)
	}
	return result, nil
}

func runtimeSurfaceStatus(ctx context.Context, tx pgx.Tx, deviceID string) (*RuntimeSurfaceStatus, error) {
	var value RuntimeSurfaceStatus
	err := tx.QueryRow(ctx, `SELECT state, reported_at, updated_at FROM device_runtime_surface_status WHERE device_id = $1`, deviceID).Scan(&value.State, &value.ReportedAt, &value.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || (value.State != "startup-retrying" && value.State != "surfaces-ready") || value.ReportedAt.IsZero() || value.UpdatedAt.IsZero() {
		return nil, ErrUnavailable
	}
	value.ReportedAt, value.UpdatedAt = value.ReportedAt.UTC(), value.UpdatedAt.UTC()
	return &value, nil
}

func (service *Service) InventoryHistory(ctx context.Context, session auth.Session, deviceID, cursor string) (InventoryHistoryPage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return InventoryHistoryPage{}, ErrInvalidInput
	}
	decoded, err := parseHistoryCursor(cursor)
	if err != nil {
		return InventoryHistoryPage{}, ErrInvalidInput
	}
	result := InventoryHistoryPage{DeviceID: id.String()}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, id, "ownerread.inventory-history"); err != nil {
			return err
		}
		if err := assertDevice(ctx, tx, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT observation_id, collected_at, accepted_at,
			       last_seen_collected_at, last_seen_accepted_at,
			       agent_version, homebrew_version, workbrew_version, projection_outcome,
			       package_changes_complete
			FROM homebrew_inventory_observations
			WHERE device_id = $1
			  AND projection_outcome IN ('baseline', 'advanced-changed')
			  AND ($2::timestamptz IS NULL OR (accepted_at, observation_id) < ($2, $3::uuid))
			ORDER BY accepted_at DESC, observation_id DESC
			LIMIT $4`, id, decoded.at, decoded.id, service.queryLimit())
		if err != nil {
			return fmt.Errorf("list inventory history: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item InventoryHistoryItem
			if err := rows.Scan(
				&item.ObservationID, &item.CollectedAt, &item.AcceptedAt,
				&item.LastSeenCollectedAt, &item.LastSeenAcceptedAt,
				&item.AgentVersion, &item.HomebrewVersion, &item.WorkbrewVersion, &item.ProjectionOutcome,
				&item.ChangesComplete,
			); err != nil {
				return err
			}
			if _, err := canonicalUUID(item.ObservationID); err != nil || item.AgentVersion == "" || item.HomebrewVersion == "" || !operatorHistoryOutcome(item.ProjectionOutcome) || item.LastSeenCollectedAt.Before(item.CollectedAt) || item.LastSeenAcceptedAt.Before(item.AcceptedAt) {
				return ErrUnavailable
			}
			item.CollectedAt, item.AcceptedAt = item.CollectedAt.UTC(), item.AcceptedAt.UTC()
			item.LastSeenCollectedAt, item.LastSeenAcceptedAt = item.LastSeenCollectedAt.UTC(), item.LastSeenAcceptedAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate inventory history: %w", err)
		}
		result.Items, result.NextCursor = pageInventoryHistory(result.Items, service.pageItems)
		return nil
	})
	if err != nil {
		return InventoryHistoryPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []InventoryHistoryItem{}
	}
	return result, nil
}

func (service *Service) InventoryHistoryQuery(ctx context.Context, session auth.Session, deviceID string, query DepthQuery) (InventoryHistoryPage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return InventoryHistoryPage{}, ErrInvalidInput
	}
	resource := deviceDepthResource(id.String())
	query, cursor, err := normalizeDepthCursorForResource("inventory-history", resource, query)
	if err != nil {
		return InventoryHistoryPage{}, ErrInvalidInput
	}
	historyColumns := map[string]string{
		"collectedAt": "observation.collected_at", "acceptedAt": "observation.accepted_at", "lastSeenCollectedAt": "observation.last_seen_collected_at", "lastSeenAcceptedAt": "observation.last_seen_accepted_at",
	}
	order, err := depthOrder(query.Sort, query.Direction, historyColumns)
	if err != nil {
		return InventoryHistoryPage{}, ErrInvalidInput
	}
	result := InventoryHistoryPage{DeviceID: id.String()}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, id, "ownerread.inventory-history"); err != nil {
			return err
		}
		if err := assertDevice(ctx, tx, id); err != nil {
			return err
		}
		search := escapeILIKE(query.Search)
		rows, err := tx.Query(ctx, `
			SELECT observation.observation_id, observation.collected_at, observation.accepted_at,
			       observation.last_seen_collected_at, observation.last_seen_accepted_at,
			       observation.agent_version, observation.homebrew_version, observation.workbrew_version, observation.projection_outcome,
			       observation.package_changes_complete
			FROM homebrew_inventory_observations AS observation
			WHERE observation.device_id = $1 AND observation.projection_outcome IN ('baseline', 'advanced-changed')
			  AND ($2::text = '' OR observation.observation_id::text ILIKE '%' || $2 || '%' ESCAPE E'\\' OR observation.agent_version ILIKE '%' || $2 || '%' ESCAPE E'\\' OR observation.homebrew_version ILIKE '%' || $2 || '%' ESCAPE E'\\' OR COALESCE(observation.workbrew_version, '') ILIKE '%' || $2 || '%' ESCAPE E'\\' OR observation.projection_outcome ILIKE '%' || $2 || '%' ESCAPE E'\\')
			  AND ($3::text = '' OR observation.projection_outcome = $3)
			  AND ($4::text = '' OR observation.package_changes_complete = ($4::text = 'true'))
			  AND ($5::timestamptz IS NULL OR (`+historyColumns[query.Sort]+`, observation.observation_id) `+depthSeekOperator(query.Direction)+` ($5::timestamptz, $6::uuid))
			ORDER BY `+order+`, observation.observation_id `+query.Direction+`
			LIMIT $7`, id, search, query.Filters["projectionOutcome"], query.Filters["changesComplete"], depthCursorKey(cursor, 0), depthCursorKey(cursor, 1), service.queryLimit())
		if err != nil {
			return fmt.Errorf("list queried inventory history: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item InventoryHistoryItem
			if err := rows.Scan(&item.ObservationID, &item.CollectedAt, &item.AcceptedAt, &item.LastSeenCollectedAt, &item.LastSeenAcceptedAt, &item.AgentVersion, &item.HomebrewVersion, &item.WorkbrewVersion, &item.ProjectionOutcome, &item.ChangesComplete); err != nil {
				return err
			}
			if _, err := canonicalUUID(item.ObservationID); err != nil || item.AgentVersion == "" || item.HomebrewVersion == "" || !operatorHistoryOutcome(item.ProjectionOutcome) || item.LastSeenCollectedAt.Before(item.CollectedAt) || item.LastSeenAcceptedAt.Before(item.AcceptedAt) {
				return ErrUnavailable
			}
			item.CollectedAt, item.AcceptedAt, item.LastSeenCollectedAt, item.LastSeenAcceptedAt = item.CollectedAt.UTC(), item.AcceptedAt.UTC(), item.LastSeenCollectedAt.UTC(), item.LastSeenAcceptedAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate queried inventory history: %w", err)
		}
		hasMore := uint64(len(result.Items)) > service.pageItems
		if hasMore {
			result.Items = result.Items[:service.pageItems]
		}
		if hasMore {
			last := result.Items[len(result.Items)-1]
			result.NextCursor = nextDepthCursor("inventory-history", resource, query, true, inventoryHistoryCursorTime(last, query.Sort), last.ObservationID)
		}
		return nil
	})
	if err != nil {
		return InventoryHistoryPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []InventoryHistoryItem{}
	}
	return result, nil
}

// InventoryHistoryDiff collapses all retained adjacent package transitions
// between two visible history points into their net result.
func (service *Service) InventoryHistoryDiff(ctx context.Context, session auth.Session, deviceID, fromObservationID, toObservationID, cursor string) (InventoryHistoryDiff, error) {
	device, err := canonicalUUID(deviceID)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	from, err := canonicalUUID(fromObservationID)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	to, err := canonicalUUID(toObservationID)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	decoded, err := parseDiffCursor(cursor)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	result := InventoryHistoryDiff{DeviceID: device.String(), FromObservationID: from.String(), ToObservationID: to.String(), ChangesComplete: true, Changes: []InventoryPackageChange{}}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, device, "ownerread.inventory-history-diff"); err != nil {
			return err
		}
		if err := assertDevice(ctx, tx, device); err != nil {
			return err
		}
		fromAt, err := visibleHistoryCollectedAt(ctx, tx, device, from)
		if err != nil {
			return err
		}
		toAt, err := visibleHistoryCollectedAt(ctx, tx, device, to)
		if err != nil {
			return err
		}
		if from == to {
			return nil
		}
		lower, upper, reverse := fromAt, toAt, false
		if fromAt.After(toAt) {
			lower, upper, reverse = toAt, fromAt, true
		}
		if err := tx.QueryRow(ctx, `
			SELECT COALESCE(bool_and(package_changes_complete), true)
			FROM homebrew_inventory_observations
			WHERE device_id = $1
			  AND projection_outcome IN ('baseline', 'advanced-changed')
			  AND collected_at > $2 AND collected_at <= $3`, device, lower, upper).Scan(&result.ChangesComplete); err != nil {
			return fmt.Errorf("read inventory history diff completeness: %w", err)
		}
		if !result.ChangesComplete {
			return nil
		}
		rows, err := tx.Query(ctx, `
			WITH transitions AS (
				SELECT changes.kind, changes.tap_key, changes.token,
				       changes.before_facts, changes.after_facts,
				       observation.collected_at, changes.after_observation_id
				FROM device_homebrew_inventory_package_changes AS changes
				JOIN homebrew_inventory_observations AS observation
				  ON (observation.device_id, observation.observation_id) = (changes.device_id, changes.after_observation_id)
				WHERE changes.device_id = $1
				  AND observation.collected_at > $2
				  AND observation.collected_at <= $3
			), collapsed AS (
				SELECT kind, tap_key, token,
				       (array_agg(before_facts ORDER BY collected_at, after_observation_id))[1] AS before_facts,
				       (array_agg(after_facts ORDER BY collected_at DESC, after_observation_id DESC))[1] AS after_facts,
				       (array_agg(after_observation_id ORDER BY collected_at, after_observation_id))[1] AS first_observation_id
				FROM transitions
				GROUP BY kind, tap_key, token
			), positioned AS (
				SELECT kind, tap_key, token, before_facts, after_facts, first_observation_id,
				       row_number() OVER (PARTITION BY first_observation_id ORDER BY kind, tap_key, token) AS identity_ordinal
				FROM collapsed
				WHERE before_facts IS DISTINCT FROM after_facts
			)
			SELECT kind, tap_key, token, before_facts, after_facts, first_observation_id, identity_ordinal
			FROM positioned
			WHERE ($4::uuid IS NULL OR (first_observation_id, identity_ordinal) > ($4, $5))
			ORDER BY first_observation_id, identity_ordinal
			LIMIT $6`, device, lower, upper, decoded.observationID, decoded.ordinal, service.queryLimit())
		if err != nil {
			return fmt.Errorf("read inventory history diff: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			change, err := scanNetInventoryChange(rows, reverse)
			if err != nil {
				return err
			}
			result.Changes = append(result.Changes, change)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate inventory history diff: %w", err)
		}
		result.Changes, result.NextCursor, err = pageInventoryPackageChanges(result, service.pageItems, service.responseBytes)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return InventoryHistoryDiff{}, classify(err)
	}
	return result, nil
}

func (service *Service) InventoryHistoryDiffQuery(ctx context.Context, session auth.Session, deviceID, fromObservationID, toObservationID string, query DepthQuery) (InventoryHistoryDiff, error) {
	device, err := canonicalUUID(deviceID)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	from, err := canonicalUUID(fromObservationID)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	to, err := canonicalUUID(toObservationID)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	resource := inventoryDiffDepthResource(device.String(), from.String(), to.String())
	query, cursor, err := normalizeDepthCursorForResource("inventory-diff", resource, query)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	diffColumns := map[string]string{"identity": "identity", "kind": "kind", "changeKind": "change_kind"}
	order, err := depthOrder(query.Sort, query.Direction, diffColumns)
	if err != nil {
		return InventoryHistoryDiff{}, ErrInvalidInput
	}
	result := InventoryHistoryDiff{DeviceID: device.String(), FromObservationID: from.String(), ToObservationID: to.String(), ChangesComplete: true, Changes: []InventoryPackageChange{}}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, device, "ownerread.inventory-history-diff"); err != nil {
			return err
		}
		if err := assertDevice(ctx, tx, device); err != nil {
			return err
		}
		fromAt, err := visibleHistoryCollectedAt(ctx, tx, device, from)
		if err != nil {
			return err
		}
		toAt, err := visibleHistoryCollectedAt(ctx, tx, device, to)
		if err != nil {
			return err
		}
		if from == to {
			return nil
		}
		lower, upper, reverse := fromAt, toAt, false
		if fromAt.After(toAt) {
			lower, upper, reverse = toAt, fromAt, true
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE(bool_and(package_changes_complete), true) FROM homebrew_inventory_observations WHERE device_id = $1 AND projection_outcome IN ('baseline', 'advanced-changed') AND collected_at > $2 AND collected_at <= $3`, device, lower, upper).Scan(&result.ChangesComplete); err != nil {
			return fmt.Errorf("read queried inventory diff completeness: %w", err)
		}
		if !result.ChangesComplete {
			return nil
		}
		search := escapeILIKE(query.Search)
		rows, err := tx.Query(ctx, `
			WITH transitions AS (
				SELECT changes.kind, changes.tap_key, changes.token, changes.before_facts, changes.after_facts, observation.collected_at, changes.after_observation_id
				FROM device_homebrew_inventory_package_changes AS changes JOIN homebrew_inventory_observations AS observation ON (observation.device_id, observation.observation_id) = (changes.device_id, changes.after_observation_id)
				WHERE changes.device_id = $1 AND observation.collected_at > $2 AND observation.collected_at <= $3
			), collapsed AS (
				SELECT kind, tap_key, token, (array_agg(before_facts ORDER BY collected_at, after_observation_id))[1] AS before_facts, (array_agg(after_facts ORDER BY collected_at DESC, after_observation_id DESC))[1] AS after_facts, (array_agg(after_observation_id ORDER BY collected_at, after_observation_id))[1] AS first_observation_id
				FROM transitions GROUP BY kind, tap_key, token
			), oriented AS (
				SELECT kind, tap_key, token,
				       CASE WHEN $10::boolean THEN after_facts ELSE before_facts END AS before_facts,
				       CASE WHEN $10::boolean THEN before_facts ELSE after_facts END AS after_facts,
				       first_observation_id
				FROM collapsed WHERE before_facts IS DISTINCT FROM after_facts
			), changes AS (
				SELECT kind, tap_key, token, before_facts, after_facts, first_observation_id,
				       CASE WHEN tap_key = '' THEN token ELSE tap_key || '/' || token END AS identity,
				       CASE WHEN before_facts IS NULL THEN 'added' WHEN after_facts IS NULL THEN 'removed' ELSE 'changed' END AS change_kind
				FROM oriented
			)
			SELECT kind, tap_key, token, before_facts, after_facts, first_observation_id, 1::bigint
			FROM changes
			WHERE ($4::text = '' OR identity ILIKE '%' || $4 || '%' ESCAPE E'\\' OR change_kind ILIKE '%' || $4 || '%' ESCAPE E'\\' OR COALESCE(before_facts::text, '') ILIKE '%' || $4 || '%' ESCAPE E'\\' OR COALESCE(after_facts::text, '') ILIKE '%' || $4 || '%' ESCAPE E'\\')
			  AND ($5::text = '' OR kind = $5)
			  AND ($6::text = '' OR change_kind = $6)
			  AND ($7::text IS NULL OR (`+diffColumns[query.Sort]+`, identity, kind) `+depthSeekOperator(query.Direction)+` ($7::text, $8::text, $9::text))
			ORDER BY `+order+`, identity `+query.Direction+`, kind `+query.Direction+`
			LIMIT $11`, device, lower, upper, search, query.Filters["kind"], query.Filters["changeKind"], depthCursorKey(cursor, 0), depthCursorKey(cursor, 1), depthCursorKey(cursor, 2), reverse, service.queryLimit())
		if err != nil {
			return fmt.Errorf("read queried inventory diff: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			change, scanErr := scanNetInventoryChange(rows, false)
			if scanErr != nil {
				return scanErr
			}
			result.Changes = append(result.Changes, change)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate queried inventory diff: %w", err)
		}
		hasMore := uint64(len(result.Changes)) > service.pageItems
		if hasMore {
			result.Changes = result.Changes[:service.pageItems]
		}
		result.Changes, result.NextCursor, err = pageDepthInventoryChanges(result, "inventory-diff", resource, query, hasMore, service.responseBytes)
		return err
	})
	if err != nil {
		return InventoryHistoryDiff{}, classify(err)
	}
	return result, nil
}

func (service *Service) PackageCurrentDevices(ctx context.Context, session auth.Session, kind, identity, cursor string) (PackageCurrentDevicePage, error) {
	tapKey, token, err := validateCataloguePackage(kind, identity)
	if err != nil {
		return PackageCurrentDevicePage{}, ErrInvalidInput
	}
	decoded, err := parsePackageDeviceCursor(cursor)
	if err != nil {
		return PackageCurrentDevicePage{}, ErrInvalidInput
	}
	result := PackageCurrentDevicePage{Kind: kind, Identity: identity}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT endpoint.id, endpoint.name, package.first_observed_at
			FROM device_homebrew_inventory_current_packages AS package
			JOIN managed_endpoints AS endpoint ON endpoint.id = package.device_id
			WHERE package.kind = $1 AND package.tap_key = $2 AND package.token = $3
			  AND ($4::timestamptz IS NULL OR (package.first_observed_at, package.device_id) < ($4, $5::uuid))
			ORDER BY package.first_observed_at DESC, package.device_id DESC
			LIMIT $6`, kind, tapKey, token, decoded.at, decoded.id, service.queryLimit())
		if err != nil {
			return fmt.Errorf("list current package devices: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item PackageCurrentDevice
			if err := rows.Scan(&item.DeviceID, &item.DeviceName, &item.FirstObservedAt); err != nil {
				return err
			}
			if !canonicalUUIDText(item.DeviceID) || item.DeviceName == "" || item.FirstObservedAt.IsZero() {
				return ErrUnavailable
			}
			item.FirstObservedAt = item.FirstObservedAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate current package devices: %w", err)
		}
		result.Items, result.NextCursor = pagePackageCurrentDevices(result.Items, service.pageItems)
		return nil
	})
	if err != nil {
		return PackageCurrentDevicePage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []PackageCurrentDevice{}
	}
	return result, nil
}

func (service *Service) PackageCurrentDevicesQuery(ctx context.Context, session auth.Session, kind, identity string, query DepthQuery) (PackageCurrentDevicePage, error) {
	tapKey, token, err := validateCataloguePackage(kind, identity)
	if err != nil {
		return PackageCurrentDevicePage{}, ErrInvalidInput
	}
	resource := packageDepthResource(kind, identity)
	query, cursor, err := normalizeDepthCursorForResource("package-current", resource, query)
	if err != nil {
		return PackageCurrentDevicePage{}, ErrInvalidInput
	}
	order, err := depthOrder(query.Sort, query.Direction, map[string]string{"deviceName": "endpoint.name", "firstObservedAt": "package.first_observed_at"})
	if err != nil {
		return PackageCurrentDevicePage{}, ErrInvalidInput
	}
	result := PackageCurrentDevicePage{Kind: kind, Identity: identity}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		search := escapeILIKE(query.Search)
		keyset := "AND ($5::text IS NULL OR (endpoint.name, endpoint.id) " + depthSeekOperator(query.Direction) + " ($5::text, $6::uuid))"
		if query.Sort == "firstObservedAt" {
			keyset = "AND ($5::timestamptz IS NULL OR (package.first_observed_at, endpoint.id) " + depthSeekOperator(query.Direction) + " ($5::timestamptz, $6::uuid))"
		}
		rows, err := tx.Query(ctx, `
			SELECT endpoint.id, endpoint.name, package.first_observed_at
			FROM device_homebrew_inventory_current_packages AS package JOIN managed_endpoints AS endpoint ON endpoint.id = package.device_id
			WHERE package.kind = $1 AND package.tap_key = $2 AND package.token = $3
			  AND ($4::text = '' OR endpoint.id::text ILIKE '%' || $4 || '%' ESCAPE E'\\' OR endpoint.name ILIKE '%' || $4 || '%' ESCAPE E'\\')
			  `+keyset+`
			ORDER BY `+order+`, endpoint.id `+query.Direction+`
			LIMIT $7`, kind, tapKey, token, search, depthCursorKey(cursor, 0), depthCursorKey(cursor, 1), service.queryLimit())
		if err != nil {
			return fmt.Errorf("list queried current package devices: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item PackageCurrentDevice
			if err := rows.Scan(&item.DeviceID, &item.DeviceName, &item.FirstObservedAt); err != nil {
				return err
			}
			if !canonicalUUIDText(item.DeviceID) || item.DeviceName == "" || item.FirstObservedAt.IsZero() {
				return ErrUnavailable
			}
			item.FirstObservedAt = item.FirstObservedAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate queried current package devices: %w", err)
		}
		hasMore := uint64(len(result.Items)) > service.pageItems
		if hasMore {
			result.Items = result.Items[:service.pageItems]
		}
		if hasMore {
			last := result.Items[len(result.Items)-1]
			key := last.DeviceName
			if query.Sort == "firstObservedAt" {
				key = last.FirstObservedAt.Format(time.RFC3339Nano)
			}
			result.NextCursor = nextDepthCursor("package-current", resource, query, true, key, last.DeviceID)
		}
		return nil
	})
	if err != nil {
		return PackageCurrentDevicePage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []PackageCurrentDevice{}
	}
	return result, nil
}

func (service *Service) PackageHistory(ctx context.Context, session auth.Session, kind, identity, cursor string) (PackageHistoryEventPage, error) {
	tapKey, token, err := validateCataloguePackage(kind, identity)
	if err != nil {
		return PackageHistoryEventPage{}, ErrInvalidInput
	}
	decoded, err := parsePackageHistoryCursor(cursor)
	if err != nil {
		return PackageHistoryEventPage{}, ErrInvalidInput
	}
	result := PackageHistoryEventPage{Kind: kind, Identity: identity}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT changes.device_id, endpoint.name, changes.after_observation_id,
			       changes.change_kind, observation.collected_at,
			       changes.before_facts, changes.after_facts
			FROM device_homebrew_inventory_package_changes AS changes
			JOIN managed_endpoints AS endpoint ON endpoint.id = changes.device_id
			JOIN homebrew_inventory_observations AS observation
			  ON (observation.device_id, observation.observation_id) = (changes.device_id, changes.after_observation_id)
			WHERE changes.kind = $1 AND changes.tap_key = $2 AND changes.token = $3
			  AND ($4::timestamptz IS NULL OR (observation.collected_at, changes.after_observation_id, changes.device_id) < ($4, $5::uuid, $6::uuid))
			ORDER BY observation.collected_at DESC, changes.after_observation_id DESC, changes.device_id DESC
			LIMIT $7`, kind, tapKey, token, decoded.at, decoded.observationID, decoded.deviceID, service.queryLimit())
		if err != nil {
			return fmt.Errorf("list package history: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item PackageHistoryEvent
			var beforeFacts, afterFacts []byte
			if err := rows.Scan(&item.DeviceID, &item.DeviceName, &item.ObservationID, &item.ChangeKind, &item.OccurredAt, &beforeFacts, &afterFacts); err != nil {
				return err
			}
			if !canonicalUUIDText(item.DeviceID) || !canonicalUUIDText(item.ObservationID) || item.DeviceName == "" || !validChangeKind(item.ChangeKind) || item.OccurredAt.IsZero() {
				return ErrUnavailable
			}
			item.BeforeInstalledVersions, err = installedVersionsFromFacts(kind, beforeFacts)
			if err != nil {
				return err
			}
			item.AfterInstalledVersions, err = installedVersionsFromFacts(kind, afterFacts)
			if err != nil {
				return err
			}
			item.BeforeInstalledVersionCount = uint64(len(item.BeforeInstalledVersions))
			item.AfterInstalledVersionCount = uint64(len(item.AfterInstalledVersions))
			item.VersionsComplete = true
			item.OccurredAt = item.OccurredAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate package history: %w", err)
		}
		result.Items, result.NextCursor, err = pagePackageHistory(result, service.pageItems, service.responseBytes)
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return PackageHistoryEventPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []PackageHistoryEvent{}
	}
	return result, nil
}

func (service *Service) PackageHistoryQuery(ctx context.Context, session auth.Session, kind, identity string, query DepthQuery) (PackageHistoryEventPage, error) {
	tapKey, token, err := validateCataloguePackage(kind, identity)
	if err != nil {
		return PackageHistoryEventPage{}, ErrInvalidInput
	}
	resource := packageDepthResource(kind, identity)
	query, cursor, err := normalizeDepthCursorForResource("package-events", resource, query)
	if err != nil {
		return PackageHistoryEventPage{}, ErrInvalidInput
	}
	order, err := depthOrder(query.Sort, query.Direction, map[string]string{"occurredAt": "observation.collected_at", "deviceName": "endpoint.name", "changeKind": "changes.change_kind"})
	if err != nil {
		return PackageHistoryEventPage{}, ErrInvalidInput
	}
	result := PackageHistoryEventPage{Kind: kind, Identity: identity}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		search := escapeILIKE(query.Search)
		keyset := "AND ($6::timestamptz IS NULL OR (observation.collected_at, changes.after_observation_id, changes.device_id) " + depthSeekOperator(query.Direction) + " ($6::timestamptz, $7::uuid, $8::uuid))"
		switch query.Sort {
		case "deviceName":
			keyset = "AND ($6::text IS NULL OR (endpoint.name, changes.after_observation_id, changes.device_id) " + depthSeekOperator(query.Direction) + " ($6::text, $7::uuid, $8::uuid))"
		case "changeKind":
			keyset = "AND ($6::text IS NULL OR (changes.change_kind, changes.after_observation_id, changes.device_id) " + depthSeekOperator(query.Direction) + " ($6::text, $7::uuid, $8::uuid))"
		}
		rows, err := tx.Query(ctx, `
			SELECT changes.device_id, endpoint.name, changes.after_observation_id, changes.change_kind, observation.collected_at, changes.before_facts, changes.after_facts
			FROM device_homebrew_inventory_package_changes AS changes JOIN managed_endpoints AS endpoint ON endpoint.id = changes.device_id JOIN homebrew_inventory_observations AS observation ON (observation.device_id, observation.observation_id) = (changes.device_id, changes.after_observation_id)
			WHERE changes.kind = $1 AND changes.tap_key = $2 AND changes.token = $3
			  AND ($4::text = '' OR changes.device_id::text ILIKE '%' || $4 || '%' ESCAPE E'\\' OR endpoint.name ILIKE '%' || $4 || '%' ESCAPE E'\\' OR changes.after_observation_id::text ILIKE '%' || $4 || '%' ESCAPE E'\\' OR changes.change_kind ILIKE '%' || $4 || '%' ESCAPE E'\\')
			  AND ($5::text = '' OR changes.change_kind = $5)
			  `+keyset+`
			ORDER BY `+order+`, changes.after_observation_id `+query.Direction+`, changes.device_id `+query.Direction+`
			LIMIT $9`, kind, tapKey, token, search, query.Filters["changeKind"], depthCursorKey(cursor, 0), depthCursorKey(cursor, 1), depthCursorKey(cursor, 2), service.queryLimit())
		if err != nil {
			return fmt.Errorf("list queried package history: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item PackageHistoryEvent
			var beforeFacts, afterFacts []byte
			if err := rows.Scan(&item.DeviceID, &item.DeviceName, &item.ObservationID, &item.ChangeKind, &item.OccurredAt, &beforeFacts, &afterFacts); err != nil {
				return err
			}
			if !canonicalUUIDText(item.DeviceID) || !canonicalUUIDText(item.ObservationID) || item.DeviceName == "" || !validChangeKind(item.ChangeKind) || item.OccurredAt.IsZero() {
				return ErrUnavailable
			}
			item.BeforeInstalledVersions, err = installedVersionsFromFacts(kind, beforeFacts)
			if err != nil {
				return err
			}
			item.AfterInstalledVersions, err = installedVersionsFromFacts(kind, afterFacts)
			if err != nil {
				return err
			}
			item.BeforeInstalledVersionCount, item.AfterInstalledVersionCount, item.VersionsComplete, item.OccurredAt = uint64(len(item.BeforeInstalledVersions)), uint64(len(item.AfterInstalledVersions)), true, item.OccurredAt.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate queried package history: %w", err)
		}
		hasMore := uint64(len(result.Items)) > service.pageItems
		if hasMore {
			result.Items = result.Items[:service.pageItems]
		}
		result.Items, result.NextCursor, err = pageDepthPackageHistory(result, "package-events", resource, query, hasMore, service.responseBytes)
		return err
	})
	if err != nil {
		return PackageHistoryEventPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []PackageHistoryEvent{}
	}
	return result, nil
}

func (service *Service) ComplianceHistory(ctx context.Context, session auth.Session, deviceID, cursor string) (ComplianceHistoryPage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return ComplianceHistoryPage{}, ErrInvalidInput
	}
	decoded, err := parseHistoryCursor(cursor)
	if err != nil {
		return ComplianceHistoryPage{}, ErrInvalidInput
	}
	result := ComplianceHistoryPage{DeviceID: id.String()}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, id, "ownerread.compliance-history"); err != nil {
			return err
		}
		if err := assertDevice(ctx, tx, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT report.execution_id, report.operation, report.target_kind, report.target_identity, report.effective_revision,
			       report.outcome, report.compliance_status, report.accepted_at, clearance.actor_user_id, clearance.cleared_at, clearance.reason
			FROM homebrew_containment_reports AS report
			LEFT JOIN homebrew_containment_clearances AS clearance USING (device_id, execution_id)
			WHERE report.device_id = $1
			  AND ($2::timestamptz IS NULL OR (report.accepted_at, report.execution_id) < ($2, $3::uuid))
			ORDER BY report.accepted_at DESC, report.execution_id DESC
			LIMIT $4`, id, decoded.at, decoded.id, service.queryLimit())
		if err != nil {
			return fmt.Errorf("list compliance history: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanComplianceHistory(rows)
			if err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate compliance history: %w", err)
		}
		result.Items, result.NextCursor = pageComplianceHistory(result.Items, service.pageItems)
		return nil
	})
	if err != nil {
		return ComplianceHistoryPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []ComplianceHistoryItem{}
	}
	return result, nil
}

func (service *Service) ComplianceHistoryQuery(ctx context.Context, session auth.Session, deviceID string, query DepthQuery) (ComplianceHistoryPage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return ComplianceHistoryPage{}, ErrInvalidInput
	}
	resource := deviceDepthResource(id.String())
	query, cursor, err := normalizeDepthCursorForResource("compliance-history", resource, query)
	if err != nil {
		return ComplianceHistoryPage{}, ErrInvalidInput
	}
	order, err := depthOrder(query.Sort, query.Direction, map[string]string{"acceptedAt": "report.accepted_at", "targetIdentity": "report.target_identity", "status": "report.compliance_status"})
	if err != nil {
		return ComplianceHistoryPage{}, ErrInvalidInput
	}
	result := ComplianceHistoryPage{DeviceID: id.String()}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, id, "ownerread.compliance-history"); err != nil {
			return err
		}
		if err := assertDevice(ctx, tx, id); err != nil {
			return err
		}
		search := escapeILIKE(query.Search)
		keyset := "AND ($6::timestamptz IS NULL OR (report.accepted_at, report.execution_id) " + depthSeekOperator(query.Direction) + " ($6::timestamptz, $7::uuid))"
		switch query.Sort {
		case "targetIdentity":
			keyset = "AND ($6::text IS NULL OR (report.target_identity, report.execution_id) " + depthSeekOperator(query.Direction) + " ($6::text, $7::uuid))"
		case "status":
			keyset = "AND ($6::text IS NULL OR (report.compliance_status, report.execution_id) " + depthSeekOperator(query.Direction) + " ($6::text, $7::uuid))"
		}
		rows, err := tx.Query(ctx, `
			SELECT report.execution_id, report.operation, report.target_kind, report.target_identity, report.effective_revision,
			       report.outcome, report.compliance_status, report.accepted_at, clearance.actor_user_id, clearance.cleared_at, clearance.reason
			FROM homebrew_containment_reports AS report
			LEFT JOIN homebrew_containment_clearances AS clearance USING (device_id, execution_id)
			WHERE report.device_id = $1
			  AND ($2::text = '' OR report.execution_id::text ILIKE '%' || $2 || '%' ESCAPE E'\\' OR report.operation ILIKE '%' || $2 || '%' ESCAPE E'\\' OR report.target_identity ILIKE '%' || $2 || '%' ESCAPE E'\\' OR report.outcome ILIKE '%' || $2 || '%' ESCAPE E'\\' OR report.compliance_status ILIKE '%' || $2 || '%' ESCAPE E'\\')
			  AND ($3::text = '' OR report.operation = $3)
			  AND ($4::text = '' OR report.compliance_status = $4)
			  AND ($5::text = '' OR report.outcome = $5)
			  `+keyset+`
			ORDER BY `+order+`, report.execution_id `+query.Direction+`
			LIMIT $8`, id, search, query.Filters["operation"], query.Filters["status"], query.Filters["outcome"], depthCursorKey(cursor, 0), depthCursorKey(cursor, 1), service.queryLimit())
		if err != nil {
			return fmt.Errorf("list queried compliance history: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanComplianceHistory(rows)
			if err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate queried compliance history: %w", err)
		}
		hasMore := uint64(len(result.Items)) > service.pageItems
		if hasMore {
			result.Items = result.Items[:service.pageItems]
		}
		if hasMore {
			last := result.Items[len(result.Items)-1]
			key := last.AcceptedAt.Format(time.RFC3339Nano)
			switch query.Sort {
			case "targetIdentity":
				key = last.TargetIdentity
			case "status":
				key = last.Status
			}
			result.NextCursor = nextDepthCursor("compliance-history", resource, query, true, key, last.ExecutionID)
		}
		return nil
	})
	if err != nil {
		return ComplianceHistoryPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []ComplianceHistoryItem{}
	}
	return result, nil
}

func scanComplianceHistory(row pgx.Row) (ComplianceHistoryItem, error) {
	var item ComplianceHistoryItem
	var revision int64
	var actor pgtype.UUID
	var clearedAt pgtype.Timestamptz
	var reason pgtype.Text
	if err := row.Scan(&item.ExecutionID, &item.Operation, &item.TargetKind, &item.TargetIdentity, &revision, &item.Outcome, &item.Status, &item.AcceptedAt,
		&actor, &clearedAt, &reason); err != nil {
		return ComplianceHistoryItem{}, err
	}
	if _, err := canonicalUUID(item.ExecutionID); err != nil || revision < 0 || !validComplianceHistory(item) {
		return ComplianceHistoryItem{}, ErrUnavailable
	}
	item.EffectiveRevision, item.AcceptedAt = uint64(revision), item.AcceptedAt.UTC()
	if actor.Valid && clearedAt.Valid && reason.Valid {
		item.Clearance = &ComplianceClearance{ActorUserID: uuid.UUID(actor.Bytes).String(), ClearedAt: clearedAt.Time.UTC(), Reason: reason.String}
	}
	return item, nil
}

func (service *Service) Timeline(ctx context.Context, session auth.Session, deviceID, cursor string) (TimelinePage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return TimelinePage{}, ErrInvalidInput
	}
	decoded, err := parseTimelineCursor(cursor)
	if err != nil {
		return TimelinePage{}, ErrInvalidInput
	}
	result := TimelinePage{DeviceID: id.String()}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, id, "ownerread.timeline"); err != nil {
			return err
		}
		if err := assertDevice(ctx, tx, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT kind, occurred_at, event_id
			FROM (
				SELECT 'enrollment'::text AS kind, endpoint.created_at AS occurred_at, endpoint.id AS event_id FROM managed_endpoints AS endpoint WHERE endpoint.id = $1
				UNION ALL
				SELECT 'check-in'::text AS kind, session.created_at AS occurred_at, session.id AS event_id FROM device_sessions AS session WHERE session.device_id = $1
			) AS events
			WHERE ($2::timestamptz IS NULL OR (occurred_at, event_id) < ($2, $3::uuid))
			ORDER BY occurred_at DESC, event_id DESC
			LIMIT $4`, id, decoded.at, decoded.id, service.queryLimit())
		if err != nil {
			return fmt.Errorf("list device timeline: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item TimelineItem
			var eventID string
			if err := rows.Scan(&item.Kind, &item.OccurredAt, &eventID); err != nil {
				return err
			}
			if (item.Kind != "enrollment" && item.Kind != "check-in") || item.OccurredAt.IsZero() || !canonicalUUIDText(eventID) {
				return ErrUnavailable
			}
			item.OccurredAt, item.eventID = item.OccurredAt.UTC(), eventID
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate device timeline: %w", err)
		}
		result.Items, result.NextCursor = pageTimeline(result.Items, service.pageItems)
		return nil
	})
	if err != nil {
		return TimelinePage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []TimelineItem{}
	}
	return result, nil
}

func (service *Service) TimelineQuery(ctx context.Context, session auth.Session, deviceID string, query DepthQuery) (TimelinePage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return TimelinePage{}, ErrInvalidInput
	}
	resource := deviceDepthResource(id.String())
	query, cursor, err := normalizeDepthCursorForResource("timeline", resource, query)
	if err != nil {
		return TimelinePage{}, ErrInvalidInput
	}
	order, err := depthOrder(query.Sort, query.Direction, map[string]string{"occurredAt": "occurred_at"})
	if err != nil {
		return TimelinePage{}, ErrInvalidInput
	}
	result := TimelinePage{DeviceID: id.String()}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, id, "ownerread.timeline"); err != nil {
			return err
		}
		if err := assertDevice(ctx, tx, id); err != nil {
			return err
		}
		search := escapeILIKE(query.Search)
		rows, err := tx.Query(ctx, `
			SELECT kind, occurred_at, event_id FROM (
				SELECT 'enrollment'::text AS kind, endpoint.created_at AS occurred_at, endpoint.id AS event_id FROM managed_endpoints AS endpoint WHERE endpoint.id = $1
				UNION ALL SELECT 'check-in'::text AS kind, session.created_at AS occurred_at, session.id AS event_id FROM device_sessions AS session WHERE session.device_id = $1
			) AS events
			WHERE ($2::text = '' OR kind ILIKE '%' || $2 || '%' ESCAPE E'\\') AND ($3::text = '' OR kind = $3)
			  AND ($4::timestamptz IS NULL OR (occurred_at, event_id) `+depthSeekOperator(query.Direction)+` ($4::timestamptz, $5::uuid))
			ORDER BY `+order+`, event_id `+query.Direction+` LIMIT $6`, id, search, query.Filters["kind"], depthCursorKey(cursor, 0), depthCursorKey(cursor, 1), service.queryLimit())
		if err != nil {
			return fmt.Errorf("list queried device timeline: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item TimelineItem
			var eventID string
			if err := rows.Scan(&item.Kind, &item.OccurredAt, &eventID); err != nil {
				return err
			}
			if (item.Kind != "enrollment" && item.Kind != "check-in") || item.OccurredAt.IsZero() || !canonicalUUIDText(eventID) {
				return ErrUnavailable
			}
			item.OccurredAt, item.eventID = item.OccurredAt.UTC(), eventID
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate queried device timeline: %w", err)
		}
		hasMore := uint64(len(result.Items)) > service.pageItems
		if hasMore {
			result.Items = result.Items[:service.pageItems]
		}
		if hasMore {
			last := result.Items[len(result.Items)-1]
			result.NextCursor = nextDepthCursor("timeline", resource, query, true, last.OccurredAt.Format(time.RFC3339Nano), last.eventID)
		}
		return nil
	})
	if err != nil {
		return TimelinePage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []TimelineItem{}
	}
	return result, nil
}

func (service *Service) Inventory(ctx context.Context, session auth.Session, deviceID, cursor string) (InventoryPage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return InventoryPage{}, ErrInvalidInput
	}
	decoded, err := parseInventoryCursor(cursor)
	if err != nil {
		return InventoryPage{}, ErrInvalidInput
	}
	var result InventoryPage
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, id, "ownerread.inventory"); err != nil {
			return err
		}
		var catalogueMetadataRaw []byte
		if err := tx.QueryRow(ctx, `
			SELECT device_id, collected_at, accepted_at, catalogue_metadata
			FROM device_homebrew_inventory_heads
			WHERE device_id = $1`, id).Scan(&result.DeviceID, &result.CollectedAt, &result.AcceptedAt, &catalogueMetadataRaw); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("read inventory head: %w", err)
		}
		if err := decodeCatalogueMetadata(catalogueMetadataRaw, &result.CatalogueMetadata); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT kind, tap_key, token, facts
			FROM device_homebrew_inventory_current_packages
			WHERE device_id = $1
			  AND ($2::text IS NULL OR (kind, tap_key, token) > ($2, $3, $4))
			ORDER BY kind ASC, tap_key ASC, token ASC
			LIMIT $5`, id, decoded.kind, decoded.tapKey, decoded.token, service.queryLimit())
		if err != nil {
			return fmt.Errorf("list current inventory: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanInventory(rows)
			if err != nil {
				return err
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate current inventory: %w", err)
		}
		result.Items, result.NextCursor = pageInventory(result.Items, service.pageItems)
		result.CatalogueMetadataComplete = true
		result.ItemsComplete = result.NextCursor == nil
		result.CollectedAt = result.CollectedAt.UTC()
		result.AcceptedAt = result.AcceptedAt.UTC()
		return nil
	})
	if err != nil {
		return InventoryPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []InventoryItem{}
	}
	return result, nil
}

// InventoryQuery is the console’s server-filtered and server-ordered current
// inventory projection. Package rows and the head's catalogue metadata advance
// independently inside one head-bound continuation so neither projection is
// silently truncated or mixed across accepted observations.
func (service *Service) InventoryQuery(ctx context.Context, session auth.Session, deviceID string, query DepthQuery) (InventoryPage, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return InventoryPage{}, ErrInvalidInput
	}
	resource := deviceDepthResource(id.String())
	query, cursor, err := normalizeDepthCursorForResource("inventory", resource, query)
	if err != nil {
		return InventoryPage{}, ErrInvalidInput
	}
	order, err := depthOrder(query.Sort, query.Direction, map[string]string{
		"identity": "CASE WHEN package.tap_key = '' THEN package.token ELSE package.tap_key || '/' || package.token END", "kind": "package.kind", "currentVersion": "COALESCE(package.facts->>'currentVersion', '')", "outdated": "COALESCE((package.facts->>'outdated')::boolean, false)",
	})
	if err != nil {
		return InventoryPage{}, ErrInvalidInput
	}
	result := InventoryPage{}
	err = service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		if err := requireDeviceScope(ctx, tx, session, id, "ownerread.inventory"); err != nil {
			return err
		}
		var catalogueMetadataRaw []byte
		var headObservationID string
		if err := tx.QueryRow(ctx, `SELECT device_id, observation_id, collected_at, accepted_at, catalogue_metadata FROM device_homebrew_inventory_heads WHERE device_id = $1`, id).Scan(&result.DeviceID, &headObservationID, &result.CollectedAt, &result.AcceptedAt, &catalogueMetadataRaw); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("read inventory head: %w", err)
		}
		if !canonicalUUIDText(headObservationID) {
			return ErrUnavailable
		}
		if len(cursor.Keys) > 0 && cursor.Keys[6] != headObservationID {
			return ErrInvalidInput
		}
		var allCatalogueMetadata []protocol.HomebrewInventoryCatalogueMetadataEntryV2
		if err := decodeCatalogueMetadata(catalogueMetadataRaw, &allCatalogueMetadata); err != nil {
			return err
		}
		metadataStart, err := catalogueMetadataStart(allCatalogueMetadata, depthCursorKeyString(cursor, 4), depthCursorKeyString(cursor, 5))
		if err != nil {
			return err
		}
		metadataCompleteBefore := depthCursorKeyBool(cursor, 8)
		if metadataCompleteBefore {
			metadataStart = len(allCatalogueMetadata)
		}
		metadataEnd := metadataStart + int(service.pageItems) // #nosec G115 -- withAuthorized bounds pageItems below MaxInt64.
		metadataHasMore := metadataEnd < len(allCatalogueMetadata)
		if metadataEnd > len(allCatalogueMetadata) {
			metadataEnd = len(allCatalogueMetadata)
		}
		result.CatalogueMetadata = append([]protocol.HomebrewInventoryCatalogueMetadataEntryV2{}, allCatalogueMetadata[metadataStart:metadataEnd]...)

		itemsCompleteBefore := depthCursorKeyBool(cursor, 7)
		itemsHaveMore := false
		if !itemsCompleteBefore {
			itemCursorSortKey := depthCursorKey(cursor, 0)
			if len(cursor.Keys) > 0 && query.Sort == "currentVersion" {
				var persistedSortKey string
				err := tx.QueryRow(ctx, `
					SELECT COALESCE(package.facts->>'currentVersion', '')
					FROM device_homebrew_inventory_current_packages AS package
					WHERE package.device_id = $1 AND package.kind = $2
					  AND package.tap_key = $3 AND package.token = $4`,
					id, cursor.Keys[1], cursor.Keys[2], cursor.Keys[3]).Scan(&persistedSortKey)
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrInvalidInput
				}
				if err != nil {
					return fmt.Errorf("read current inventory cursor key: %w", err)
				}
				itemCursorSortKey = persistedSortKey
			}
			search := escapeILIKE(query.Search)
			keyset := "AND ($5::text IS NULL OR (CASE WHEN package.tap_key = '' THEN package.token ELSE package.tap_key || '/' || package.token END, package.kind, package.tap_key, package.token) " + depthSeekOperator(query.Direction) + " ($5::text, $6::text, $7::text, $8::text))"
			switch query.Sort {
			case "kind":
				// Keep the sort key and tie-break keys in the same order as ORDER BY and the cursor.
				keyset = "AND ($5::text IS NULL OR (package.kind, package.kind, package.tap_key, package.token) " + depthSeekOperator(query.Direction) + " ($5::text, $6::text, $7::text, $8::text))"
			case "currentVersion":
				keyset = "AND ($5::text IS NULL OR (COALESCE(package.facts->>'currentVersion', ''), package.kind, package.tap_key, package.token) " + depthSeekOperator(query.Direction) + " ($5::text, $6::text, $7::text, $8::text))"
			case "outdated":
				keyset = "AND ($5::boolean IS NULL OR (COALESCE((package.facts->>'outdated')::boolean, false), package.kind, package.tap_key, package.token) " + depthSeekOperator(query.Direction) + " ($5::boolean, $6::text, $7::text, $8::text))"
			}
			rows, err := tx.Query(ctx, `
			SELECT package.kind, package.tap_key, package.token, package.facts
			FROM device_homebrew_inventory_current_packages AS package
			WHERE package.device_id = $1
			  AND ($2::text = '' OR package.kind ILIKE '%' || $2 || '%' ESCAPE E'\\' OR (CASE WHEN package.tap_key = '' THEN package.token ELSE package.tap_key || '/' || package.token END) ILIKE '%' || $2 || '%' ESCAPE E'\\' OR package.facts::text ILIKE '%' || $2 || '%' ESCAPE E'\\')
			  AND ($3::text = '' OR package.kind = $3)
			  AND ($4::text = '' OR COALESCE((package.facts->>'outdated')::boolean, false) = ($4::text = 'true'))
			  `+keyset+`
			ORDER BY `+order+`, package.kind `+query.Direction+`, package.tap_key `+query.Direction+`, package.token `+query.Direction+`
			LIMIT $9`, id, search, query.Filters["kind"], query.Filters["outdated"], itemCursorSortKey, depthCursorKey(cursor, 1), depthCursorKey(cursor, 2), depthCursorKey(cursor, 3), service.queryLimit())
			if err != nil {
				return fmt.Errorf("list queried current inventory: %w", err)
			}
			defer rows.Close()
			for rows.Next() {
				item, scanErr := scanInventory(rows)
				if scanErr != nil {
					return scanErr
				}
				result.Items = append(result.Items, item)
			}
			if err := rows.Err(); err != nil {
				return fmt.Errorf("iterate queried current inventory: %w", err)
			}
			itemsHaveMore = uint64(len(result.Items)) > service.pageItems
			if itemsHaveMore {
				result.Items = result.Items[:service.pageItems]
			}
		}
		result.CollectedAt, result.AcceptedAt = result.CollectedAt.UTC(), result.AcceptedAt.UTC()
		shaped, err := pageCurrentInventory(result, resource, query, cursor, headObservationID, itemsHaveMore, metadataHasMore, service.responseBytes)
		if err != nil {
			return err
		}
		result = shaped
		return nil
	})
	if err != nil {
		return InventoryPage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []InventoryItem{}
	}
	if result.CatalogueMetadata == nil {
		result.CatalogueMetadata = []protocol.HomebrewInventoryCatalogueMetadataEntryV2{}
	}
	return result, nil
}

func decodeCatalogueMetadata(raw []byte, result *[]protocol.HomebrewInventoryCatalogueMetadataEntryV2) error {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return ErrUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil || *result == nil || decoder.Decode(&struct{}{}) != io.EOF {
		return ErrUnavailable
	}
	return nil
}

func catalogueMetadataStart(entries []protocol.HomebrewInventoryCatalogueMetadataEntryV2, kind, identity string) (int, error) {
	if (kind == "") != (identity == "") {
		return 0, ErrInvalidInput
	}
	if kind == "" {
		return 0, nil
	}
	for index, entry := range entries {
		if string(entry.Kind) == kind && entry.Identity == identity {
			return index + 1, nil
		}
	}
	return 0, ErrInvalidInput
}

func pageCurrentInventory(result InventoryPage, resource string, query DepthQuery, cursor depthListCursor, headObservationID string, itemsHaveMore, metadataHasMore bool, responseBytes uint64) (InventoryPage, error) {
	priorItemKeys := []string{depthCursorKeyString(cursor, 0), depthCursorKeyString(cursor, 1), depthCursorKeyString(cursor, 2), depthCursorKeyString(cursor, 3)}
	priorMetadataKeys := []string{depthCursorKeyString(cursor, 4), depthCursorKeyString(cursor, 5)}
	itemsCompleteBefore, metadataCompleteBefore := depthCursorKeyBool(cursor, 7), depthCursorKeyBool(cursor, 8)

	candidate := func(itemCount, metadataCount int) InventoryPage {
		page := result
		page.Items = append([]InventoryItem{}, result.Items[:itemCount]...)
		page.CatalogueMetadata = append([]protocol.HomebrewInventoryCatalogueMetadataEntryV2{}, result.CatalogueMetadata[:metadataCount]...)
		page.ItemsComplete = itemsCompleteBefore || (!itemsHaveMore && itemCount == len(result.Items))
		page.CatalogueMetadataComplete = metadataCompleteBefore || (!metadataHasMore && metadataCount == len(result.CatalogueMetadata))
		itemKeys := append([]string{}, priorItemKeys...)
		if itemCount > 0 {
			itemKeys = inventoryItemCursorKeys(result.Items[itemCount-1], query.Sort)
		}
		metadataKeys := append([]string{}, priorMetadataKeys...)
		if metadataCount > 0 {
			last := result.CatalogueMetadata[metadataCount-1]
			metadataKeys = []string{string(last.Kind), last.Identity}
		}
		if page.ItemsComplete && page.CatalogueMetadataComplete {
			page.NextCursor = nil
		} else {
			keys := append(itemKeys, metadataKeys...)
			keys = append(keys, headObservationID, fmt.Sprintf("%t", page.ItemsComplete), fmt.Sprintf("%t", page.CatalogueMetadataComplete))
			next := encodeDepthCursor("inventory", resource, query, keys...)
			page.NextCursor = &next
		}
		return page
	}

	itemCount := len(result.Items)
	var shaped InventoryPage
	for {
		shaped = candidate(itemCount, 0)
		fits, err := fitsJSONResponse(shaped, responseBytes)
		if err != nil {
			return InventoryPage{}, err
		}
		if fits {
			break
		}
		if itemCount == 0 {
			return InventoryPage{}, ErrUnavailable
		}
		itemCount--
	}
	if len(result.Items) > 0 && itemCount == 0 {
		return InventoryPage{}, ErrUnavailable
	}

	metadataCount := 0
	for metadataCount < len(result.CatalogueMetadata) {
		next := candidate(itemCount, metadataCount+1)
		fits, err := fitsJSONResponse(next, responseBytes)
		if err != nil {
			return InventoryPage{}, err
		}
		if !fits {
			break
		}
		metadataCount++
		shaped = next
	}
	if len(result.Items) == 0 && len(result.CatalogueMetadata) > 0 && metadataCount == 0 {
		return InventoryPage{}, ErrUnavailable
	}
	return shaped, nil
}

func inventoryItemCursorKeys(item InventoryItem, sort string) []string {
	identity, tapKey := item.Token, ""
	if item.Tap != nil {
		tapKey, identity = *item.Tap, *item.Tap+"/"+item.Token
	}
	key := identity
	switch sort {
	case "kind":
		key = item.Kind
	case "currentVersion":
		key = ""
	case "outdated":
		key = fmt.Sprintf("%t", item.Outdated)
	}
	return []string{key, item.Kind, tapKey, item.Token}
}

func depthCursorKeyString(cursor depthListCursor, index int) string {
	value := depthCursorKey(cursor, index)
	if value == nil {
		return ""
	}
	return value.(string)
}

func depthCursorKeyBool(cursor depthListCursor, index int) bool {
	return depthCursorKeyString(cursor, index) == "true"
}

func (service *Service) Policy(ctx context.Context, session auth.Session) (PolicyResponse, error) {
	result := PolicyResponse{Policy: defaultPolicy()}
	err := service.withAuthorizedCapabilities(ctx, session, authz.PolicyRead, func(tx pgx.Tx, capabilities readPermissions) error {
		var id string
		var revision int64
		var activatedAt time.Time
		var activatedBy string
		var canonical []byte
		err := tx.QueryRow(ctx, `
			SELECT baseline.id, baseline.revision, baseline.activated_at,
			       baseline.activated_by_owner_user_id, baseline.canonical_payload
			FROM policy_state AS state
			JOIN policy_baselines AS baseline
			  ON baseline.revision = state.current_baseline_revision
			WHERE state.singleton AND state.current_baseline_revision > 0`).Scan(
			&id, &revision, &activatedAt, &activatedBy, &canonical)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || revision <= 0 {
			return fmt.Errorf("read current policy: %w", err)
		}
		payload, err := decodeCanonicalPolicy(canonical)
		if err != nil {
			return err
		}
		tapTerms, err := policy.ReadTapTrustTerms(ctx, tx, revision)
		if err != nil {
			return err
		}
		var intent *policy.UpgradeSafetyIntent
		if session.ReadGrant == nil && capabilities.Has(authz.PolicyActivate) {
			intent, err = policy.ReadUpgradeSafetyIntent(ctx, tx, revision)
			if err != nil {
				return err
			}
		}
		result.Policy = Policy{
			ID: &id, Revision: uint64(revision), ActivatedAt: timePointer(activatedAt),
			ActivatedByOwnerUserID: &activatedBy,
			Formulae:               policySection(payload.Formulae), Casks: policySection(payload.Casks),
			AdministratorContact: administratorContact(payload.AdministratorContact),
			ForbiddenLicences:    policyTermsStrings(payload.ForbiddenLicences),
			ForbiddenPackages:    policyTermsPackages(payload.ForbiddenPackages),
			AllowedTaps:          policyTermsStrings(payload.AllowedTaps),
			TapTrustTerms:        tapTerms,
			UpgradeSafety:        intent,
		}
		return nil
	})
	if err != nil {
		return PolicyResponse{}, classify(err)
	}
	return result, nil
}

func (service *Service) Taps(ctx context.Context, session auth.Session) (ObservedTapPage, error) {
	result := ObservedTapPage{Items: []ObservedTap{}}
	err := service.withAuthorized(ctx, session, authz.FleetRead, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT tap_key, count(DISTINCT device_id), count(DISTINCT (kind, token))
			FROM device_homebrew_inventory_current_packages
			WHERE tap_key <> ''
			GROUP BY tap_key
			ORDER BY tap_key
			LIMIT $1`, int64(service.pageItems+1)) // #nosec G115 -- constructor validation keeps pageItems below MaxInt64.
		if err != nil {
			return fmt.Errorf("read observed taps: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item ObservedTap
			var devices, packages int64
			if err := rows.Scan(&item.Name, &devices, &packages); err != nil {
				return fmt.Errorf("scan observed tap: %w", err)
			}
			if item.Name == "" || devices <= 0 || packages <= 0 {
				return ErrUnavailable
			}
			item.Devices, item.Packages = uint64(devices), uint64(packages)
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate observed taps: %w", err)
		}
		if uint64(len(result.Items)) > service.pageItems {
			result.Items = result.Items[:service.pageItems]
			result.Truncated = true
		}
		return nil
	})
	if err != nil {
		return ObservedTapPage{}, classify(err)
	}
	return result, nil
}

func (service *Service) withAuthorized(ctx context.Context, session auth.Session, capability authz.Capability, operation func(pgx.Tx) error) error {
	if operation == nil {
		return ErrForbidden
	}
	return service.withAuthorizedCapabilities(ctx, session, capability, func(tx pgx.Tx, _ readPermissions) error { return operation(tx) })
}

func (service *Service) withAuthorizedActor(ctx context.Context, session auth.Session, capability authz.Capability, operation func(pgx.Tx, auth.Actor, readPermissions) error) error {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || service.responseBytes == 0 || service.responseBytes >= uint64(math.MaxInt64) || ctx == nil || operation == nil {
		return ErrForbidden
	}
	var notFound bool
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrForbidden
		}
		var actor auth.Actor
		if session.SelectedGrant != nil {
			if capability != authz.FleetRead {
				return ErrForbidden
			}
			actor, err = auth.ResolveSelectedActor(ctx, tx, session, "fleet:read")
		} else {
			actor, err = auth.ResolveActorForSession(ctx, tx, session, now, capability, auth.LockNone)
		}
		if err != nil {
			return ErrForbidden
		}
		if !actor.Principal.HasCompleteCapability(capability) {
			return ErrForbidden
		}
		capabilities := readPermissions{primary: capability, assignments: actor.Principal.Assignments, delegated: session.ReadGrant != nil || session.AgentGrant != nil || session.SelectedGrant != nil}
		operationErr := operation(tx, actor, capabilities)
		if errors.Is(operationErr, ErrNotFound) {
			notFound = true
			return nil
		}
		return operationErr
	})
	if err != nil {
		return err
	}
	if notFound {
		return ErrNotFound
	}
	return nil
}

func (service *Service) withAuthorizedCapabilities(ctx context.Context, session auth.Session, capability authz.Capability, operation func(pgx.Tx, readPermissions) error) error {
	return service.withAuthorizedReadSnapshot(ctx, session, capability, false, operation)
}

func (service *Service) withAuthorizedReadSnapshot(ctx context.Context, session auth.Session, capability authz.Capability, distinguishAuthorityFailure bool, operation func(pgx.Tx, readPermissions) error) error {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || service.responseBytes == 0 || service.responseBytes >= uint64(math.MaxInt64) || ctx == nil || operation == nil {
		return ErrForbidden
	}
	var notFound bool
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		capabilities, err := readCapabilities(ctx, tx, session, capability)
		if err != nil {
			// Keep the existing error contract for other owner reads.
			if !distinguishAuthorityFailure {
				return ErrForbidden
			}
			return err
		}
		operationErr := operation(tx, capabilities)
		if errors.Is(operationErr, ErrNotFound) {
			// An expected absence is a successful read-only transaction. Return
			// the 404 only after commit, so a commit failure still takes precedence.
			notFound = true
			return nil
		}
		return operationErr
	})
	if err != nil {
		return err
	}
	if notFound {
		return ErrNotFound
	}
	return nil
}

func (service *Service) queryLimit() int64 {
	return int64(service.pageItems + 1) // #nosec G115 -- withAuthorized rejects pageItems at or above MaxInt64.
}

type rowScanner interface{ Scan(...any) error }

type deviceProjection struct {
	metadata                fieldAccess
	user                    uuid.UUID
	enrolmentID, inactivity bool
	// Keep validating source versions on the lookahead row used for pagination.
	sourceVersions []Device
}

func (service *Service) attachDeviceProjection(ctx context.Context, tx pgx.Tx, items []Device, include deviceProjection) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(items))
	index := make(map[uuid.UUID]int, len(items))
	for i := range items {
		id, err := canonicalid.Read(items[i].ID)
		if err != nil {
			return ErrUnavailable
		}
		ids[i], index[id] = id, i
	}
	var batch pgx.Batch
	if err := queueSourceVersions(&batch, include.sourceVersions); err != nil {
		return err
	}
	if include.metadata.available() {
		queueDeviceMetadata(&batch, items, ids, index, include)
	}
	batch.Queue(`SELECT endpoint.id,identity_names.device_name,identity_names.logical_name,names.model_name
 FROM managed_endpoints endpoint `+mdminventory.AgentNames+` WHERE endpoint.id=ANY($1::uuid[])`, ids).Query(func(identityRows pgx.Rows) error {
		for identityRows.Next() {
			var id uuid.UUID
			var reported, logical, model *string
			if err := identityRows.Scan(&id, &reported, &logical, &model); err != nil {
				return err
			}
			item := &items[index[id]]
			item.DeviceName, item.LogicalName, item.ModelName = reported, &logical, model
			if item.Facts != nil && item.Facts.MarketingName != nil {
				item.ModelName = item.Facts.MarketingName
			}
		}
		return identityRows.Err()
	})
	// Correlated agent endpoints use the Mac view of the reported facts.
	macItems := declarative.StatusItemsForTarget(mdmschema.Target{OS: "macOS", Platform: "macos"})
	statusfacts.QueueCorrelatedMany(&batch, ids, func(id uuid.UUID, value statusfacts.EnrolmentFacts) {
		value.DeviceFacts, _ = statusfacts.PlatformView(value.DeviceFacts, macItems)
		items[index[id]].DDMFacts = &value
	})
	var policy enrolmentactivity.Policy
	var err error
	if include.inactivity {
		policy, err = enrolmentactivity.ReadPolicy(ctx, tx, runtimesettings.NewStore(service.pool, runtimesettings.Shipped))
		if err != nil {
			return err
		}
	}
	batch.Queue(`
		SELECT correlation.agent_device_id, count(DISTINCT correlation.device_channel_id),
		       count(enrolment.id) FILTER (WHERE enrolment.enabled AND NOT enrolment.checked_out),
		       bool_and(enrolment.supervised) FILTER (WHERE enrolment.enabled AND NOT enrolment.checked_out),
		       min(enrolment.id::text) FILTER (WHERE enrolment.enabled AND NOT enrolment.checked_out),
		       max(GREATEST(enrolment.last_seen_at, contact.last_connect_at)) FILTER (WHERE enrolment.enabled AND NOT enrolment.checked_out)
		FROM mdm_agent_device_correlations AS correlation
		LEFT JOIN mdm_enrolments AS enrolment
		  ON enrolment.device_channel_id = correlation.device_channel_id
		 AND enrolment.user_channel_id IS NULL
		LEFT JOIN mdm_enrolment_connects AS contact ON contact.enrolment_id = enrolment.id
		WHERE correlation.agent_device_id = ANY($1::uuid[])
		  AND correlation.status='verified'
		GROUP BY correlation.agent_device_id`, ids).Query(func(rows pgx.Rows) error {
		for rows.Next() {
			var id uuid.UUID
			var channels, active int64
			var supervised *bool
			var enrolmentID *string
			var lastContact *time.Time
			if err := rows.Scan(&id, &channels, &active, &supervised, &enrolmentID, &lastContact); err != nil {
				return err
			}
			i, ok := index[id]
			if !ok || channels < 1 || active < 0 {
				return ErrUnavailable
			}
			summary := &MDMEnrolmentSummary{Status: "inactive"}
			if channels != 1 || active > 1 {
				summary.Status = "ambiguous"
			} else if active == 1 {
				summary.Status = "enrolled"
				summary.Supervised = supervised
				if include.enrolmentID {
					summary.EnrolmentID = enrolmentID
				}
				if include.inactivity && lastContact != nil {
					summary.Inactivity = policy.Classify(items[i].AuthorityStatus == "active", *lastContact)
				}
			}
			items[i].MDMEnrolment = summary
		}
		return rows.Err()
	})
	if err := tx.SendBatch(ctx, &batch).Close(); err != nil {
		return fmt.Errorf("read fleet device projections: %w", err)
	}
	return nil
}

// linuxFactsSummary starts a Linux summary. It always names the distribution,
// as null when the device could not tell. Linux has no build or Apple model,
// and its report may carry no version.
func linuxFactsSummary(distributionID *string) (*DeviceFactsSummary, error) {
	encoded, err := json.Marshal(distributionID)
	if err != nil {
		return nil, err
	}
	return &DeviceFactsSummary{DistributionID: encoded}, nil
}

func scanDeviceWithRing(row rowScanner) (Device, error) {
	var item Device
	var platform *string
	var factObservationID, factStatus, factOSVersion, factOSBuild, factArchitecture *string
	var factCollectedAt, factAcceptedAt *time.Time
	var factModelIdentifier, factMarketingName, factSerialNumber *string
	var factPlatform, factDistributionID *string
	if err := row.Scan(
		&item.ID, &item.Name, &item.Placement, &platform, &item.AuthorityStatus, &item.Liveness,
		&item.LastSeenAt, &item.CreatedAt, &item.RevokedAt, &item.EnrollmentApprovalSource, &item.ApprovingOwnerUserID,
		&item.EndpointUpdateVariant, &item.RetiredAt, &item.RetiredByOwnerUserID, &item.UpdateRing,
		&factObservationID, &factCollectedAt, &factAcceptedAt, &factStatus,
		&factOSVersion, &factOSBuild, &factModelIdentifier, &factMarketingName, &factArchitecture, &factSerialNumber,
		&factPlatform, &factDistributionID,
	); err != nil {
		return Device{}, err
	}
	if platform == nil || (*platform != "macos" && *platform != "linux") {
		return Device{}, ErrUnavailable
	}
	item.Platform = *platform
	if item.UpdateRing != nil && (*item.UpdateRing != "canary" && *item.UpdateRing != "early" && *item.UpdateRing != "broad") {
		return Device{}, ErrUnavailable
	}
	if _, err := canonicalUUID(item.ID); err != nil || item.Name == "" || (item.AuthorityStatus != "active" && item.AuthorityStatus != "revoked") ||
		(item.EndpointUpdateVariant != "test" && item.EndpointUpdateVariant != "production") || item.LastSeenAt.IsZero() || item.CreatedAt.IsZero() {
		return Device{}, ErrUnavailable
	}
	if item.EnrollmentApprovalSource == "interactive" {
		if item.ApprovingOwnerUserID == nil || !canonicalUUIDText(*item.ApprovingOwnerUserID) {
			return Device{}, ErrUnavailable
		}
	} else if item.EnrollmentApprovalSource != "preauthorized" || item.ApprovingOwnerUserID != nil {
		return Device{}, ErrUnavailable
	}
	if item.AuthorityStatus == "active" {
		if item.Liveness == nil || (*item.Liveness != "current" && *item.Liveness != "stale" && *item.Liveness != "never-seen") || item.RetiredAt != nil || item.RetiredByOwnerUserID != nil {
			return Device{}, ErrUnavailable
		}
	} else if item.Liveness != nil || (item.RetiredAt == nil) != (item.RetiredByOwnerUserID == nil) {
		return Device{}, ErrUnavailable
	}
	if item.RetiredByOwnerUserID != nil && !canonicalUUIDText(*item.RetiredByOwnerUserID) {
		return Device{}, ErrUnavailable
	}
	if item.Platform == "linux" {
		// Only a Linux reading describes a Linux endpoint. Any other shape
		// stored against one is withheld, the same as a device that has none.
		if factObservationID != nil && factPlatform != nil && *factPlatform == "linux" {
			facts, err := linuxFactsSummary(factDistributionID)
			if err != nil || factCollectedAt == nil || factAcceptedAt == nil || factStatus == nil || factArchitecture == nil || (*factArchitecture != "arm64" && *factArchitecture != "x86_64") || !canonicalUUIDText(*factObservationID) || (*factStatus != "current" && *factStatus != "stale") {
				return Device{}, ErrUnavailable
			}
			facts.ObservationID, facts.CollectedAt, facts.AcceptedAt, facts.Status = *factObservationID, factCollectedAt.UTC(), factAcceptedAt.UTC(), *factStatus
			facts.Architecture = *factArchitecture
			if factOSVersion != nil {
				facts.OSVersion = *factOSVersion
			}
			item.Facts = facts
		}
	} else if factObservationID != nil {
		if factCollectedAt == nil || factAcceptedAt == nil || factStatus == nil || factOSVersion == nil || *factOSVersion == "" || factOSBuild == nil || *factOSBuild == "" || factArchitecture == nil || (*factArchitecture != "arm64" && *factArchitecture != "x86_64") || !canonicalUUIDText(*factObservationID) || (*factStatus != "current" && *factStatus != "stale") {
			return Device{}, ErrUnavailable
		}
		item.Facts = &DeviceFactsSummary{ObservationID: *factObservationID, CollectedAt: factCollectedAt.UTC(), AcceptedAt: factAcceptedAt.UTC(), Status: *factStatus, OSVersion: *factOSVersion, OSBuild: *factOSBuild, ModelIdentifier: factModelIdentifier, MarketingName: factMarketingName, Architecture: *factArchitecture, SerialNumber: factSerialNumber}
	} else if factCollectedAt != nil || factAcceptedAt != nil || factStatus != nil || factOSVersion != nil || factOSBuild != nil || factModelIdentifier != nil || factMarketingName != nil || factArchitecture != nil || factSerialNumber != nil {
		return Device{}, ErrUnavailable
	}
	item.LastSeenAt, item.CreatedAt = item.LastSeenAt.UTC(), item.CreatedAt.UTC()
	if item.RevokedAt != nil {
		value := item.RevokedAt.UTC()
		item.RevokedAt = &value
	}
	if item.RetiredAt != nil {
		value := item.RetiredAt.UTC()
		item.RetiredAt = &value
		if item.RevokedAt == nil || !item.RevokedAt.Equal(value) {
			return Device{}, ErrUnavailable
		}
	}
	return item, nil
}

type livenessEvaluationState struct {
	TransactionAt time.Time
	Evaluation    LivenessEvaluation
	SigningKey    []byte
}

func livenessEvaluation(ctx context.Context, tx pgx.Tx, frozen LivenessEvaluation, signature string) (livenessEvaluationState, error) {
	return livenessEvaluationWithSignature(ctx, tx, frozen, signature, func(key []byte) string {
		return livenessEvaluationSignature(key, frozen)
	})
}

func livenessEvaluationWithSignature(ctx context.Context, tx pgx.Tx, frozen LivenessEvaluation, signature string, sign func([]byte) string) (livenessEvaluationState, error) {
	var revision int64
	var evaluatedAt, staleCutoff time.Time
	var signingKey []byte
	if err := tx.QueryRow(ctx, `
		SELECT policy.revision, transaction_timestamp(), transaction_timestamp() - policy.stale_after, policy.cursor_signing_key
		FROM endpoint_liveness_runtime_policy AS policy
		WHERE policy.singleton`).Scan(&revision, &evaluatedAt, &staleCutoff, &signingKey); err != nil {
		return livenessEvaluationState{}, fmt.Errorf("read endpoint liveness policy: %w", err)
	}
	if revision <= 0 || len(signingKey) != sha256.Size {
		return livenessEvaluationState{}, ErrUnavailable
	}
	if validLivenessEvaluation(frozen) {
		if !hmac.Equal([]byte(signature), []byte(sign(signingKey))) {
			return livenessEvaluationState{}, ErrInvalidInput
		}
		return livenessEvaluationState{TransactionAt: evaluatedAt.UTC(), Evaluation: canonicalLivenessEvaluation(frozen), SigningKey: append([]byte(nil), signingKey...)}, nil
	}
	if signature != "" {
		return livenessEvaluationState{}, ErrInvalidInput
	}
	result := LivenessEvaluation{PolicyRevision: uint64(revision), EvaluatedAt: evaluatedAt.UTC(), StaleCutoff: staleCutoff.UTC()}
	if !validLivenessEvaluation(result) {
		return livenessEvaluationState{}, ErrUnavailable
	}
	return livenessEvaluationState{TransactionAt: evaluatedAt.UTC(), Evaluation: result, SigningKey: append([]byte(nil), signingKey...)}, nil
}

func livenessEvaluationSignature(key []byte, value LivenessEvaluation) string {
	canonical, _ := json.Marshal(canonicalLivenessEvaluation(value))
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(canonical)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func validLivenessEvaluation(value LivenessEvaluation) bool {
	return value.PolicyRevision > 0 && !value.EvaluatedAt.IsZero() && !value.StaleCutoff.IsZero() && value.StaleCutoff.Before(value.EvaluatedAt)
}

func canonicalLivenessEvaluation(value LivenessEvaluation) LivenessEvaluation {
	value.EvaluatedAt, value.StaleCutoff = value.EvaluatedAt.UTC(), value.StaleCutoff.UTC()
	return value
}

func canonicalCursorLivenessEvaluation(value LivenessEvaluation) bool {
	return validLivenessEvaluation(value) && value.EvaluatedAt.Location() == time.UTC && value.StaleCutoff.Location() == time.UTC &&
		value.EvaluatedAt.Format(time.RFC3339Nano) == value.EvaluatedAt.UTC().Format(time.RFC3339Nano) &&
		value.StaleCutoff.Format(time.RFC3339Nano) == value.StaleCutoff.UTC().Format(time.RFC3339Nano)
}

type persistedInventoryFacts struct {
	Installed []struct {
		Version string `json:"version"`
	} `json:"installed"`
	InstalledVersion string  `json:"installedVersion"`
	CurrentVersion   *string `json:"currentVersion"`
	Outdated         bool    `json:"outdated"`
}

func scanNetInventoryChange(row rowScanner, reverse bool) (InventoryPackageChange, error) {
	var kind, tapKey, token string
	var cursorObservationID string
	var cursorOrdinal int64
	var beforeFacts, afterFacts []byte
	if err := row.Scan(&kind, &tapKey, &token, &beforeFacts, &afterFacts, &cursorObservationID, &cursorOrdinal); err != nil {
		return InventoryPackageChange{}, err
	}
	if !canonicalUUIDText(cursorObservationID) || cursorOrdinal <= 0 {
		return InventoryPackageChange{}, ErrUnavailable
	}
	if reverse {
		beforeFacts, afterFacts = afterFacts, beforeFacts
	}
	changeKind := "changed"
	if beforeFacts == nil {
		changeKind = "added"
	} else if afterFacts == nil {
		changeKind = "removed"
	}
	change, err := packageChange(kind, tapKey, token, changeKind, beforeFacts, afterFacts)
	change.cursorObservationID, change.cursorOrdinal = cursorObservationID, cursorOrdinal
	return change, err
}

func packageChange(kind, tapKey, token, changeKind string, beforeFacts, afterFacts []byte) (InventoryPackageChange, error) {
	if (kind != "formula" && kind != "cask") || token == "" || !validChangeKind(changeKind) {
		return InventoryPackageChange{}, ErrUnavailable
	}
	before, err := installedVersionsFromFacts(kind, beforeFacts)
	if err != nil {
		return InventoryPackageChange{}, err
	}
	after, err := installedVersionsFromFacts(kind, afterFacts)
	if err != nil {
		return InventoryPackageChange{}, err
	}
	return InventoryPackageChange{
		Kind: kind, Identity: displayPackageIdentity(tapKey, token), ChangeKind: changeKind,
		BeforeInstalledVersions: before, AfterInstalledVersions: after,
		BeforeInstalledVersionCount: uint64(len(before)), AfterInstalledVersionCount: uint64(len(after)), VersionsComplete: true,
	}, nil
}

func installedVersionsFromFacts(kind string, raw []byte) ([]string, error) {
	versions := []string{}
	if raw == nil {
		return versions, nil
	}
	var facts persistedInventoryFacts
	if json.Unmarshal(raw, &facts) != nil {
		return nil, ErrUnavailable
	}
	switch kind {
	case "formula":
		for _, installed := range facts.Installed {
			if installed.Version == "" {
				return nil, ErrUnavailable
			}
			versions = append(versions, installed.Version)
		}
	case "cask":
		if facts.InstalledVersion != "" {
			versions = append(versions, facts.InstalledVersion)
		}
	default:
		return nil, ErrUnavailable
	}
	if len(versions) == 0 {
		return nil, ErrUnavailable
	}
	return versions, nil
}

func visibleHistoryCollectedAt(ctx context.Context, tx pgx.Tx, deviceID, observationID uuid.UUID) (time.Time, error) {
	var collectedAt time.Time
	err := tx.QueryRow(ctx, `
		SELECT collected_at
		FROM homebrew_inventory_observations
		WHERE device_id = $1 AND observation_id = $2
		  AND projection_outcome IN ('baseline', 'advanced-changed')`, deviceID, observationID).Scan(&collectedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrNotFound
	}
	if err != nil || collectedAt.IsZero() {
		return time.Time{}, ErrUnavailable
	}
	return collectedAt.UTC(), nil
}

func validateCataloguePackage(kind, identity string) (string, string, error) {
	packageKind := catalogueprotocol.CataloguePackageKindV1(kind)
	unavailable := "query-only"
	if !catalogueprotocol.ValidCatalogueEntryV1(catalogueprotocol.CatalogueEntryV1{
		SchemaID: catalogueprotocol.CatalogueEntryV1SchemaID, ProtocolVersion: 1,
		Identity: identity, Kind: packageKind, DisplayName: "query",
		SelfInstallUnavailableReason: &unavailable,
	}) {
		return "", "", ErrInvalidInput
	}
	separator := strings.LastIndexByte(identity, '/')
	if separator <= 0 || separator == len(identity)-1 {
		return "", "", ErrInvalidInput
	}
	return identity[:separator], identity[separator+1:], nil
}

func displayPackageIdentity(tapKey, token string) string {
	if tapKey == "" {
		return token
	}
	return tapKey + "/" + token
}

func validChangeKind(value string) bool {
	return value == "added" || value == "removed" || value == "changed"
}

func scanInventory(row rowScanner) (InventoryItem, error) {
	var item InventoryItem
	var tapKey string
	var factsRaw []byte
	if err := row.Scan(&item.Kind, &tapKey, &item.Token, &factsRaw); err != nil {
		return InventoryItem{}, err
	}
	var facts persistedInventoryFacts
	if json.Unmarshal(factsRaw, &facts) != nil || (item.Kind != "formula" && item.Kind != "cask") || item.Token == "" {
		return InventoryItem{}, ErrUnavailable
	}
	item.CurrentVersion = facts.CurrentVersion
	item.Outdated = facts.Outdated
	if tapKey != "" {
		item.Tap = &tapKey
	}
	switch item.Kind {
	case "formula":
		for _, installed := range facts.Installed {
			if installed.Version == "" {
				return InventoryItem{}, ErrUnavailable
			}
			item.InstalledVersions = append(item.InstalledVersions, installed.Version)
		}
	case "cask":
		if facts.InstalledVersion == "" {
			return InventoryItem{}, ErrUnavailable
		}
		item.InstalledVersions = []string{facts.InstalledVersion}
	}
	if len(item.InstalledVersions) == 0 {
		return InventoryItem{}, ErrUnavailable
	}
	return item, nil
}

func decodeCanonicalPolicy(raw []byte) (protocol.EffectivePolicyPayloadV2, error) {
	var payload protocol.EffectivePolicyPayloadV2
	if json.Unmarshal(raw, &payload) != nil {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil || !bytes.Equal(canonical, raw) {
		return protocol.EffectivePolicyPayloadV2{}, ErrUnavailable
	}
	payload, _ = policyname.Stored(payload)
	return payload, nil
}

func policySection(section protocol.EffectivePolicySectionV2) PolicySection {
	return PolicySection{Admission: string(section.Admission), Allowed: append([]string{}, section.Allowed...), Required: append([]string{}, section.Required...), Prohibited: append([]string{}, section.Prohibited...)}
}

func administratorContact(value *protocol.EffectivePolicyBundleV2AdministratorContact) *AdministratorContact {
	if value == nil {
		return nil
	}
	return &AdministratorContact{Email: value.Email}
}

func policyTermsStrings(values *[]string) []string {
	if values == nil {
		return []string{}
	}
	return append([]string{}, (*values)...)
}

func policyTermsPackages(values *[]protocol.EffectivePolicyBundleV2PackageReference) []PolicyPackageReference {
	if values == nil {
		return []PolicyPackageReference{}
	}
	result := make([]PolicyPackageReference, 0, len(*values))
	for _, value := range *values {
		result = append(result, PolicyPackageReference{Kind: string(value.Kind), Identity: value.Identity})
	}
	return result
}

func defaultPolicy() Policy {
	return Policy{Formulae: PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}, Casks: PolicySection{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}, ForbiddenLicences: []string{}, ForbiddenPackages: []PolicyPackageReference{}, AllowedTaps: []string{}, TapTrustTerms: []protocol.TapTrustPairV1{}}
}

func timePointer(value time.Time) *time.Time { value = value.UTC(); return &value }

type deviceCursor struct {
	CreatedAt           string             `json:"createdAt"`
	ID                  string             `json:"id"`
	Evaluation          LivenessEvaluation `json:"livenessEvaluation"`
	EvaluationSignature string             `json:"livenessEvaluationSignature"`
	createdAt           *time.Time
	id                  *uuid.UUID
}
type inventoryCursor struct {
	Kind   string `json:"kind"`
	TapKey string `json:"tapKey"`
	Token  string `json:"token"`
	kind   *string
	tapKey *string
	token  *string
}
type historyCursor struct {
	AcceptedAt string `json:"acceptedAt"`
	ID         string `json:"id"`
	at         *time.Time
	id         *uuid.UUID
}
type timelineCursor struct {
	OccurredAt string `json:"occurredAt"`
	ID         string `json:"id"`
	at         *time.Time
	id         *uuid.UUID
}
type packageDeviceCursor struct {
	FirstObservedAt string `json:"firstObservedAt"`
	DeviceID        string `json:"deviceId"`
	at              *time.Time
	id              *uuid.UUID
}
type packageHistoryCursor struct {
	OccurredAt    string `json:"occurredAt"`
	ObservationID string `json:"observationId"`
	DeviceID      string `json:"deviceId"`
	at            *time.Time
	observationID *uuid.UUID
	deviceID      *uuid.UUID
}
type diffCursor struct {
	ObservationID string `json:"observationId"`
	Ordinal       uint64 `json:"ordinal"`
	observationID *uuid.UUID
	ordinal       *int64
}

func parseDeviceCursor(value string) (deviceCursor, error) {
	if value == "" {
		return deviceCursor{}, nil
	}
	var cursor deviceCursor
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &cursor) != nil {
		return deviceCursor{}, ErrInvalidInput
	}
	parsedID, err := canonicalUUID(cursor.ID)
	parsedTime, errTime := time.Parse(time.RFC3339Nano, cursor.CreatedAt)
	if err != nil || errTime != nil || parsedTime.Location() != time.UTC || parsedTime.Format(time.RFC3339Nano) != cursor.CreatedAt || !canonicalCursorLivenessEvaluation(cursor.Evaluation) {
		return deviceCursor{}, ErrInvalidInput
	}
	cursor.createdAt, cursor.id = &parsedTime, &parsedID
	if encodeDeviceCursorCanonical(cursor) != value {
		return deviceCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func parseInventoryCursor(value string) (inventoryCursor, error) {
	if value == "" {
		return inventoryCursor{}, nil
	}
	var cursor inventoryCursor
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &cursor) != nil || cursor.Kind == "" || cursor.Token == "" {
		return inventoryCursor{}, ErrInvalidInput
	}
	cursor.kind, cursor.tapKey, cursor.token = &cursor.Kind, &cursor.TapKey, &cursor.Token
	if encodeInventoryCursor(cursor) != value {
		return inventoryCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func parseDiffCursor(value string) (diffCursor, error) {
	if value == "" {
		return diffCursor{}, nil
	}
	var cursor diffCursor
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &cursor) != nil || cursor.Ordinal == 0 || cursor.Ordinal >= uint64(math.MaxInt64) {
		return diffCursor{}, ErrInvalidInput
	}
	observationID, err := canonicalUUID(cursor.ObservationID)
	if err != nil || encodeDiffCursor(diffCursor{ObservationID: cursor.ObservationID, Ordinal: cursor.Ordinal}) != value {
		return diffCursor{}, ErrInvalidInput
	}
	ordinal := int64(cursor.Ordinal) // #nosec G115 -- bounded above by MaxInt64.
	cursor.observationID, cursor.ordinal = &observationID, &ordinal
	return cursor, nil
}

func parseHistoryCursor(value string) (historyCursor, error) {
	if value == "" {
		return historyCursor{}, nil
	}
	var cursor historyCursor
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &cursor) != nil {
		return historyCursor{}, ErrInvalidInput
	}
	at, id, err := parseCursorPair(cursor.AcceptedAt, cursor.ID)
	if err != nil || encodeHistoryCursor(historyCursor{AcceptedAt: cursor.AcceptedAt, ID: cursor.ID}) != value {
		return historyCursor{}, ErrInvalidInput
	}
	cursor.at, cursor.id = &at, &id
	return cursor, nil
}

func parseTimelineCursor(value string) (timelineCursor, error) {
	if value == "" {
		return timelineCursor{}, nil
	}
	var cursor timelineCursor
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &cursor) != nil {
		return timelineCursor{}, ErrInvalidInput
	}
	at, id, err := parseCursorPair(cursor.OccurredAt, cursor.ID)
	if err != nil || encodeTimelineCursor(timelineCursor{OccurredAt: cursor.OccurredAt, ID: cursor.ID}) != value {
		return timelineCursor{}, ErrInvalidInput
	}
	cursor.at, cursor.id = &at, &id
	return cursor, nil
}

func parsePackageDeviceCursor(value string) (packageDeviceCursor, error) {
	if value == "" {
		return packageDeviceCursor{}, nil
	}
	var cursor packageDeviceCursor
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &cursor) != nil {
		return packageDeviceCursor{}, ErrInvalidInput
	}
	at, id, err := parseCursorPair(cursor.FirstObservedAt, cursor.DeviceID)
	if err != nil || encodePackageDeviceCursor(packageDeviceCursor{FirstObservedAt: cursor.FirstObservedAt, DeviceID: cursor.DeviceID}) != value {
		return packageDeviceCursor{}, ErrInvalidInput
	}
	cursor.at, cursor.id = &at, &id
	return cursor, nil
}

func parsePackageHistoryCursor(value string) (packageHistoryCursor, error) {
	if value == "" {
		return packageHistoryCursor{}, nil
	}
	var cursor packageHistoryCursor
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || json.Unmarshal(raw, &cursor) != nil {
		return packageHistoryCursor{}, ErrInvalidInput
	}
	at, observationID, err := parseCursorPair(cursor.OccurredAt, cursor.ObservationID)
	deviceID, deviceErr := canonicalUUID(cursor.DeviceID)
	if err != nil || deviceErr != nil || encodePackageHistoryCursor(packageHistoryCursor{OccurredAt: cursor.OccurredAt, ObservationID: cursor.ObservationID, DeviceID: cursor.DeviceID}) != value {
		return packageHistoryCursor{}, ErrInvalidInput
	}
	cursor.at, cursor.observationID, cursor.deviceID = &at, &observationID, &deviceID
	return cursor, nil
}

func parseCursorPair(atText, idText string) (time.Time, uuid.UUID, error) {
	id, err := canonicalUUID(idText)
	at, timeErr := time.Parse(time.RFC3339Nano, atText)
	if err != nil || timeErr != nil || at.Location() != time.UTC || at.Format(time.RFC3339Nano) != atText {
		return time.Time{}, uuid.Nil, ErrInvalidInput
	}
	return at, id, nil
}

func encodeDeviceCursor(cursor deviceCursor, signingKey []byte) string {
	cursor.EvaluationSignature = livenessEvaluationSignature(signingKey, cursor.Evaluation)
	return encodeDeviceCursorCanonical(cursor)
}

func encodeDeviceCursorCanonical(cursor deviceCursor) string {
	createdAt := cursor.CreatedAt
	if cursor.createdAt != nil {
		createdAt = cursor.createdAt.UTC().Format(time.RFC3339Nano)
	}
	id := cursor.ID
	if cursor.id != nil {
		id = cursor.id.String()
	}
	evaluation := canonicalLivenessEvaluation(cursor.Evaluation)
	raw, _ := json.Marshal(struct {
		CreatedAt           string             `json:"createdAt"`
		ID                  string             `json:"id"`
		Evaluation          LivenessEvaluation `json:"livenessEvaluation"`
		EvaluationSignature string             `json:"livenessEvaluationSignature"`
	}{createdAt, id, evaluation, cursor.EvaluationSignature})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func encodeInventoryCursor(cursor inventoryCursor) string {
	raw, _ := json.Marshal(struct {
		Kind   string `json:"kind"`
		TapKey string `json:"tapKey"`
		Token  string `json:"token"`
	}{cursor.Kind, cursor.TapKey, cursor.Token})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func encodeDiffCursor(cursor diffCursor) string {
	raw, _ := json.Marshal(struct {
		ObservationID string `json:"observationId"`
		Ordinal       uint64 `json:"ordinal"`
	}{cursor.ObservationID, cursor.Ordinal})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func encodeHistoryCursor(cursor historyCursor) string {
	raw, _ := json.Marshal(struct {
		AcceptedAt string `json:"acceptedAt"`
		ID         string `json:"id"`
	}{cursor.AcceptedAt, cursor.ID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func encodeTimelineCursor(cursor timelineCursor) string {
	raw, _ := json.Marshal(struct {
		OccurredAt string `json:"occurredAt"`
		ID         string `json:"id"`
	}{cursor.OccurredAt, cursor.ID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func encodePackageDeviceCursor(cursor packageDeviceCursor) string {
	raw, _ := json.Marshal(struct {
		FirstObservedAt string `json:"firstObservedAt"`
		DeviceID        string `json:"deviceId"`
	}{cursor.FirstObservedAt, cursor.DeviceID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func encodePackageHistoryCursor(cursor packageHistoryCursor) string {
	raw, _ := json.Marshal(struct {
		OccurredAt    string `json:"occurredAt"`
		ObservationID string `json:"observationId"`
		DeviceID      string `json:"deviceId"`
	}{cursor.OccurredAt, cursor.ObservationID, cursor.DeviceID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func pageDevices(items []Device, pageItems uint64, evaluation LivenessEvaluation, signingKey []byte) ([]Device, *string) {
	if uint64(len(items)) <= pageItems {
		return items, nil
	}
	page := items[:pageItems]
	last := page[len(page)-1]
	cursor := encodeDeviceCursor(deviceCursor{CreatedAt: last.CreatedAt.UTC().Format(time.RFC3339Nano), ID: last.ID, Evaluation: evaluation}, signingKey)
	return page, &cursor
}

func pageInventory(items []InventoryItem, pageItems uint64) ([]InventoryItem, *string) {
	if uint64(len(items)) <= pageItems {
		return items, nil
	}
	page := items[:pageItems]
	last := page[len(page)-1]
	tapKey := ""
	if last.Tap != nil {
		tapKey = *last.Tap
	}
	cursor := encodeInventoryCursor(inventoryCursor{Kind: last.Kind, TapKey: tapKey, Token: last.Token})
	return page, &cursor
}

func pageInventoryPackageChanges(result InventoryHistoryDiff, pageItems, responseBytes uint64) ([]InventoryPackageChange, *string, error) {
	items := result.Changes
	hasMore := uint64(len(items)) > pageItems
	if hasMore {
		items = items[:pageItems]
	}
	for len(items) > 0 {
		var nextCursor *string
		if hasMore {
			last := items[len(items)-1]
			ordinal := uint64(last.cursorOrdinal) // #nosec G115 -- scanned row_number is validated positive before the change is admitted.
			cursor := encodeDiffCursor(diffCursor{ObservationID: last.cursorObservationID, Ordinal: ordinal})
			nextCursor = &cursor
		}
		candidate := result
		candidate.Changes, candidate.NextCursor = items, nextCursor
		fits, err := fitsJSONResponse(candidate, responseBytes)
		if err != nil {
			return nil, nil, err
		}
		if fits {
			return items, nextCursor, nil
		}
		items, hasMore = items[:len(items)-1], true
	}
	if len(result.Changes) == 0 {
		return result.Changes, nil, nil
	}
	summarized := result.Changes[0]
	summarized.BeforeInstalledVersions = []string{}
	summarized.AfterInstalledVersions = []string{}
	summarized.VersionsComplete = false
	var nextCursor *string
	if len(result.Changes) > 1 {
		ordinal := uint64(summarized.cursorOrdinal) // #nosec G115 -- scanned row_number is validated positive before the change is admitted.
		cursor := encodeDiffCursor(diffCursor{ObservationID: summarized.cursorObservationID, Ordinal: ordinal})
		nextCursor = &cursor
	}
	candidate := result
	candidate.Changes, candidate.NextCursor = []InventoryPackageChange{summarized}, nextCursor
	if fits, err := fitsJSONResponse(candidate, responseBytes); err != nil || !fits {
		return nil, nil, ErrUnavailable
	}
	return candidate.Changes, nextCursor, nil
}

func pageDepthInventoryChanges(result InventoryHistoryDiff, surface, resource string, query DepthQuery, hasMore bool, responseBytes uint64) ([]InventoryPackageChange, *string, error) {
	items := result.Changes
	for len(items) > 0 {
		candidate := result
		candidate.Changes, candidate.NextCursor = items, nextDepthCursorForChange(surface, resource, query, hasMore, items[len(items)-1])
		fits, err := fitsJSONResponse(candidate, responseBytes)
		if err != nil {
			return nil, nil, err
		}
		if fits {
			return items, candidate.NextCursor, nil
		}
		items, hasMore = items[:len(items)-1], true
	}
	if len(result.Changes) == 0 {
		return result.Changes, nil, nil
	}
	summarized := result.Changes[0]
	summarized.BeforeInstalledVersions, summarized.AfterInstalledVersions, summarized.VersionsComplete = []string{}, []string{}, false
	candidate := result
	candidate.Changes, candidate.NextCursor = []InventoryPackageChange{summarized}, nextDepthCursorForChange(surface, resource, query, hasMore || len(result.Changes) > 1, result.Changes[0])
	if fits, err := fitsJSONResponse(candidate, responseBytes); err != nil || !fits {
		return nil, nil, ErrUnavailable
	}
	return candidate.Changes, candidate.NextCursor, nil
}

func nextDepthCursorForChange(surface, resource string, query DepthQuery, hasMore bool, item InventoryPackageChange) *string {
	key := item.Identity
	switch query.Sort {
	case "kind":
		key = item.Kind
	case "changeKind":
		key = item.ChangeKind
	}
	return nextDepthCursor(surface, resource, query, hasMore, key, item.Identity, item.Kind)
}

func pageInventoryHistory(items []InventoryHistoryItem, pageItems uint64) ([]InventoryHistoryItem, *string) {
	if uint64(len(items)) <= pageItems {
		return items, nil
	}
	page := items[:pageItems]
	last := page[len(page)-1]
	cursor := encodeHistoryCursor(historyCursor{AcceptedAt: last.AcceptedAt.Format(time.RFC3339Nano), ID: last.ObservationID})
	return page, &cursor
}

func pageComplianceHistory(items []ComplianceHistoryItem, pageItems uint64) ([]ComplianceHistoryItem, *string) {
	if uint64(len(items)) <= pageItems {
		return items, nil
	}
	page := items[:pageItems]
	last := page[len(page)-1]
	cursor := encodeHistoryCursor(historyCursor{AcceptedAt: last.AcceptedAt.Format(time.RFC3339Nano), ID: last.ExecutionID})
	return page, &cursor
}

func pageTimeline(items []TimelineItem, pageItems uint64) ([]TimelineItem, *string) {
	if uint64(len(items)) <= pageItems {
		return items, nil
	}
	page := items[:pageItems]
	last := page[len(page)-1]
	cursor := encodeTimelineCursor(timelineCursor{OccurredAt: last.OccurredAt.Format(time.RFC3339Nano), ID: last.eventID})
	return page, &cursor
}

func pagePackageCurrentDevices(items []PackageCurrentDevice, pageItems uint64) ([]PackageCurrentDevice, *string) {
	if uint64(len(items)) <= pageItems {
		return items, nil
	}
	page := items[:pageItems]
	last := page[len(page)-1]
	cursor := encodePackageDeviceCursor(packageDeviceCursor{FirstObservedAt: last.FirstObservedAt.Format(time.RFC3339Nano), DeviceID: last.DeviceID})
	return page, &cursor
}

func pagePackageHistory(result PackageHistoryEventPage, pageItems, responseBytes uint64) ([]PackageHistoryEvent, *string, error) {
	items := result.Items
	hasMore := uint64(len(items)) > pageItems
	if hasMore {
		items = items[:pageItems]
	}
	for len(items) > 0 {
		var nextCursor *string
		if hasMore {
			last := items[len(items)-1]
			cursor := encodePackageHistoryCursor(packageHistoryCursor{OccurredAt: last.OccurredAt.Format(time.RFC3339Nano), ObservationID: last.ObservationID, DeviceID: last.DeviceID})
			nextCursor = &cursor
		}
		candidate := result
		candidate.Items, candidate.NextCursor = items, nextCursor
		fits, err := fitsJSONResponse(candidate, responseBytes)
		if err != nil {
			return nil, nil, err
		}
		if fits {
			return items, nextCursor, nil
		}
		items, hasMore = items[:len(items)-1], true
	}
	if len(result.Items) == 0 {
		return result.Items, nil, nil
	}
	summarized := result.Items[0]
	summarized.BeforeInstalledVersions = []string{}
	summarized.AfterInstalledVersions = []string{}
	summarized.VersionsComplete = false
	var nextCursor *string
	if len(result.Items) > 1 {
		cursor := encodePackageHistoryCursor(packageHistoryCursor{OccurredAt: summarized.OccurredAt.Format(time.RFC3339Nano), ObservationID: summarized.ObservationID, DeviceID: summarized.DeviceID})
		nextCursor = &cursor
	}
	candidate := result
	candidate.Items, candidate.NextCursor = []PackageHistoryEvent{summarized}, nextCursor
	if fits, err := fitsJSONResponse(candidate, responseBytes); err != nil || !fits {
		return nil, nil, ErrUnavailable
	}
	return candidate.Items, nextCursor, nil
}

func pageDepthPackageHistory(result PackageHistoryEventPage, surface, resource string, query DepthQuery, hasMore bool, responseBytes uint64) ([]PackageHistoryEvent, *string, error) {
	items := result.Items
	for len(items) > 0 {
		candidate := result
		candidate.Items, candidate.NextCursor = items, nextDepthCursorForPackageEvent(surface, resource, query, hasMore, items[len(items)-1])
		fits, err := fitsJSONResponse(candidate, responseBytes)
		if err != nil {
			return nil, nil, err
		}
		if fits {
			return items, candidate.NextCursor, nil
		}
		items, hasMore = items[:len(items)-1], true
	}
	if len(result.Items) == 0 {
		return result.Items, nil, nil
	}
	summarized := result.Items[0]
	summarized.BeforeInstalledVersions, summarized.AfterInstalledVersions, summarized.VersionsComplete = []string{}, []string{}, false
	candidate := result
	candidate.Items, candidate.NextCursor = []PackageHistoryEvent{summarized}, nextDepthCursorForPackageEvent(surface, resource, query, hasMore || len(result.Items) > 1, result.Items[0])
	if fits, err := fitsJSONResponse(candidate, responseBytes); err != nil || !fits {
		return nil, nil, ErrUnavailable
	}
	return candidate.Items, candidate.NextCursor, nil
}

func nextDepthCursorForPackageEvent(surface, resource string, query DepthQuery, hasMore bool, item PackageHistoryEvent) *string {
	key := item.OccurredAt.Format(time.RFC3339Nano)
	switch query.Sort {
	case "deviceName":
		key = item.DeviceName
	case "changeKind":
		key = item.ChangeKind
	}
	return nextDepthCursor(surface, resource, query, hasMore, key, item.ObservationID, item.DeviceID)
}

func fitsJSONResponse(value any, responseBytes uint64) (bool, error) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return false, ErrUnavailable
	}
	encodedBytes := uint64(encoded.Len()) // #nosec G115 -- bytes.Buffer.Len is non-negative and service bounds are below MaxInt64.
	return encodedBytes <= responseBytes, nil
}

func assertDevice(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var found string
	err := tx.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id = $1`, id).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil || !canonicalUUIDText(found) {
		return ErrUnavailable
	}
	return nil
}

func requireDeviceScope(ctx context.Context, tx pgx.Tx, session auth.Session, id uuid.UUID, opKey string) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
	if err != nil {
		return readAuthorityError(err)
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor(opKey, authz.FleetRead),
		devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id})
	if err != nil {
		return ErrUnavailable
	}
	if decision.Result == auth.Invisible {
		return ErrNotFound
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

func sourceVersions(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*SourceVersions, error) {
	var result SourceVersions
	err := tx.QueryRow(ctx, `
		SELECT observation.agent_version, observation.homebrew_version, observation.workbrew_version
		FROM device_homebrew_inventory_heads AS head
		JOIN homebrew_inventory_observations AS observation
		  ON observation.device_id = head.device_id AND observation.observation_id = head.observation_id
		WHERE head.device_id = $1`, id).Scan(&result.AgentVersion, &result.HomebrewVersion, &result.WorkbrewVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || result.AgentVersion == "" || result.HomebrewVersion == "" {
		return nil, ErrUnavailable
	}
	return &result, nil
}

func queueSourceVersions(batch *pgx.Batch, devices []Device) error {
	if len(devices) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(devices))
	positions := make(map[uuid.UUID]int, len(devices))
	for index, device := range devices {
		id, err := canonicalid.Read(device.ID)
		if err != nil {
			return ErrUnavailable
		}
		ids[index] = id
		positions[id] = index
	}
	batch.Queue(`
		SELECT head.device_id, observation.agent_version, observation.homebrew_version, observation.workbrew_version
		FROM device_homebrew_inventory_heads AS head
		JOIN homebrew_inventory_observations AS observation
		  ON observation.device_id = head.device_id AND observation.observation_id = head.observation_id
		WHERE head.device_id = ANY($1::uuid[])`, ids).Query(func(rows pgx.Rows) error {
		for rows.Next() {
			var id uuid.UUID
			var version SourceVersions
			if err := rows.Scan(&id, &version.AgentVersion, &version.HomebrewVersion, &version.WorkbrewVersion); err != nil {
				return fmt.Errorf("scan device source versions: %w", err)
			}
			if version.AgentVersion == "" || version.HomebrewVersion == "" {
				return ErrUnavailable
			}
			index, ok := positions[id]
			if !ok {
				return ErrUnavailable
			}
			devices[index].SourceVersions = &version
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate device source versions: %w", err)
		}
		return nil
	})
	return nil
}

func canonicalUUIDText(value string) bool { _, err := canonicalUUID(value); return err == nil }

func normalizeDeviceListQuery(input ListQuery) (ListQuery, error) {
	if !validConsoleFreeText(input.Search) {
		return ListQuery{}, ErrInvalidInput
	}
	if input.Filters == nil {
		input.Filters = map[string]string{}
	}
	for key, value := range input.Filters {
		if value == "" {
			return ListQuery{}, ErrInvalidInput
		}
		switch key {
		case "view":
			if !input.ComplianceRoster() {
				return ListQuery{}, ErrInvalidInput
			}
		case "status":
			if value != "active" && value != "revoked" {
				return ListQuery{}, ErrInvalidInput
			}
		case "placement":
			if !validConsoleFreeText(value) {
				return ListQuery{}, ErrInvalidInput
			}
		case "platform":
			if value != "macos" && value != "linux" {
				return ListQuery{}, ErrInvalidInput
			}
		case "ring":
			if value != "canary" && value != "early" && value != "broad" {
				return ListQuery{}, ErrInvalidInput
			}
		case "liveness":
			if value != "current" && value != "stale" && value != "never-seen" {
				return ListQuery{}, ErrInvalidInput
			}
		case "agentReleaseMismatch", "policyDeviation", "licenseUnknown":
			if value != "true" {
				return ListQuery{}, ErrInvalidInput
			}
		case "osVersion", "user", "tag":
			if !validConsoleFreeText(value) {
				return ListQuery{}, ErrInvalidInput
			}
		case "warrantyEndsWithinDays", "leaseEndsWithinDays":
			if optionalDaysFilter(value) == nil {
				return ListQuery{}, ErrInvalidInput
			}
		case "supervised", "retired":
			if value != "true" && value != "false" {
				return ListQuery{}, ErrInvalidInput
			}
		case "enrolmentType":
			if value != "device" && value != "user-enrollment-device" {
				return ListQuery{}, ErrInvalidInput
			}
		case "group":
			if !canonicalUUIDText(value) {
				return ListQuery{}, ErrInvalidInput
			}
		case "license":
			if !validConsoleFreeText(value) || input.Filters["licenseUnknown"] != "" {
				return ListQuery{}, ErrInvalidInput
			}
		case "vulnerabilityKind":
			if value != "formula" {
				return ListQuery{}, ErrInvalidInput
			}
		case "vulnerabilityIdentity", "vulnerabilityAdvisoryId":
			if !validConsoleFreeText(value) {
				return ListQuery{}, ErrInvalidInput
			}
		default:
			return ListQuery{}, ErrInvalidInput
		}
	}
	vulnerabilityKind, vulnerabilityIdentity, vulnerabilityAdvisoryID := input.Filters["vulnerabilityKind"], input.Filters["vulnerabilityIdentity"], input.Filters["vulnerabilityAdvisoryId"]
	if (vulnerabilityKind == "") != (vulnerabilityIdentity == "") || (vulnerabilityAdvisoryID != "" && vulnerabilityKind == "") {
		return ListQuery{}, ErrInvalidInput
	}
	if input.Sort == "" && input.Direction == "" {
		input.Sort, input.Direction = "createdAt", "desc"
	} else if input.Sort == "" || (input.Direction != "asc" && input.Direction != "desc") {
		return ListQuery{}, ErrInvalidInput
	}
	switch input.Sort {
	case "name", "placement", "createdAt", "lastSeenAt", "platform", "osVersion", "compliance":
	default:
		return ListQuery{}, ErrInvalidInput
	}
	return input, nil
}

func optionalTrueFilter(value string) any {
	if value == "true" {
		return true
	}
	return nil
}

func deviceOrderClause(sort, direction string) (string, error) {
	if direction != "asc" && direction != "desc" {
		return "", ErrInvalidInput
	}
	suffix := " ASC, endpoint.id ASC"
	if direction == "desc" {
		suffix = " DESC, endpoint.id DESC"
	}
	switch sort {
	case "name":
		return "endpoint.name" + suffix, nil
	case "placement":
		return "endpoint.placement " + direction + " NULLS LAST, endpoint.id " + direction, nil
	case "status":
		return "endpoint.status" + suffix, nil
	case "createdAt":
		return "endpoint.created_at" + suffix, nil
	case "lastSeenAt":
		return "endpoint.last_seen_at" + suffix, nil
	case "platform":
		return "endpoint.platform" + suffix, nil
	case "ring":
		return "endpoint.update_ring" + suffix, nil
	case "osVersion", "compliance":
		return deviceSortKeySQL(sort) + " " + direction + " NULLS LAST, endpoint.id " + direction, nil
	default:
		return "", ErrInvalidInput
	}
}

// deviceOSVersionSortSQL orders dotted versions by number, so 15.10 follows
// 15.9. Each part is left-padded to ten characters and compared bytewise.
const deviceOSVersionSortSQL = `((SELECT string_agg(lpad(version_part.part, 10, '0'), '.' ORDER BY version_part.ordinal)
	FROM unnest(string_to_array(fact_observation.facts #>> '{operatingSystem,version}', '.')) WITH ORDINALITY AS version_part(part, ordinal)) COLLATE "C")`

// deviceComplianceSortSQL ranks the worst posture verdict of the endpoint's
// active device-channel enrolments first: non-compliant, stale, unknown,
// compliant. An endpoint without a verdict has no key and sorts last.
const deviceComplianceSortSQL = `((SELECT min(CASE verdict.state WHEN 'non-compliant' THEN 0 WHEN 'stale' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END)::text
	FROM mdm_agent_device_correlations AS c
	JOIN mdm_enrolments AS e ON e.device_channel_id = c.device_channel_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
	JOIN posture_verdict_states AS verdict ON verdict.enrolment_id = e.id
	WHERE c.agent_device_id = endpoint.id AND c.status='verified') COLLATE "C")`

// deviceSortKeySQL is the derived sort key of a sort that no column holds. It
// reads the endpoint and fact_observation aliases of the device list.
func deviceSortKeySQL(sort string) string {
	switch sort {
	case "osVersion":
		return deviceOSVersionSortSQL
	case "compliance":
		return deviceComplianceSortSQL
	}
	return ""
}

// deviceSortKey reads the derived key of one endpoint for the next-page cursor.
func deviceSortKey(ctx context.Context, tx pgx.Tx, sort, deviceID string) (*string, error) {
	var key *string
	err := tx.QueryRow(ctx, `SELECT `+deviceSortKeySQL(sort)+`
		FROM managed_endpoints AS endpoint
		LEFT JOIN device_fact_heads AS fact_head ON fact_head.device_id = endpoint.id
		LEFT JOIN device_fact_observations AS fact_observation ON fact_observation.id = fact_head.observation_id
		WHERE endpoint.id = $1::uuid`, deviceID).Scan(&key)
	if err != nil {
		return nil, fmt.Errorf("read device sort key: %w", err)
	}
	return key, nil
}

type boundListCursor struct {
	Key                 string             `json:"key"`
	ID                  string             `json:"id"`
	Null                bool               `json:"null,omitempty"`
	QueryFingerprint    string             `json:"queryFingerprint"`
	Evaluation          LivenessEvaluation `json:"livenessEvaluation"`
	EvaluationSignature string             `json:"livenessEvaluationSignature"`
}

type fleetCursorView string

const (
	fleetConsoleView fleetCursorView = "fleet"
	fleetScopedView  fleetCursorView = "fleet:scoped"
)

func parseBoundListCursor(value string, query ListQuery, view fleetCursorView) (boundListCursor, error) {
	if value == "" {
		return boundListCursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return boundListCursor{}, ErrInvalidInput
	}
	var cursor boundListCursor
	if json.Unmarshal(raw, &cursor) != nil || !canonicalUUIDText(cursor.ID) || !canonicalCursorLivenessEvaluation(cursor.Evaluation) {
		return boundListCursor{}, ErrInvalidInput
	}
	normalized, err := normalizeDeviceListQuery(query)
	if err != nil || cursor.QueryFingerprint != consoleQueryFingerprint(string(view), normalized) || !validDeviceCursorKey(normalized.Sort, cursor) || encodeBoundListCursorCanonical(cursor) != value {
		return boundListCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func encodeBoundListCursor(cursor boundListCursor, query ListQuery, view fleetCursorView, signingKey []byte) string {
	cursor.QueryFingerprint = consoleQueryFingerprint(string(view), query)
	cursor.EvaluationSignature = boundListCursorSignature(signingKey, cursor, view)
	return encodeBoundListCursorCanonical(cursor)
}

func boundListCursorSignature(key []byte, cursor boundListCursor, view fleetCursorView) string {
	if view == fleetConsoleView {
		// Browser and legacy agent cursors keep their existing wire format.
		return livenessEvaluationSignature(key, cursor.Evaluation)
	}
	// Authenticate the scoped view fingerprint, seek position and evaluation
	// together. The HTTP prefix is framing only, not part of the authority.
	cursor.EvaluationSignature = ""
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("brewmdm.fleet-scoped-cursor/v1\x00"))
	_, _ = mac.Write([]byte(encodeBoundListCursorCanonical(cursor)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func encodeBoundListCursorCanonical(cursor boundListCursor) string {
	cursor.Evaluation = canonicalLivenessEvaluation(cursor.Evaluation)
	raw, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func validDeviceCursorKey(sort string, cursor boundListCursor) bool {
	if sort == "createdAt" || sort == "lastSeenAt" {
		return !cursor.Null && canonicalCursorTime(cursor.Key)
	}
	if sort == "placement" || sort == "ring" || sort == "osVersion" || sort == "compliance" {
		return cursor.Null || cursor.Key != ""
	}
	return !cursor.Null && cursor.Key != ""
}

func deviceListCursorFromItem(sort string, item Device) boundListCursor {
	cursor := boundListCursor{ID: item.ID}
	switch sort {
	case "createdAt":
		cursor.Key = item.CreatedAt.Format(time.RFC3339Nano)
	case "lastSeenAt":
		cursor.Key = item.LastSeenAt.Format(time.RFC3339Nano)
	case "placement":
		if item.Placement == nil {
			cursor.Null = true
		} else {
			cursor.Key = *item.Placement
		}
	case "ring":
		if item.UpdateRing == nil {
			cursor.Null = true
		} else {
			cursor.Key = *item.UpdateRing
		}
	case "status":
		cursor.Key = item.AuthorityStatus
	case "platform":
		cursor.Key = item.Platform
	default:
		cursor.Key = item.Name
	}
	return cursor
}

func deviceKeyset(query ListQuery, cursor boundListCursor) (string, []any) {
	if cursor.ID == "" {
		return "AND $6::text IS NULL AND $7::boolean IS NOT NULL AND $8::uuid IS NULL", []any{nil, false, nil}
	}
	operator := depthSeekOperator(query.Direction)
	column := "endpoint.name"
	switch query.Sort {
	case "createdAt":
		column = "endpoint.created_at"
	case "lastSeenAt":
		column = "endpoint.last_seen_at"
	case "placement":
		column = "endpoint.placement"
	case "status":
		column = "endpoint.status"
	case "ring":
		column = "endpoint.update_ring"
	case "platform":
		column = "endpoint.platform"
	case "osVersion", "compliance":
		column = deviceSortKeySQL(query.Sort)
	}
	if query.Sort == "placement" || query.Sort == "ring" || query.Sort == "osVersion" || query.Sort == "compliance" {
		if cursor.Null {
			return "AND $7::boolean IS NOT NULL AND $6::text IS NULL AND (" + column + " IS NULL AND endpoint.id " + operator + " $8::uuid)", []any{nil, true, cursor.ID}
		}
		return "AND $7::boolean IS NOT NULL AND (" + column + " " + operator + " $6 OR " + column + " IS NULL OR (" + column + " = $6 AND endpoint.id " + operator + " $8::uuid))", []any{cursor.Key, false, cursor.ID}
	}
	if query.Sort == "createdAt" || query.Sort == "lastSeenAt" {
		return "AND $7::boolean IS NOT NULL AND ($6::timestamptz IS NULL OR (" + column + ", endpoint.id) " + operator + " ($6::timestamptz, $8::uuid))", []any{cursor.Key, false, cursor.ID}
	}
	return "AND $7::boolean IS NOT NULL AND ($6::text IS NULL OR (" + column + ", endpoint.id) " + operator + " ($6::text, $8::uuid))", []any{cursor.Key, false, cursor.ID}
}

func escapeILIKE(value string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
}

func deviceDepthResource(deviceID string) string {
	return "device:" + deviceID
}

func inventoryDiffDepthResource(deviceID, fromObservationID, toObservationID string) string {
	return "inventory-diff:" + deviceID + ":" + fromObservationID + ":" + toObservationID
}

func packageDepthResource(kind, identity string) string {
	return "package:" + kind + ":" + identity
}

type depthListSpec struct {
	defaultSort      string
	defaultDirection string
	sorts            map[string]bool
	filters          map[string]func(string) bool
}

type depthListCursor struct {
	Surface          string   `json:"surface"`
	Resource         string   `json:"resource"`
	QueryFingerprint string   `json:"queryFingerprint"`
	Keys             []string `json:"keys,omitempty"`
}

func depthSpec(surface string) (depthListSpec, error) {
	boolean := func(value string) bool { return value == "true" || value == "false" }
	kind := func(value string) bool { return value == "formula" || value == "cask" }
	change := validChangeKind
	projection := operatorHistoryOutcome
	operation := func(value string) bool { return value == "install" || value == "upgrade" || value == "uninstall" }
	status := func(value string) bool { return value == "compliant" || value == "non-compliant" }
	outcome := func(value string) bool {
		return value == "policy-unavailable-or-corrupt" || value == "target-denied" || value == "prediction-unavailable-or-ambiguous" || value == "predicted-member-denied" || value == "pre-state-changed" || value == "executed-contained" || value == "executed-with-admitted-divergence" || value == "execution-failed-contained" || value == "containment-breach" || value == "containment-unknown"
	}
	switch surface {
	case "inventory":
		return depthListSpec{"identity", "asc", setOf("identity", "kind", "currentVersion", "outdated"), map[string]func(string) bool{"kind": kind, "outdated": boolean}}, nil
	case "inventory-history":
		return depthListSpec{"acceptedAt", "desc", setOf("collectedAt", "acceptedAt", "lastSeenCollectedAt", "lastSeenAcceptedAt"), map[string]func(string) bool{"projectionOutcome": projection, "changesComplete": boolean}}, nil
	case "inventory-diff":
		return depthListSpec{"identity", "asc", setOf("identity", "kind", "changeKind"), map[string]func(string) bool{"kind": kind, "changeKind": change}}, nil
	case "package-current":
		return depthListSpec{"firstObservedAt", "desc", setOf("deviceName", "firstObservedAt"), map[string]func(string) bool{}}, nil
	case "package-events":
		return depthListSpec{"occurredAt", "desc", setOf("occurredAt", "deviceName", "changeKind"), map[string]func(string) bool{"changeKind": change}}, nil
	case "compliance-history":
		return depthListSpec{"acceptedAt", "desc", setOf("acceptedAt", "targetIdentity", "status"), map[string]func(string) bool{"operation": operation, "status": status, "outcome": outcome}}, nil
	case "timeline":
		return depthListSpec{"occurredAt", "desc", setOf("occurredAt"), map[string]func(string) bool{"kind": func(value string) bool { return value == "enrollment" || value == "check-in" }}}, nil
	default:
		return depthListSpec{}, ErrInvalidInput
	}
}

func setOf(values ...string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}

func normalizeDepthQuery(surface string, input DepthQuery) (DepthQuery, uint64, error) {
	if !validConsoleFreeText(input.Search) {
		return DepthQuery{}, 0, ErrInvalidInput
	}
	spec, err := depthSpec(surface)
	if err != nil {
		return DepthQuery{}, 0, err
	}
	if input.Filters == nil {
		input.Filters = map[string]string{}
	}
	for key, value := range input.Filters {
		valid, known := spec.filters[key]
		if !known || value == "" || !valid(value) {
			return DepthQuery{}, 0, ErrInvalidInput
		}
	}
	if (input.Sort == "") != (input.Direction == "") {
		return DepthQuery{}, 0, ErrInvalidInput
	}
	if input.Sort == "" {
		input.Sort, input.Direction = spec.defaultSort, spec.defaultDirection
	}
	if !spec.sorts[input.Sort] || (input.Direction != "asc" && input.Direction != "desc") {
		return DepthQuery{}, 0, ErrInvalidInput
	}
	input.Cursor = ""
	return input, 0, nil
}

func validConsoleFreeText(value string) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}

func normalizeDepthCursor(surface string, input DepthQuery) (DepthQuery, depthListCursor, error) {
	return normalizeDepthCursorForResource(surface, "", input)
}

func normalizeDepthCursorForResource(surface, resource string, input DepthQuery) (DepthQuery, depthListCursor, error) {
	originalCursor := input.Cursor
	input.Cursor = ""
	normalized, _, err := normalizeDepthQuery(surface, input)
	if err != nil {
		return DepthQuery{}, depthListCursor{}, err
	}
	if originalCursor == "" {
		return normalized, depthListCursor{}, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(originalCursor)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != originalCursor {
		return DepthQuery{}, depthListCursor{}, ErrInvalidInput
	}
	var cursor depthListCursor
	if json.Unmarshal(raw, &cursor) != nil || cursor.Surface != surface || cursor.Resource == "" || (resource != "" && cursor.Resource != resource) || cursor.QueryFingerprint != consoleQueryFingerprint("depth:"+surface, normalized) || !validDepthCursorKeys(surface, normalized.Sort, cursor.Keys) || encodeDepthListCursor(cursor) != originalCursor {
		return DepthQuery{}, depthListCursor{}, ErrInvalidInput
	}
	return normalized, cursor, nil
}

// NormalizeDepthQuery validates the closed grammar without interpreting a
// cursor. HTTP adapters use it before session authorization so malformed
// controls never reach an authenticated read.
func NormalizeDepthQuery(surface string, input DepthQuery) (DepthQuery, error) {
	input.Cursor = ""
	normalized, _, err := normalizeDepthQuery(surface, input)
	return normalized, err
}

// ValidateDepthQuery also authenticates a supplied opaque cursor against its
// normalized controls. It is intentionally available to HTTP ingress so an
// invalid cursor is rejected before a browser session is consulted.
func ValidateDepthQuery(surface string, input DepthQuery) error {
	_, _, err := normalizeDepthCursor(surface, input)
	return err
}

func encodeDepthCursor(surface, resource string, query DepthQuery, keys ...string) string {
	return encodeDepthListCursor(depthListCursor{Surface: surface, Resource: resource, QueryFingerprint: consoleQueryFingerprint("depth:"+surface, query), Keys: keys})
}

func encodeDepthListCursor(cursor depthListCursor) string {
	raw, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func consoleQueryFingerprint(domain string, query ListQuery) string {
	canonical, _ := json.Marshal(struct {
		Version   uint8             `json:"version"`
		Domain    string            `json:"domain"`
		Search    string            `json:"search"`
		Sort      string            `json:"sort"`
		Direction string            `json:"direction"`
		Filters   map[string]string `json:"filters"`
	}{Version: 1, Domain: domain, Search: query.Search, Sort: query.Sort, Direction: query.Direction, Filters: query.Filters})
	digest := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func depthOrder(sort, direction string, columns map[string]string) (string, error) {
	column, ok := columns[sort]
	if !ok || (direction != "asc" && direction != "desc") {
		return "", ErrInvalidInput
	}
	return column + " " + strings.ToUpper(direction), nil
}

func validDepthCursorKeys(surface, sort string, keys []string) bool {
	if surface == "inventory" {
		return validInventoryDepthCursorKeys(sort, keys)
	}
	if len(keys) == 0 {
		return false
	}
	for _, index := range depthCursorTimeKeyIndexes(surface, sort) {
		if index >= len(keys) || !canonicalCursorTime(keys[index]) {
			return false
		}
	}
	for _, index := range depthCursorUUIDKeyIndexes(surface) {
		if index >= len(keys) || !canonicalUUIDText(keys[index]) {
			return false
		}
	}
	for _, index := range depthCursorBooleanKeyIndexes(surface, sort) {
		if index >= len(keys) || (keys[index] != "true" && keys[index] != "false") {
			return false
		}
	}
	return len(keys) == depthCursorKeyCount(surface, sort)
}

func validInventoryDepthCursorKeys(sort string, keys []string) bool {
	if len(keys) != depthCursorKeyCount("inventory", sort) || !canonicalUUIDText(keys[6]) || (keys[7] != "true" && keys[7] != "false") || (keys[8] != "true" && keys[8] != "false") {
		return false
	}
	itemPositioned := keys[0] != "" || keys[1] != "" || keys[2] != "" || keys[3] != ""
	if keys[7] == "false" && !itemPositioned {
		return false
	}
	if itemPositioned {
		if (keys[1] != "formula" && keys[1] != "cask") || keys[3] == "" {
			return false
		}
		switch sort {
		case "identity", "kind":
			if keys[0] == "" {
				return false
			}
		case "outdated":
			if keys[0] != "true" && keys[0] != "false" {
				return false
			}
		case "currentVersion":
		default:
			return false
		}
	}
	metadataPositioned := keys[4] != "" || keys[5] != ""
	if metadataPositioned && ((keys[4] != "formula" && keys[4] != "cask") || keys[5] == "") {
		return false
	}
	return true
}

func canonicalCursorTime(value string) bool {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && parsed.UTC().Format(time.RFC3339Nano) == value
}

func depthCursorKey(cursor depthListCursor, index int) any {
	if index < 0 || index >= len(cursor.Keys) {
		return nil
	}
	return cursor.Keys[index]
}

func depthSeekOperator(direction string) string {
	if direction == "desc" {
		return "<"
	}
	return ">"
}

func nextDepthCursor(surface, resource string, query DepthQuery, hasMore bool, keys ...string) *string {
	if !hasMore {
		return nil
	}
	next := encodeDepthCursor(surface, resource, query, keys...)
	return &next
}

func inventoryHistoryCursorTime(item InventoryHistoryItem, sort string) string {
	value := item.AcceptedAt
	switch sort {
	case "collectedAt":
		value = item.CollectedAt
	case "lastSeenCollectedAt":
		value = item.LastSeenCollectedAt
	case "lastSeenAcceptedAt":
		value = item.LastSeenAcceptedAt
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func depthCursorKeyCount(surface, _ string) int {
	switch surface {
	case "inventory":
		return 9
	case "inventory-history", "package-current", "compliance-history", "timeline":
		return 2
	case "inventory-diff":
		return 3
	case "package-events":
		return 3
	default:
		return 0
	}
}

func depthCursorTimeKeyIndexes(surface, sort string) []int {
	switch surface {
	case "inventory-history", "timeline":
		return []int{0}
	case "package-current":
		if sort == "firstObservedAt" {
			return []int{0}
		}
	case "package-events":
		if sort == "occurredAt" {
			return []int{0}
		}
	case "compliance-history":
		if sort == "acceptedAt" {
			return []int{0}
		}
	}
	return nil
}

func depthCursorUUIDKeyIndexes(surface string) []int {
	switch surface {
	case "inventory":
		return []int{6}
	case "inventory-history", "package-current", "compliance-history", "timeline":
		return []int{1}
	case "package-events":
		return []int{1, 2}
	}
	return nil
}

func depthCursorBooleanKeyIndexes(surface, sort string) []int {
	if surface == "inventory" {
		if sort == "outdated" {
			return []int{0, 7, 8}
		}
		return []int{7, 8}
	}
	return nil
}

func operatorHistoryOutcome(value string) bool {
	return value == "baseline" || value == "advanced-changed"
}

func validComplianceHistory(item ComplianceHistoryItem) bool {
	return (item.Operation == "install" || item.Operation == "upgrade" || item.Operation == "uninstall") &&
		(item.TargetKind == "formula" || item.TargetKind == "cask") && item.TargetIdentity != "" &&
		(item.Status == "compliant" || item.Status == "non-compliant") && item.Outcome != "" && !item.AcceptedAt.IsZero()
}

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrInvalidInput)
}

func classify(err error) error {
	switch {
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound), errors.Is(err, ErrInvalidInput), errors.Is(err, ErrUnavailable):
		return err
	default:
		return ErrUnavailable
	}
}

func readCapabilities(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability) (readPermissions, error) {
	if session.SelectedGrant != nil {
		if capability != authz.PolicyRead {
			return readPermissions{}, ErrForbidden
		}
		if _, err := policyread.ResolveSelected(ctx, tx, session); err != nil {
			return readPermissions{}, readAuthorityError(err)
		}
		return readPermissions{primary: capability, delegated: true}, nil
	}
	if session.ReadGrant != nil || session.AgentGrant != nil {
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, time.Time{}, capability); err != nil {
			return readPermissions{}, readAuthorityError(err)
		}
		return readPermissions{primary: capability, delegated: true}, nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return readPermissions{}, ErrUnavailable
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, capability, auth.LockNone)
	if err != nil {
		return readPermissions{}, readAuthorityError(err)
	}
	if !actor.Principal.HasCompleteCapability(capability) {
		return readPermissions{}, ErrForbidden
	}
	return readPermissions{primary: capability, assignments: actor.Principal.Assignments}, nil
}

func readAuthorityError(err error) error {
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return ErrUnavailable
}
