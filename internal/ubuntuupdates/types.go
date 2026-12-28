// Package ubuntuupdates implements the control-plane lifecycle for authorised
// Ubuntu 24.04 LTS security updates: host readiness and assessment storage,
// linked-dependency closure preview, reviewed request queuing, live authority
// recheck and single-sign delivery, idempotent result recording, cancellation
// and expiry.
package ubuntuupdates

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	// ErrInvalid indicates a malformed request or protocol document.
	ErrInvalid = errors.New("ubuntu security update request is invalid")
	// ErrUnauthorized indicates an invalid or inactive device session.
	ErrUnauthorized = errors.New("ubuntu security update device is not authorised")
	// ErrForbidden indicates the caller lacks permission for the requested action.
	ErrForbidden = errors.New("ubuntu security update action is forbidden")
	// ErrNotFound indicates the device or request does not exist or is outside scope.
	ErrNotFound = errors.New("ubuntu security update resource was not found")
	// ErrConflict indicates a state, readiness, plan-drift or idempotency conflict.
	ErrConflict = errors.New("ubuntu security update request conflicts with current state")
	// ErrUnavailable indicates a transient dependency or storage failure.
	ErrUnavailable = errors.New("ubuntu security update service is unavailable")
)

// ConflictError wraps ErrConflict with a closed machine-readable reason.
type ConflictError struct {
	Reason string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("%s: %s", ErrConflict.Error(), e.Reason)
}

func (e *ConflictError) Unwrap() error { return ErrConflict }

func conflict(reason string) error {
	return &ConflictError{Reason: reason}
}

// Closed server request lifecycle states.
const (
	StateWaitingForHost   = "waiting-for-host"
	StateDelivered        = "delivered"
	StateSucceeded        = "succeeded"
	StateAlreadyInstalled = "already-installed"
	StateRefused          = "refused"
	StateUnavailable      = "unavailable"
	StateFailed           = "failed"
	StateOutcomeUnknown   = "outcome-unknown"
	StateExpired          = "expired"
	StateClosed           = "closed"
	StateCancelled        = "cancelled"
)

// Result receipt statuses.
const (
	ResultStatusCommitted = "committed"
	ResultStatusReplayed  = "replayed"
)

// Closed conflict reasons surfaced in ConflictError.
const (
	ConflictHostNotEnabled        = "host-not-enabled"
	ConflictHostStopped           = "host-stopped"
	ConflictTrustNotReady         = "trust-not-ready"
	ConflictAssessmentUnavailable = "assessment-unavailable"
	ConflictAssessmentStale       = "assessment-stale"
	ConflictObservationMismatch   = "observation-mismatch"
	ConflictPackageNotReady       = "package-not-ready"
	ConflictPlanTooLarge          = "plan-too-large"
	ConflictPlanDrift             = "plan-drift"
	ConflictActiveRequestExists   = "active-request-exists"
	ConflictIdempotencyMismatch   = "idempotency-mismatch"
	ConflictCannotCancel          = "cannot-cancel"
	ConflictResultConflict        = "result-conflict"
	ConflictUnsupportedPlatform   = "unsupported-platform"
)

// PackageRef identifies one Ubuntu binary package by (name, architecture).
type PackageRef struct {
	Name         string `json:"name"`
	Architecture string `json:"architecture"`
}

// PlanInput asks the server to resolve the exact reviewed upgrade plan for one
// stored observation.
type PlanInput struct {
	ObservationID     string       `json:"observationId"`
	RequestedPackages []PackageRef `json:"requestedPackages"`
}

// PlanPreview separates caller-chosen packages from linked dependency upgrades
// computed from the host's fresh verified noble-security assessment.
type PlanPreview struct {
	DeviceID       string                                       `json:"deviceId"`
	ObservationID  string                                       `json:"observationId"`
	ObservedAt     time.Time                                    `json:"observedAt"`
	IndexDate      time.Time                                    `json:"indexDate"`
	IndexExpiresAt time.Time                                    `json:"indexExpiresAt"`
	ExpiresAt      time.Time                                    `json:"expiresAt"`
	RebootRequired *bool                                        `json:"rebootRequired"`
	Requested      []protocol.UbuntuSecurityUpdatePlanPackageV1 `json:"requested"`
	Linked         []protocol.UbuntuSecurityUpdatePlanPackageV1 `json:"linked"`
	Packages       []protocol.UbuntuSecurityUpdatePlanPackageV1 `json:"packages"`
}

// CreateRequestInput confirms an exact reviewed plan for queuing.
type CreateRequestInput struct {
	ObservationID     string                                       `json:"observationId"`
	RequestedPackages []PackageRef                                 `json:"requestedPackages"`
	ReviewedPackages  []protocol.UbuntuSecurityUpdatePlanPackageV1 `json:"reviewedPackages"`
}

// CreateRequestResult returns the queued (or idempotently replayed) request.
type CreateRequestResult struct {
	Request  RequestDetail `json:"request"`
	Replayed bool          `json:"replayed"`
}

// WorkDocument is the signed wire envelope and payload digest returned to the
// host daemon.
type WorkDocument struct {
	Envelope []byte
	Digest   string
}

// ResultReceipt acknowledges one execution result upload.
type ResultReceipt struct {
	RunID  string `json:"runId"`
	Status string `json:"status"`
}

// AssessmentView describes the latest noble-security assessment stored for one
// Ubuntu host.
type AssessmentView struct {
	State          string                                     `json:"state"`
	ObservationID  *string                                    `json:"observationId"`
	ObservedAt     *time.Time                                 `json:"observedAt"`
	IndexDate      *time.Time                                 `json:"indexDate"`
	IndexExpiresAt *time.Time                                 `json:"indexExpiresAt"`
	Expired        bool                                       `json:"expired"`
	Updates        []protocol.UbuntuSecurityUpdateCandidateV1 `json:"updates"`
}

// DeviceOverview is returned by GET /api/v1/devices/{deviceId}/ubuntu-security-updates.
type DeviceOverview struct {
	DeviceID       string           `json:"deviceId"`
	DeviceName     string           `json:"deviceName"`
	Platform       string           `json:"platform"`
	Reported       bool             `json:"reported"`
	RunnerVersion  *string          `json:"runnerVersion"`
	SwitchState    *string          `json:"switchState"`
	TrustState     *string          `json:"trustState"`
	KeyEpoch       *int64           `json:"keyEpoch"`
	KeyFingerprint *string          `json:"keyFingerprint"`
	KeyEligible    bool             `json:"keyEligible"`
	KeyHoldReason  *string          `json:"keyHoldReason"`
	LastRefusal    *string          `json:"lastRefusal"`
	RebootRequired *bool            `json:"rebootRequired"`
	StatusAt       *time.Time       `json:"statusAt"`
	LastPolledAt   *time.Time       `json:"lastPolledAt"`
	Assessment     *AssessmentView  `json:"assessment"`
	ActiveRequest  *RequestSummary  `json:"activeRequest"`
	RecentRequests []RequestSummary `json:"recentRequests"`
}

// RequestSummary is one row in the Activity list and device recent-runs list.
type RequestSummary struct {
	RunID                  string     `json:"runId"`
	DeviceID               string     `json:"deviceId"`
	DeviceName             string     `json:"deviceName"`
	ObservationID          string     `json:"observationId"`
	State                  string     `json:"state"`
	ClosedReason           *string    `json:"closedReason"`
	RefusalReason          *string    `json:"refusalReason"`
	RequestedCount         int        `json:"requestedCount"`
	LinkedCount            int        `json:"linkedCount"`
	PackageCount           int        `json:"packageCount"`
	RequestedByUserID      string     `json:"requestedByUserId"`
	RequestedByDisplayName *string    `json:"requestedByDisplayName"`
	ViaAgentCredential     bool       `json:"viaAgentCredential"`
	CreatedAt              time.Time  `json:"createdAt"`
	ExpiresAt              time.Time  `json:"expiresAt"`
	DeliveredAt            *time.Time `json:"deliveredAt"`
	FinishedAt             *time.Time `json:"finishedAt"`
	RebootRequiredBefore   *bool      `json:"rebootRequiredBefore"`
	RebootRequiredAfter    *bool      `json:"rebootRequiredAfter"`
	DpkgExitCode           *int       `json:"dpkgExitCode"`
	CanCancel              bool       `json:"canCancel"`
}

// TransactionResult is the APT transaction evidence recorded by the root job,
// kept strictly separate from subsequent host inventory snapshots.
type TransactionResult struct {
	Outcome              string                                          `json:"outcome"`
	RefusalReason        *string                                         `json:"refusalReason"`
	StartedAt            *time.Time                                      `json:"startedAt"`
	FinishedAt           time.Time                                       `json:"finishedAt"`
	RebootRequiredBefore *bool                                           `json:"rebootRequiredBefore"`
	RebootRequiredAfter  *bool                                           `json:"rebootRequiredAfter"`
	DpkgExitCode         *int                                            `json:"dpkgExitCode"`
	Packages             []protocol.UbuntuSecurityUpdatePackageOutcomeV1 `json:"packages"`
	ReceivedAt           time.Time                                       `json:"receivedAt"`
}

// InventoryPackageUpdate is one package still reported as pending in the
// host's latest inventory assessment.
type InventoryPackageUpdate struct {
	Name         string `json:"name"`
	Architecture string `json:"architecture"`
	Installed    string `json:"installed"`
	Candidate    string `json:"candidate"`
	Eligibility  string `json:"eligibility"`
}

// LatestInventorySnapshot is the host's most recent reported inventory state,
// displayed separately from the run's APT transaction result.
type LatestInventorySnapshot struct {
	CollectedAt            *time.Time               `json:"collectedAt"`
	AssessmentState        *string                  `json:"assessmentState"`
	ObservationID          *string                  `json:"observationId"`
	ObservedAt             *time.Time               `json:"observedAt"`
	IndexExpiresAt         *time.Time               `json:"indexExpiresAt"`
	RebootRequired         *bool                    `json:"rebootRequired"`
	StatusAt               *time.Time               `json:"statusAt"`
	PendingPlannedPackages []InventoryPackageUpdate `json:"pendingPlannedPackages"`
}

// RequestDetail is returned by GET /api/v1/ubuntu-security-updates/{runId}.
type RequestDetail struct {
	RequestSummary
	IndexExpiresAt    time.Time                                    `json:"indexExpiresAt"`
	SigningKeyEpoch   *int64                                       `json:"signingKeyEpoch"`
	IssuedAt          *time.Time                                   `json:"issuedAt"`
	Packages          []protocol.UbuntuSecurityUpdatePlanPackageV1 `json:"packages"`
	TransactionResult *TransactionResult                           `json:"transactionResult"`
	LatestInventory   *LatestInventorySnapshot                     `json:"latestInventory"`
}

// ListCursor continues pagination after one (createdAt, runId) boundary.
type ListCursor struct {
	Before      time.Time `json:"before"`
	BeforeRunID string    `json:"beforeRunId"`
}

// ListFilter narrows GET /api/v1/ubuntu-security-updates.
type ListFilter struct {
	DeviceID    string
	State       string
	Limit       int
	Before      *time.Time
	BeforeRunID string
}

// RequestList is one paginated Activity response.
type RequestList struct {
	Items      []RequestSummary `json:"items"`
	NextCursor *ListCursor      `json:"nextCursor"`
}

// ValidRequestState reports whether state is one of the closed lifecycle states.
func ValidRequestState(state string) bool {
	switch state {
	case StateWaitingForHost, StateDelivered, StateSucceeded, StateAlreadyInstalled,
		StateRefused, StateUnavailable, StateFailed, StateOutcomeUnknown,
		StateExpired, StateClosed, StateCancelled:
		return true
	default:
		return false
	}
}

func packageKey(name, arch string) [2]string {
	return [2]string{name, arch}
}

func comparePlanPackages(a, b protocol.UbuntuSecurityUpdatePlanPackageV1) int {
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Architecture, b.Architecture))
}

func comparePackageRefs(a, b PackageRef) int {
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Architecture, b.Architecture))
}

// ComputePlanClosure resolves the exact transitive closure of requiredUpgrades
// for requested packages from a complete host assessment. Every requested
// package must have eligibility == "eligible" and planStatus == "ready", and
// every linked package must have eligibility == "eligible". Returns the sorted
// full package slice, plus separate sorted requested and linked slices.
func ComputePlanClosure(
	updates []protocol.UbuntuSecurityUpdateCandidateV1,
	requested []PackageRef,
) (all, requestedOut, linkedOut []protocol.UbuntuSecurityUpdatePlanPackageV1, err error) {
	if len(requested) == 0 || uint64(len(requested)) > protocol.UbuntuSecurityUpdateV1MaximumPackagesPerPlan {
		return nil, nil, nil, ErrInvalid
	}
	byKey := make(map[[2]string]protocol.UbuntuSecurityUpdateCandidateV1, len(updates))
	for _, row := range updates {
		byKey[packageKey(row.Name, row.Architecture)] = row
	}
	requestedSet := make(map[[2]string]bool, len(requested))
	queue := make([][2]string, 0, len(requested))
	visited := make(map[[2]string]bool, len(requested))
	for _, ref := range requested {
		if ref.Name == "" || ref.Architecture == "" {
			return nil, nil, nil, ErrInvalid
		}
		key := packageKey(ref.Name, ref.Architecture)
		if requestedSet[key] {
			return nil, nil, nil, ErrInvalid
		}
		row, ok := byKey[key]
		if !ok || row.Eligibility != protocol.UbuntuSecurityUpdateV1EligibilityEligible ||
			row.PlanStatus != protocol.UbuntuSecurityUpdateV1PlanStatusReady {
			return nil, nil, nil, conflict(ConflictPackageNotReady)
		}
		requestedSet[key] = true
		visited[key] = true
		queue = append(queue, key)
	}
	for head := 0; head < len(queue); head++ {
		current := byKey[queue[head]]
		for _, dep := range current.RequiredUpgrades {
			depKey := packageKey(dep.Name, dep.Architecture)
			depRow, ok := byKey[depKey]
			if !ok || depRow.Eligibility != protocol.UbuntuSecurityUpdateV1EligibilityEligible {
				return nil, nil, nil, conflict(ConflictPackageNotReady)
			}
			if !visited[depKey] {
				visited[depKey] = true
				queue = append(queue, depKey)
				if uint64(len(visited)) > protocol.UbuntuSecurityUpdateV1MaximumPackagesPerPlan {
					return nil, nil, nil, conflict(ConflictPlanTooLarge)
				}
			}
		}
	}
	all = make([]protocol.UbuntuSecurityUpdatePlanPackageV1, 0, len(visited))
	requestedOut = make([]protocol.UbuntuSecurityUpdatePlanPackageV1, 0, len(requestedSet))
	linkedOut = make([]protocol.UbuntuSecurityUpdatePlanPackageV1, 0, len(visited)-len(requestedSet))
	for key := range visited {
		row := byKey[key]
		selection := protocol.UbuntuSecurityUpdateV1SelectionLinked
		if requestedSet[key] {
			selection = protocol.UbuntuSecurityUpdateV1SelectionRequested
		}
		pkg := protocol.UbuntuSecurityUpdatePlanPackageV1{
			Name:         row.Name,
			Architecture: row.Architecture,
			Installed:    row.Installed,
			Candidate:    row.Candidate,
			Component:    row.Component,
			SHA256:       row.SHA256,
			Selection:    selection,
		}
		all = append(all, pkg)
		if selection == protocol.UbuntuSecurityUpdateV1SelectionRequested {
			requestedOut = append(requestedOut, pkg)
		} else {
			linkedOut = append(linkedOut, pkg)
		}
	}
	slices.SortFunc(all, comparePlanPackages)
	slices.SortFunc(requestedOut, comparePlanPackages)
	slices.SortFunc(linkedOut, comparePlanPackages)
	return all, requestedOut, linkedOut, nil
}

// VerifyReviewedPackages requires exact set equality (all fields: name,
// architecture, installed, candidate, component, sha256, selection) between
// the caller's reviewedPackages and the recomputed closure.
func VerifyReviewedPackages(computed, reviewed []protocol.UbuntuSecurityUpdatePlanPackageV1) error {
	if len(reviewed) != len(computed) || len(reviewed) == 0 {
		return conflict(ConflictPlanDrift)
	}
	sorted := slices.Clone(reviewed)
	slices.SortFunc(sorted, comparePlanPackages)
	for i := range sorted {
		if i > 0 && packageKey(sorted[i-1].Name, sorted[i-1].Architecture) == packageKey(sorted[i].Name, sorted[i].Architecture) {
			return conflict(ConflictPlanDrift)
		}
		if sorted[i] != computed[i] {
			return conflict(ConflictPlanDrift)
		}
	}
	return nil
}

// RequestFingerprint hashes the canonicalized request intent so idempotent
// retries match on identical intent and fail with 409 on any change.
func RequestFingerprint(observationID string, requested []PackageRef, reviewed []protocol.UbuntuSecurityUpdatePlanPackageV1) ([sha256.Size]byte, error) {
	sortedRequested := slices.Clone(requested)
	slices.SortFunc(sortedRequested, comparePackageRefs)
	sortedReviewed := slices.Clone(reviewed)
	slices.SortFunc(sortedReviewed, comparePlanPackages)
	raw, err := json.Marshal(struct {
		ObservationID     string                                       `json:"observationId"`
		RequestedPackages []PackageRef                                 `json:"requestedPackages"`
		ReviewedPackages  []protocol.UbuntuSecurityUpdatePlanPackageV1 `json:"reviewedPackages"`
	}{
		ObservationID:     observationID,
		RequestedPackages: sortedRequested,
		ReviewedPackages:  sortedReviewed,
	})
	if err != nil {
		return [sha256.Size]byte{}, ErrInvalid
	}
	return sha256.Sum256(raw), nil
}
