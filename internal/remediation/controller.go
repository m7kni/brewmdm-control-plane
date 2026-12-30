// Package remediation decides whether a finding may create an automatic
// Homebrew upgrade.  It intentionally has no removal operation vocabulary.
package remediation

import (
	"context"
	"errors"
	"sort"
	"time"
)

var (
	ErrInvalid = errors.New("remediation input is invalid")
	// ErrHeldBack reports that a signed version ceiling refuses the upgrade. It
	// is a decision about one finding, not a failure of the wave.
	ErrHeldBack = errors.New("a version ceiling holds the package back")
	// ErrPlatformUnsupported reports a finding on a device that takes no
	// operation. It too is a decision about one finding.
	ErrPlatformUnsupported = errors.New("the device platform takes no operation")
)

type Ring string

const (
	RingCanary Ring = "canary"
	RingEarly  Ring = "early"
	RingBroad  Ring = "broad"
)

func (r Ring) Valid() bool { return r == RingCanary || r == RingEarly || r == RingBroad }

type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type Finding struct {
	Ring                                             Ring
	DeviceID, AdvisoryID, FindingID, PackageIdentity string
	State                                            string
	Severity                                         Severity
	Confidence                                       float64
	FirstSeenAt, EvidenceAt                          time.Time
	PromotionReady, PredecessorOutcomesSatisfied     bool
	PredecessorCompletedAt                           time.Time
	ProviderUnavailable                              bool
	KnownExploited                                   bool
	// ExploitationUnknown means the known exploited list could not be read for
	// this advisory, so KnownExploited false is not an answer.
	ExploitationUnknown bool
	Excluded            bool
	PreviousAttempt     int64
	RetryAllowed        bool
}
type RingSetting struct {
	Enabled    bool
	WaveLimit  uint64
	RateWindow time.Duration
}
type Configuration struct {
	GlobalEnabled           bool
	Rings                   map[Ring]RingSetting
	Halted                  bool
	MinimumSeverity         Severity
	MinimumConfidence       float64
	MinimumDwell            time.Duration
	MaximumEvidenceAge      time.Duration
	RemediateKnownExploited bool
}
type PriorAction struct {
	Ring                      Ring
	DeviceID, PackageIdentity string
	CreatedAt                 time.Time
	Finished                  bool
}
type UpgradeRequest struct {
	Attempt                                          int64
	Ring                                             Ring
	DeviceID, AdvisoryID, FindingID, PackageIdentity string
}
type Creator interface {
	CreateUpgrade(context.Context, UpgradeRequest) (string, error)
}

// Deferral describes an admission policy that is currently closed for one
// finding. The scheduler turns it into a durable skipped decision; no
// operation is created until a later run observes an open window.
type Deferral struct {
	WindowName string
	Until      time.Time
	Reason     string
}

type AdmissionGate func(context.Context, time.Time, Finding) (*Deferral, error)
type Decision struct {
	FindingID   string
	Outcome     string
	Reason      string
	OperationID string
}
type Result struct{ Decisions []Decision }

const defaultMinimumConfidence = .80

// Schedule evaluates bounded, current evidence.  A successful result contains
// a decision for every candidate so administrators can account for non-action.
func Schedule(ctx context.Context, now time.Time, config Configuration, prior []PriorAction, findings []Finding, creator Creator) (Result, error) {
	return ScheduleWithAdmission(ctx, now, config, prior, findings, creator, nil)
}

// ScheduleWithAdmission is Schedule with an optional final admission check.
// It is deliberately called only after the existing ring, evidence, dwell,
// and rate gates, so a maintenance window never hides a more fundamental
// refusal reason.
func ScheduleWithAdmission(ctx context.Context, now time.Time, config Configuration, prior []PriorAction, findings []Finding, creator Creator, admission AdmissionGate) (Result, error) {
	if ctx == nil || now.IsZero() || creator == nil {
		return Result{}, ErrInvalid
	}
	result := Result{Decisions: make([]Decision, 0, len(findings))}
	minimumSeverity, minimumConfidence, minimumDwell, maximumEvidenceAge := config.thresholds()
	if !config.GlobalEnabled {
		for _, f := range findings {
			result.Decisions = append(result.Decisions, Decision{FindingID: f.FindingID, Outcome: "skipped", Reason: "global-disabled"})
		}
		return result, nil
	}
	used := map[Ring]uint64{}
	concurrent := map[string]bool{}
	for _, p := range prior {
		setting, ok := config.Rings[p.Ring]
		if ok && setting.RateWindow > 0 && !p.CreatedAt.Before(now.Add(-setting.RateWindow)) && p.CreatedAt.Before(now) {
			used[p.Ring]++
		}
		if !p.Finished {
			concurrent[p.DeviceID+"\x00"+p.PackageIdentity] = true
		}
	}
	for _, f := range findings {
		d := Decision{FindingID: f.FindingID, Outcome: "skipped"}
		setting, ok := config.Rings[f.Ring]
		switch {
		case !f.Ring.Valid() || f.FindingID == "" || f.DeviceID == "" || f.AdvisoryID == "" || f.PackageIdentity == "":
			d.Reason = "invalid-finding"
		case !ok || !setting.Enabled:
			d.Reason = "ring-disabled"
		case config.Halted:
			d.Reason = "halted"
		case f.Excluded:
			d.Reason = "excluded"
		case f.State != "open":
			d.Reason = "finding-not-open"
		case !severityEligible(f.Severity, minimumSeverity) && (!config.RemediateKnownExploited || !f.KnownExploited):
			d.Reason = "severity-ineligible"
			if config.RemediateKnownExploited && f.ExploitationUnknown {
				d.Reason = "provider-unavailable"
			}
		case f.Confidence < minimumConfidence:
			d.Reason = "confidence-ineligible"
		case f.EvidenceAt.IsZero() || now.Sub(f.EvidenceAt) > maximumEvidenceAge:
			d.Reason = "stale-evidence"
		case f.FirstSeenAt.IsZero() || now.Sub(f.FirstSeenAt) < minimumDwell:
			d.Reason = "dwell-incomplete"
		case f.ProviderUnavailable:
			d.Reason = "provider-unavailable"
		case f.Ring != RingCanary && !f.PromotionReady:
			d.Reason = "promotion-not-ready"
		case f.Ring != RingCanary && !f.PredecessorOutcomesSatisfied:
			d.Reason = "predecessor-outcome-incomplete"
		case f.Ring != RingCanary && (f.PredecessorCompletedAt.IsZero() || now.Sub(f.PredecessorCompletedAt) < minimumDwell):
			d.Reason = "predecessor-dwell-incomplete"
		case used[f.Ring] >= setting.WaveLimit:
			d.Reason = "rate-limited"
		case concurrent[f.DeviceID+"\x00"+f.PackageIdentity]:
			d.Reason = "concurrent-exclusion"
		case f.PreviousAttempt > 0 && !f.RetryAllowed:
			d.Reason = "already-acted-on"
		default:
			if admission != nil {
				deferred, err := admission(ctx, now, f)
				if err != nil {
					return result, err
				}
				if deferred != nil {
					if deferred.WindowName == "" || deferred.Until.IsZero() || !deferred.Until.After(now) {
						return result, ErrInvalid
					}
					d.Reason = fmtDeferralReason(deferred.WindowName, deferred.Until)
					result.Decisions = append(result.Decisions, d)
					continue
				}
			}
			id, err := creator.CreateUpgrade(ctx, UpgradeRequest{Attempt: f.PreviousAttempt + 1, Ring: f.Ring, DeviceID: f.DeviceID, AdvisoryID: f.AdvisoryID, FindingID: f.FindingID, PackageIdentity: f.PackageIdentity})
			if errors.Is(err, ErrPlatformUnsupported) {
				d.Reason = "platform-unsupported"
				result.Decisions = append(result.Decisions, d)
				continue
			}
			if errors.Is(err, ErrHeldBack) {
				d.Reason = "version-ceiling"
				result.Decisions = append(result.Decisions, d)
				continue
			}
			if err != nil {
				return result, err
			}
			used[f.Ring]++
			concurrent[f.DeviceID+"\x00"+f.PackageIdentity] = true
			d.Outcome = "created"
			d.Reason = "eligible"
			d.OperationID = id
		}
		result.Decisions = append(result.Decisions, d)
	}
	sort.Slice(result.Decisions, func(i, j int) bool { return result.Decisions[i].FindingID < result.Decisions[j].FindingID })
	return result, nil
}

func fmtDeferralReason(windowName string, until time.Time) string {
	return "deferred by window " + windowName + " until " + until.UTC().Format(time.RFC3339)
}

func (config Configuration) thresholds() (Severity, float64, time.Duration, time.Duration) {
	severity := config.MinimumSeverity
	if severity != SeverityHigh && severity != SeverityCritical {
		severity = SeverityHigh
	}
	confidence := config.MinimumConfidence
	if confidence <= 0 || confidence > 1 {
		confidence = defaultMinimumConfidence
	}
	dwell := config.MinimumDwell
	if dwell <= 0 {
		dwell = 6 * time.Hour
	}
	evidenceAge := config.MaximumEvidenceAge
	if evidenceAge <= 0 {
		evidenceAge = 24 * time.Hour
	}
	return severity, confidence, dwell, evidenceAge
}

func severityEligible(actual, minimum Severity) bool {
	if actual == SeverityCritical {
		return true
	}
	return actual == SeverityHigh && minimum == SeverityHigh
}
