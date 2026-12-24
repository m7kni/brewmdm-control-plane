// Package patchcompliance reads how far behind the fleet is on vulnerability
// fixes and how fast it patches. It owns the one reading of a finding's
// remediation deadline shared by the patch-compliance report, its scheduled
// digests and exports, and the overdue-remediation notification; the deadlines
// themselves are Owner settings (runtimesettings.ReadRemediationDeadlines).
//
// Evidence rules. A finding's clock starts at its first retained detection: the
// advisory refresh that recorded the detected transition. Transitions are kept
// without limit by default; a finite transition retention also sweeps the
// detection of a finding that is still open, and the next available refresh
// then records a later one, so the clock restarts. A finding counts as
// fixed only when it resolved while the package stayed installed, none of the
// versions of the last affected assessment is installed any more, and fresh
// evidence covers the installed versions: they reach the fixed version that
// assessment named, or the resolving refresh assessed them and did not report
// the advisory. A finding that resolved because the package was removed is
// removed, not fixed. A finding that resolved without that evidence (the
// advisory was withdrawn, the package stopped mapping, or the detection or the
// last affected assessment has aged out) and an open finding on a Mac that
// stopped reporting are insufficient evidence: neither is ever a successful
// patch, and neither is left out of the counts.
package patchcompliance

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// ErrUnavailable is a read that could not complete.
var ErrUnavailable = errors.New("patch compliance is unavailable")

// Graded severities, worst first. Unrated is a finding whose provider gave no
// recognised severity; it has no remediation deadline.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityUnrated  = "unrated"
)

// Severities is the closed severity vocabulary, worst first.
var Severities = []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnrated}

// Resolution outcomes.
const (
	OutcomeFixed                = "fixed"
	OutcomeRemoved              = "removed"
	OutcomeInsufficientEvidence = "insufficient-evidence"
)

// Grade maps a provider severity to the closed vocabulary. OSV and the NVD use
// CRITICAL, HIGH, MODERATE or MEDIUM, and LOW; anything else is unrated.
func Grade(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityUnrated
	}
}

func rank(severity string) int {
	switch severity {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Worst returns the worst graded severity among raw provider values.
func Worst(raw []string) string {
	worst := SeverityUnrated
	for _, value := range raw {
		if grade := Grade(value); rank(grade) > rank(worst) {
			worst = grade
		}
	}
	return worst
}

// Deadlines reads the Owner's remediation deadlines through the caller's
// transaction, so a report and its digest read the setting in the same
// snapshot as the findings they judge.
func Deadlines(ctx context.Context, tx pgx.Tx) runtimesettings.RemediationDeadlines {
	return runtimesettings.ReadRemediationDeadlines(ctx, runtimesettings.NewStore(nil, runtimesettings.Shipped).InTx(tx))
}

// StoppedReportingAfter reads how long a Mac may stay silent before its
// evidence is stale: the same threshold as the stopped-reporting notification.
func StoppedReportingAfter(ctx context.Context, tx pgx.Tx) time.Duration {
	seconds := runtimesettings.EndpointStoppedReportingSeconds.GetOrDefault(ctx, runtimesettings.NewStore(nil, runtimesettings.Shipped).InTx(tx))
	return runtimesettings.Seconds(seconds)
}

// DeadlineAt is when a finding detected at detectedAt with severity is overdue.
// ok is false for an unrated finding, which has no deadline.
func DeadlineAt(deadlines runtimesettings.RemediationDeadlines, severity string, detectedAt time.Time) (time.Time, bool) {
	days, ok := deadlines.Days(severity)
	if !ok {
		return time.Time{}, false
	}
	return detectedAt.Add(time.Duration(days) * 24 * time.Hour), true
}

// Package identifies an installed Homebrew package.
type Package struct {
	Kind  string
	Tap   string
	Token string
}

// Identity is the package as the console and exports name it.
func (pkg Package) Identity() string {
	if pkg.Tap == "" {
		return pkg.Token
	}
	return pkg.Tap + "/" + pkg.Token
}

// OpenFinding is a finding whose latest transition is a detection, on an
// active Mac.
type OpenFinding struct {
	DeviceID   uuid.UUID
	DeviceName string
	Package    Package
	AdvisoryID string
	Severity   string
	// DetectedAt is an upper bound on the first detection time when the
	// start of this episode is unknown. It is zero if there is only a
	// retained assessment and no open transition.
	DetectedAt          time.Time
	FirstDetectionKnown bool
	// InstalledVersions is the affected versions of the latest retained
	// assessment that reported the finding, or the versions it was detected on
	// when none is retained. A Mac can move between affected versions without
	// a new detection.
	InstalledVersions []string
	// LastReportedAt is the Mac's latest inventory report; nil when it has
	// never reported inventory.
	LastReportedAt *time.Time
	// RiskAccepted is set only by VisitOpenFindingsAt: an Owner's acceptance
	// covers this finding at that time.
	RiskAccepted bool
}

// Stale reports whether the Mac stopped reporting before now.
func (finding OpenFinding) Stale(now time.Time, stoppedAfter time.Duration) bool {
	return finding.LastReportedAt == nil || now.Sub(*finding.LastReportedAt) > stoppedAfter
}

// latestFindings reads, for each finding key, the newest refresh completed by
// $1 that reported any finding. A finding that is still open is nearly always
// there, so one scan answers for the fleet.
const latestFindings = `latest_affected AS (
	SELECT refresh.id FROM advisory_refreshes refresh
	WHERE ($1::timestamptz IS NULL OR refresh.completed_at <= $1)
	  AND EXISTS (SELECT 1 FROM advisory_findings reported WHERE reported.refresh_id = refresh.id)
	ORDER BY refresh.completed_at DESC, refresh.id DESC LIMIT 1
), latest_findings AS MATERIALIZED (
	SELECT finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id,
		array_agg(DISTINCT finding.severity ORDER BY finding.severity) AS values,
		array_agg(DISTINCT finding.installed_version ORDER BY finding.installed_version) AS versions
	FROM advisory_findings finding
	WHERE finding.refresh_id = (SELECT id FROM latest_affected)
	GROUP BY finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id
)`

// affectedAssessment is what one refresh reported for one finding key, and
// latestAffectedRefresh the newest one that reported it. The query compares the
// advisory and token as expressions: an advisory names one package, which the
// planner does not know, so it would otherwise read every Mac with that
// advisory instead of the findings of one Mac in one refresh.
const (
	affectedAssessment = `
	SELECT array_agg(DISTINCT finding.severity ORDER BY finding.severity) AS values,
		array_agg(DISTINCT finding.installed_version ORDER BY finding.installed_version) AS versions
	FROM advisory_findings finding
	WHERE (finding.device_id, finding.kind, finding.tap_key, finding.token || '', finding.advisory_id || '') = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
	  AND finding.refresh_id = `
	latestAffectedRefresh = `(
		SELECT candidate.refresh_id
		FROM advisory_findings candidate
		JOIN advisory_refreshes refresh ON refresh.id = candidate.refresh_id
		WHERE (candidate.device_id, candidate.kind, candidate.tap_key, candidate.token, candidate.advisory_id) = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)`
	latestAffectedRefreshEnd = `
		ORDER BY refresh.completed_at DESC, refresh.id DESC
		LIMIT 1)`
)

// LoadOpenFindings returns every open finding on an active Mac, ordered by
// device, package and advisory. Its severity is the finding's current
// provider grade, or the grade it was detected at when no assessment is
// retained. Before the first protected refresh, the latest available legacy
// assessment can also show a finding whose open transition is missing.
func LoadOpenFindings(ctx context.Context, tx pgx.Tx) ([]OpenFinding, error) {
	return loadOpenFindings(ctx, tx, nil)
}

// VisitOpenFindingsAt calls visit for each finding LoadOpenFindings returns,
// with RiskAccepted set from the acceptances in force at the given time. An
// accepted finding is still visited as visible evidence; a caller counting
// overdue findings skips it. visit must not use the transaction.
func VisitOpenFindingsAt(ctx context.Context, tx pgx.Tx, at time.Time, visit func(OpenFinding) error) error {
	// The projection holds retained evidence only. Current activity, risk
	// scope and inventory reporting must come from this report's snapshot.
	rows, err := tx.Query(ctx, `SELECT e.device_id, endpoint.name, e.kind, e.tap_key, e.token, e.advisory_id,
	e.detected_at, e.first_detection_known, e.installed_versions, e.recorded_grade, e.current_grades, reported.at,
	CASE WHEN e.advisory_id IN (SELECT advisory_id FROM advisory_risk_acceptances WHERE accepted_at <= $1 AND expires_at > $1)
	     THEN advisory_risk_accepted(e.device_id,e.kind,e.tap_key,e.token,e.advisory_id,$1)
	     ELSE false END
FROM patch_resolution_evidence e
JOIN managed_endpoints endpoint ON endpoint.id=e.device_id AND endpoint.status='active'
LEFT JOIN (SELECT device_id,max(last_seen_accepted_at) AS at FROM homebrew_inventory_observations GROUP BY device_id) reported
  ON reported.device_id=e.device_id
WHERE e.transition_sequence=0`, at.UTC())
	if err != nil {
		return ErrUnavailable
	}
	return scanOpenFindings(rows, visit)
}

func loadOpenFindings(ctx context.Context, tx pgx.Tx, asOf *time.Time) ([]OpenFinding, error) {
	var out []OpenFinding
	err := visitOpenFindings(ctx, tx, asOf, func(finding OpenFinding) error {
		out = append(out, finding)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// visitOpenFindings reads the findings open now, or at asOf. Transitions are
// append-only, so a past state is read back from them: the latest transition,
// the latest provider grade and the active Macs as they were at asOf.
func visitOpenFindings(ctx context.Context, tx pgx.Tx, asOf *time.Time, visit func(OpenFinding) error) error {
	// The assessment fallback is for the current report only. Historical
	// overdue reads must still use the transitions that existed at asOf.
	rows, err := tx.Query(ctx, `WITH latest_transition AS (
	SELECT DISTINCT ON (device_id, kind, tap_key, token, advisory_id)
		device_id, kind, tap_key, token, advisory_id, transition_kind, occurred_at, installed_versions, severity, first_detection_known
	FROM advisory_finding_transitions
	WHERE $1::timestamptz IS NULL OR occurred_at <= $1
	ORDER BY device_id, kind, tap_key, token, advisory_id, transition_sequence DESC
), latest_available AS (
	SELECT id, transition_retention_protected
	FROM advisory_refreshes
	WHERE $1::timestamptz IS NULL AND provider_state = 'available'
	ORDER BY completed_at DESC, id DESC LIMIT 1
), `+latestFindings+`, open_findings AS (
	SELECT subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id,
		subject.occurred_at, subject.first_detection_known,
		COALESCE(to_jsonb(COALESCE(latest.versions, older.versions)), subject.installed_versions) AS versions,
		COALESCE(subject.severity, '') AS recorded_grade,
		COALESCE(latest.values, older.values, ARRAY[]::text[]) AS current_grades
	FROM latest_transition subject
	LEFT JOIN latest_findings latest ON (latest.device_id, latest.kind, latest.tap_key, latest.token, latest.advisory_id) = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
	LEFT JOIN LATERAL (`+affectedAssessment+`CASE WHEN latest.device_id IS NULL THEN `+latestAffectedRefresh+`
		  AND ($1::timestamptz IS NULL OR refresh.completed_at <= $1)`+latestAffectedRefreshEnd+` END
	) older ON true
	WHERE subject.transition_kind = 'detected'
	UNION ALL
	SELECT finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id,
		NULL::timestamptz, false,
		to_jsonb(array_agg(DISTINCT finding.installed_version ORDER BY finding.installed_version)),
		'', array_agg(DISTINCT finding.severity ORDER BY finding.severity)
	FROM latest_available refresh JOIN advisory_findings finding ON finding.refresh_id = refresh.id
	WHERE NOT refresh.transition_retention_protected AND (
		SELECT transition.transition_kind FROM advisory_finding_transitions transition
		WHERE (transition.device_id, transition.kind, transition.tap_key, transition.token, transition.advisory_id)
		    = (finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id)
		ORDER BY transition.transition_sequence DESC LIMIT 1
	) IS DISTINCT FROM 'detected'
	GROUP BY finding.device_id, finding.kind, finding.tap_key, finding.token, finding.advisory_id
)
SELECT subject.device_id, endpoint.name, subject.kind, subject.tap_key, subject.token, subject.advisory_id,
	subject.occurred_at, subject.first_detection_known, subject.versions, subject.recorded_grade, subject.current_grades, reported.at,
	false
FROM open_findings subject
JOIN managed_endpoints endpoint ON endpoint.id = subject.device_id AND (endpoint.status = 'active' OR ($1::timestamptz IS NOT NULL AND endpoint.revoked_at > $1))
LEFT JOIN LATERAL (
	SELECT max(observation.last_seen_accepted_at) AS at FROM homebrew_inventory_observations observation WHERE observation.device_id = subject.device_id
) reported ON true
WHERE $1::timestamptz IS NULL OR NOT advisory_risk_accepted(subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id, $1)
ORDER BY subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id`, asOf)
	if err != nil {
		return ErrUnavailable
	}
	return scanOpenFindings(rows, visit)
}

// The same version list often occurs on thousands of Macs. Decode each
// distinct list once per query, with a cap on retained keys. Callers own
// their slice even when they share the strings.
type versionLists map[string][]string

func (lists versionLists) decode(raw []byte) []string {
	if versions, ok := lists[string(raw)]; ok {
		return slices.Clone(versions)
	}
	var versions []string
	if json.Unmarshal(raw, &versions) != nil {
		return nil
	}
	if len(lists) < 256 {
		lists[string(raw)] = slices.Clone(versions)
	}
	return versions
}

func scanOpenFindings(rows pgx.Rows, visit func(OpenFinding) error) error {
	defer rows.Close()
	lists := versionLists{}
	var finding OpenFinding
	var device pgtype.UUID
	var versions pgtype.DriverBytes
	var detectedGrade string
	var detectedAt, reported pgtype.Timestamptz
	var current pgtype.FlatArray[string]
	for rows.Next() {
		finding = OpenFinding{}
		if err := rows.Scan(&device, &finding.DeviceName, &finding.Package.Kind, &finding.Package.Tap, &finding.Package.Token, &finding.AdvisoryID, &detectedAt, &finding.FirstDetectionKnown, &versions, &detectedGrade, &current, &reported, &finding.RiskAccepted); err != nil {
			return ErrUnavailable
		}
		finding.DeviceID = device.Bytes
		finding.InstalledVersions = lists.decode(versions)
		if !device.Valid || len(finding.InstalledVersions) == 0 {
			return ErrUnavailable
		}
		finding.Severity = severityOf(current, detectedGrade)
		if detectedAt.Valid {
			finding.DetectedAt = detectedAt.Time.UTC()
		}
		if reported.Valid {
			at := reported.Time.UTC()
			finding.LastReportedAt = &at
		}
		if err := visit(finding); err != nil {
			return err
		}
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// Overdue is every open finding past its deadline at one instant, with the
// deadlines that applied then.
type Overdue struct {
	Deadlines runtimesettings.RemediationDeadlines
	Findings  []OverdueFinding
}

// OverdueFinding is an open finding and the deadline it passed.
type OverdueFinding struct {
	OpenFinding
	DeadlineAt time.Time
}

// LoadOverdue reads the overdue findings as they stood at the given time. The
// advisory refresh that raises the overdue event and every delivery of that
// event read it at the event's time, so a delivery delayed past a later
// refresh, a settings change or a revoked Mac describes the same breach.
func LoadOverdue(ctx context.Context, tx pgx.Tx, at time.Time) (Overdue, error) {
	at = at.UTC()
	source := runtimesettings.NewStore(nil, runtimesettings.Shipped).InTxAt(tx, at)
	overdue := Overdue{Deadlines: runtimesettings.ReadRemediationDeadlines(ctx, source)}
	open, err := loadOpenFindings(ctx, tx, &at)
	if err != nil {
		return Overdue{}, err
	}
	for _, finding := range open {
		deadlineAt, ok := DeadlineAt(overdue.Deadlines, finding.Severity, finding.DetectedAt)
		if !ok || at.Before(deadlineAt) {
			continue
		}
		overdue.Findings = append(overdue.Findings, OverdueFinding{OpenFinding: finding, DeadlineAt: deadlineAt})
	}
	return overdue, nil
}

func severityOf(current []string, recorded string) string {
	if len(current) > 0 {
		return Worst(current)
	}
	if slices.Contains(Severities, recorded) {
		return recorded
	}
	return SeverityUnrated
}

// ResolvedFinding is one resolution of a finding on an active Mac. DetectedAt
// is zero and DetectedVersions empty when the first detection is not known;
// such a resolution is insufficient evidence.
type ResolvedFinding struct {
	DeviceID         uuid.UUID
	Package          Package
	AdvisoryID       string
	Severity         string
	DetectedAt       time.Time
	ResolvedAt       time.Time
	DetectedVersions []string
	ResolvedVersions []string
	Outcome          string
}

// TimeToPatch is the time from first detection to the confirmed fix. It is
// meaningful for a fixed outcome only.
func (finding ResolvedFinding) TimeToPatch() time.Duration {
	return finding.ResolvedAt.Sub(finding.DetectedAt)
}

// LoadResolvedFindings returns every resolution recorded in [start, end),
// ordered by device, package, advisory and time. Severity is the grade recorded
// at detection, or the finding's latest retained provider grade for detections
// recorded before grades were kept or no longer retained.
//
// Transitions age out on their own clock, so a resolution can outlive its
// detection: it is returned with an insufficient-evidence outcome, never left
// out. Use the preceding available refresh, skipping only consecutive gaps
// attested for that detection. The first refresh reached must still contain
// the affected assessment; a missing finding is not evidence of a gap.
func LoadResolvedFindings(ctx context.Context, tx pgx.Tx, start, end time.Time) ([]ResolvedFinding, error) {
	var out []ResolvedFinding
	rows, err := tx.Query(ctx, resolvedFindingsSQL+`
ORDER BY e.device_id,e.kind,e.tap_key,e.token,e.advisory_id,e.transition_sequence`, start.UTC(), end.UTC())
	if err != nil {
		return nil, ErrUnavailable
	}
	err = scanResolvedFindings(rows, func(finding ResolvedFinding) error {
		out = append(out, finding)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// A second Mac can disprove a fix even when it is inactive or its
// resolution is outside this window. Match every assessed version for
// the same refresh, package and advisory before filtering report rows.
const resolvedFindingsSQL = `WITH unreported AS (
 SELECT r.resolution_refresh_id,r.kind,r.tap_key,r.token,r.advisory_id,
        array_agg(DISTINCT v.version) AS versions
 FROM patch_resolution_evidence r CROSS JOIN LATERAL unnest(r.assessed) AS v(version)
 WHERE r.transition_sequence>0
 GROUP BY r.resolution_refresh_id,r.kind,r.tap_key,r.token,r.advisory_id
)
SELECT e.device_id,e.kind,e.tap_key,e.token,e.advisory_id,
	e.resolution_reason,e.installed_versions,e.resolved_at,e.detected_at,e.detected_versions,e.recorded_grade,e.current_grades,
	e.last_affected,e.fixed_versions,e.assessed,coalesce(e.last_affected && u.versions,false)
FROM patch_resolution_evidence e
LEFT JOIN unreported u USING(resolution_refresh_id,kind,tap_key,token,advisory_id)
JOIN managed_endpoints endpoint ON endpoint.id=e.device_id AND endpoint.status='active'
WHERE e.transition_sequence>0 AND e.resolved_at >= $1 AND e.resolved_at < $2`

// VisitResolvedFindings streams the same findings as LoadResolvedFindings in
// unspecified order. Reports tally every row and need no sort of the evidence.
// visit must not use the transaction.
func VisitResolvedFindings(ctx context.Context, tx pgx.Tx, start, end time.Time, visit func(ResolvedFinding) error) error {
	// The query catalogue recognises a shared CTE followed by a literal.
	rows, err := tx.Query(ctx, resolvedFindingsSQL+";", start.UTC(), end.UTC())
	if err != nil {
		return ErrUnavailable
	}
	return scanResolvedFindings(rows, visit)
}

func scanResolvedFindings(rows pgx.Rows, visit func(ResolvedFinding) error) error {
	defer rows.Close()
	lists := versionLists{}
	var finding ResolvedFinding
	var evidence Resolution
	var device pgtype.UUID
	var detectedGrade string
	var resolvedVersions, detectedVersions pgtype.DriverBytes
	var detectedAt pgtype.Timestamptz
	var current pgtype.FlatArray[string]
	for rows.Next() {
		finding = ResolvedFinding{}
		if err := rows.Scan(&device, &finding.Package.Kind, &finding.Package.Tap, &finding.Package.Token, &finding.AdvisoryID, &evidence.Reason, &resolvedVersions, &finding.ResolvedAt, &detectedAt, &detectedVersions, &detectedGrade, &current,
			&evidence.LastAffected, &evidence.FixedVersions, &evidence.Assessed, &evidence.Contradicted); err != nil {
			return ErrUnavailable
		}
		finding.DeviceID = device.Bytes
		finding.ResolvedVersions = lists.decode(resolvedVersions)
		if !device.Valid || len(finding.ResolvedVersions) == 0 {
			return ErrUnavailable
		}
		if detectedAt.Valid {
			finding.DetectedVersions = lists.decode(detectedVersions)
			if len(finding.DetectedVersions) == 0 {
				return ErrUnavailable
			}
			finding.DetectedAt = detectedAt.Time.UTC()
		}
		evidence.Detected, evidence.Installed = finding.DetectedVersions, finding.ResolvedVersions
		finding.Outcome = Outcome(evidence)
		if finding.Outcome == "" {
			return ErrUnavailable
		}
		if slices.Contains(Severities, detectedGrade) {
			finding.Severity = detectedGrade
		} else {
			finding.Severity = severityOf(current, "")
		}
		finding.ResolvedAt = finding.ResolvedAt.UTC()
		if err := visit(finding); err != nil {
			return err
		}
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

// Resolution is the retained evidence about one resolution.
type Resolution struct {
	Reason string
	// Detected is the versions the finding was detected on; empty when the
	// detection is no longer retained.
	Detected []string
	// LastAffected is the versions the last affected assessment reported, and
	// FixedVersions the fixed version it named for each ("" for none). Both
	// are empty when that assessment is not retained.
	LastAffected, FixedVersions []string
	// Installed is the versions installed at the resolution, and Assessed
	// those the resolving refresh assessed with a mapped identity and an
	// available provider, which then did not report the advisory.
	Installed, Assessed []string
	// Contradicted is true when the resolving refresh also stopped reporting
	// the advisory for a last affected version that is still installed on some
	// Mac: the advisory was withdrawn or narrowed.
	Contradicted bool
}

// Outcome classifies a resolution; an unknown reason is "". A removal needs its
// detection. A fix needs the last affected assessment, none of its versions
// still installed, and fresh evidence about every installed version: it reaches
// the fixed version that assessment named, or the resolving refresh assessed it
// and did not report the advisory. A withdrawn advisory or a lost mapping gives
// neither, so it is insufficient evidence.
func Outcome(resolution Resolution) string {
	switch resolution.Reason {
	case "uninstalled":
		if len(resolution.Detected) == 0 {
			return OutcomeInsufficientEvidence
		}
		return OutcomeRemoved
	case "no_longer_reported":
		if resolution.fixed() {
			return OutcomeFixed
		}
		return OutcomeInsufficientEvidence
	default:
		return ""
	}
}

func (resolution Resolution) fixed() bool {
	if len(resolution.Detected) == 0 || len(resolution.LastAffected) == 0 || len(resolution.Installed) == 0 {
		return false
	}
	reachesNamedFix, assessed := true, !resolution.Contradicted
	for _, version := range resolution.Installed {
		if slices.Contains(resolution.Detected, version) || slices.Contains(resolution.LastAffected, version) {
			return false
		}
		below := 0
		for _, fixed := range resolution.FixedVersions {
			comparison, ok := CompareNumericVersions(BaseVersion(version), fixed)
			if !ok || comparison < 0 {
				reachesNamedFix = false
			}
			if ok && comparison < 0 {
				below++
			}
		}
		if len(resolution.FixedVersions) > 0 && below == len(resolution.FixedVersions) {
			return false
		}
		if !slices.Contains(resolution.Assessed, version) {
			assessed = false
		}
	}
	return (reachesNamedFix && len(resolution.FixedVersions) > 0) || assessed
}

// Percentile is the nearest-rank percentile (0 < p <= 100) of durations; ok
// is false for an empty set, which has no percentile.
func Percentile(durations []time.Duration, p float64) (time.Duration, bool) {
	if len(durations) == 0 || p <= 0 || p > 100 {
		return 0, false
	}
	sorted := slices.Clone(durations)
	sort.Slice(sorted, func(left, right int) bool { return sorted[left] < sorted[right] })
	index := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if index < 0 {
		index = 0
	}
	return sorted[index], true
}
