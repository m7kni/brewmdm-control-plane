package report

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
)

// Patch-compliance row clocks. A finding's clock is the advisory refresh that
// first detected it; a newer release's availability is the first time any Mac
// in the fleet reported it, because Homebrew metadata carries no release date.
const (
	detectionClock    = "advisory-refresh"
	availabilityClock = "first-observed"
)

func patchCompliance(ctx context.Context, tx pgx.Tx, window Window, generatedAt time.Time) (rowSource, error) {
	rows, overdue, err := patchRows(ctx, tx, window, generatedAt)
	if err != nil {
		return nil, err
	}
	return joinRows(sliceRows(rows), func(emit func(Row) error) error {
		for _, finding := range overdue {
			if err := emit(finding.row()); err != nil {
				return err
			}
		}
		return nil
	}), nil
}

// patchRows reports, for each package and each group, how many Macs are
// affected, outdated, fixed, removed or without sufficient evidence; the time
// to patch confirmed fixes; and every open finding past its Owner-set deadline.
// Affected, outdated and overdue describe the state at generation. Fixed,
// removed, insufficient evidence and time to patch count resolutions recorded
// inside the window. Every population is computed from the same read-only
// snapshot, so the console, the CSV/JSON export and a scheduled digest given
// one window and generation time carry the same counts.
//
// Findings are read one at a time into a small state for each Mac and package,
// and installed packages are counted in the database. Only an overdue finding
// is kept whole, because each one is a row.
func patchRows(ctx context.Context, tx pgx.Tx, window Window, generatedAt time.Time) ([]Row, []overdueFinding, error) {
	deadlines := patchcompliance.Deadlines(ctx, tx)
	stoppedAfter := patchcompliance.StoppedReportingAfter(ctx, tx)

	states := map[patchcompliance.Package]map[uuid.UUID]patchState{}
	forPackage := func(pkg patchcompliance.Package) map[uuid.UUID]patchState {
		byDevice := states[pkg]
		if byDevice == nil {
			byDevice = make(map[uuid.UUID]patchState)
			states[pkg] = byDevice
		}
		return byDevice
	}
	type severityTally struct {
		open, overdue, fixed, removed, insufficient int64
		durations                                   []time.Duration
	}
	tallies := map[string]*severityTally{}
	for _, severity := range patchcompliance.Severities {
		tallies[severity] = &severityTally{}
	}
	var overdue []overdueFinding
	err := patchcompliance.VisitOpenFindingsAt(ctx, tx, generatedAt, func(finding patchcompliance.OpenFinding) error {
		byDevice := forPackage(finding.Package)
		current := byDevice[finding.DeviceID]
		stale := finding.Stale(generatedAt, stoppedAfter)
		current.firstDetectionIncomplete = current.firstDetectionIncomplete || !finding.FirstDetectionKnown
		if stale || !finding.FirstDetectionKnown {
			current.promote(patchInsufficient)
		} else {
			current.promote(patchAffected)
		}
		current.severities |= severityBit(finding.Severity)
		tally := tallies[finding.Severity]
		tally.open++
		// A retained assessment alone is not a deadline clock, and accepted
		// risk stays an open finding but is never overdue.
		if !finding.DetectedAt.IsZero() && !finding.RiskAccepted {
			deadlineAt, hasDeadline := patchcompliance.DeadlineAt(deadlines, finding.Severity, finding.DetectedAt)
			if hasDeadline && !generatedAt.Before(deadlineAt) {
				current.overdue = true
				tally.overdue++
				late := overdueFinding{OpenFinding: finding, stale: stale}
				if finding.FirstDetectionKnown {
					late.deadline = deadlineAt.UTC().Format(time.RFC3339Nano)
					late.daysOverdue = int64(generatedAt.Sub(deadlineAt) / (24 * time.Hour))
				}
				overdue = append(overdue, late)
			}
		}
		byDevice[finding.DeviceID] = current
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	err = patchcompliance.VisitResolvedFindings(ctx, tx, window.Start, window.End, func(finding patchcompliance.ResolvedFinding) error {
		byDevice := forPackage(finding.Package)
		current := byDevice[finding.DeviceID]
		tally := tallies[finding.Severity]
		switch finding.Outcome {
		case patchcompliance.OutcomeFixed:
			current.promote(patchFixed)
			tally.fixed++
			tally.durations = append(tally.durations, finding.TimeToPatch())
		case patchcompliance.OutcomeRemoved:
			current.promote(patchRemoved)
			tally.removed++
		default:
			current.promote(patchInsufficient)
			tally.insufficient++
		}
		byDevice[finding.DeviceID] = current
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	installed, availability, err := patchInventory(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	outdatedDevices, err := patchOutdatedDevices(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	groups, err := patchGroups(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	coverage, err := patchCoverage(ctx, tx, generatedAt, stoppedAfter)
	if err != nil {
		return nil, nil, err
	}

	packages := map[patchcompliance.Package]*populationCounts{}
	packageDevices := map[patchcompliance.Package]int64{}
	packageFor := func(pkg patchcompliance.Package) *populationCounts {
		if packages[pkg] == nil {
			packages[pkg] = &populationCounts{}
		}
		return packages[pkg]
	}
	for _, item := range installed {
		pkg := patchcompliance.Package{Kind: item.kind, Tap: item.tap, Token: item.token}
		packageDevices[pkg] = item.devices
		packageFor(pkg).outdated = item.outdated
	}
	devices := map[uuid.UUID]devicePopulations{}
	for _, device := range outdatedDevices {
		devices[device] = devicePopulations{outdated: true}
	}
	for pkg, byDevice := range states {
		counts := packageFor(pkg)
		for device, current := range byDevice {
			populations := current.populations()
			counts.add(populations)
			devices[device] = devices[device].merge(populations)
		}
	}
	fleet := &populationCounts{}
	for _, populations := range devices {
		fleet.add(populations)
	}

	rows := []Row{row("coverage",
		"detectionClock", detectionClock, "availabilityClock", availabilityClock,
		"advisoryRefreshCompletedAt", optionalTime(coverage.refreshCompletedAt),
		"advisoryProviderState", optionalString(coverage.providerState),
		"devices", coverage.devices, "devicesStoppedReporting", coverage.stale,
		"stoppedReportingAfterSeconds", int64(stoppedAfter/time.Second))}

	var all severityTally
	severityRows := make([]Row, 0, len(patchcompliance.Severities))
	for _, severity := range patchcompliance.Severities {
		tally := tallies[severity]
		var deadline any
		if days, ok := deadlines.Days(severity); ok {
			deadline = days
		}
		severityRows = append(severityRows, row("severity", append([]any{"severity", severity, "deadlineDays", deadline,
			"openFindings", tally.open, "overdueFindings", tally.overdue, "fixedFindings", tally.fixed,
			"removedFindings", tally.removed, "insufficientEvidenceFindings", tally.insufficient}, timeToPatchFields(tally.durations)...)...))
		all.durations = append(all.durations, tally.durations...)
		all.open, all.overdue, all.fixed, all.removed, all.insufficient = all.open+tally.open, all.overdue+tally.overdue, all.fixed+tally.fixed, all.removed+tally.removed, all.insufficient+tally.insufficient
	}
	rows = append(rows, row("fleet", append(append([]any{"devices", coverage.devices,
		"openFindings", all.open, "overdueFindings", all.overdue, "fixedFindings", all.fixed,
		"removedFindings", all.removed, "insufficientEvidenceFindings", all.insufficient}, timeToPatchFields(all.durations)...), fleet.fields()...)...))
	rows = append(rows, severityRows...)

	for _, group := range groups {
		counts := &populationCounts{}
		for _, device := range group.members {
			counts.add(devices[device])
		}
		rows = append(rows, row("group", append([]any{"groupID", group.id.String(), "groupName", group.name, "devices", int64(len(group.members))}, counts.fields()...)...))
	}

	keys := make([]patchcompliance.Package, 0, len(packages))
	for pkg, counts := range packages {
		if counts.outdated > 0 || counts.affected > 0 || counts.fixed > 0 || counts.removed > 0 || counts.insufficient > 0 {
			keys = append(keys, pkg)
		}
	}
	slices.SortFunc(keys, func(left, right patchcompliance.Package) int {
		return cmp.Or(strings.Compare(left.Kind, right.Kind), strings.Compare(left.Identity(), right.Identity()))
	})
	for _, pkg := range keys {
		available := availability[pkg]
		var newerVersions any = []string{}
		var firstObserved, daysSince any
		if available.firstObservedAt != nil {
			firstObserved = available.firstObservedAt.UTC().Format(time.RFC3339Nano)
			daysSince = int64(generatedAt.Sub(*available.firstObservedAt) / (24 * time.Hour))
		}
		if len(available.versions) > 0 {
			newerVersions = available.versions
		}
		rows = append(rows, row("package", append([]any{"packageKind", pkg.Kind, "package", pkg.Identity(),
			"devices", packageDevices[pkg], "newerVersions", newerVersions,
			"newerVersionFirstObservedAt", firstObserved, "daysSinceNewerVersion", daysSince,
			"availabilityClock", availabilityClock}, packages[pkg].fields()...)...))
	}
	slices.SortFunc(overdue, compareOverdue)
	return rows, overdue, nil
}

// patchPopulation is the state of one package on one Mac, from the strongest
// evidence down: an open finding (affected, or insufficient evidence when
// reporting stopped or the first detection is unknown), then a resolution
// without a fix, then a fix, then a removal.
type patchPopulation uint8

const (
	patchRemoved patchPopulation = iota + 1
	patchFixed
	patchInsufficient
	patchAffected
)

type patchState struct {
	population               patchPopulation
	severities               uint8
	overdue                  bool
	firstDetectionIncomplete bool
}

func (current *patchState) promote(population patchPopulation) {
	current.population = max(current.population, population)
}

func severityBit(severity string) uint8 {
	return 1 << slices.Index(patchcompliance.Severities, severity)
}

func (current patchState) populations() devicePopulations {
	return devicePopulations{
		affected: current.population == patchAffected, fixed: current.population == patchFixed, removed: current.population == patchRemoved,
		// A known finding can make this package affected without proving
		// the first detection of another open finding on the same Mac.
		insufficient: current.population == patchInsufficient || current.firstDetectionIncomplete,
		overdue:      current.overdue, severities: current.severities,
	}
}

// devicePopulations is every population one Mac belongs to.
type devicePopulations struct {
	affected, outdated, fixed, removed, insufficient, overdue bool
	severities                                                uint8
}

func (left devicePopulations) merge(right devicePopulations) devicePopulations {
	return devicePopulations{
		affected: left.affected || right.affected, outdated: left.outdated || right.outdated, fixed: left.fixed || right.fixed,
		removed: left.removed || right.removed, insufficient: left.insufficient || right.insufficient, overdue: left.overdue || right.overdue,
		severities: left.severities | right.severities,
	}
}

// populationCounts counts Macs. Add each Mac once.
type populationCounts struct {
	affected, outdated, fixed, removed, insufficient, overdue int64
	critical, high, medium, low, unrated                      int64
}

func (counts *populationCounts) add(device devicePopulations) {
	for _, item := range []struct {
		member bool
		count  *int64
	}{
		{device.affected, &counts.affected}, {device.outdated, &counts.outdated}, {device.fixed, &counts.fixed},
		{device.removed, &counts.removed}, {device.insufficient, &counts.insufficient}, {device.overdue, &counts.overdue},
		{device.severities&severityBit(patchcompliance.SeverityCritical) != 0, &counts.critical},
		{device.severities&severityBit(patchcompliance.SeverityHigh) != 0, &counts.high},
		{device.severities&severityBit(patchcompliance.SeverityMedium) != 0, &counts.medium},
		{device.severities&severityBit(patchcompliance.SeverityLow) != 0, &counts.low},
		{device.severities&severityBit(patchcompliance.SeverityUnrated) != 0, &counts.unrated},
	} {
		if item.member {
			*item.count++
		}
	}
}

func (counts *populationCounts) fields() []any {
	return []any{
		"affectedDevices", counts.affected, "outdatedDevices", counts.outdated,
		"fixedDevices", counts.fixed, "removedDevices", counts.removed,
		"insufficientEvidenceDevices", counts.insufficient, "overdueDevices", counts.overdue,
		"criticalDevices", counts.critical, "highDevices", counts.high, "mediumDevices", counts.medium,
		"lowDevices", counts.low, "unratedDevices", counts.unrated,
	}
}

// overdueFinding has an empty deadline when the first detection is unknown:
// the retained time proves the finding is overdue by now, but cannot prove its
// actual first detection or exact deadline.
type overdueFinding struct {
	patchcompliance.OpenFinding
	stale       bool
	deadline    string
	daysOverdue int64
}

// Field order matches encoding/json's sorted map keys. The JSON page can
// stream these directly without building and sorting a map per finding.
type overdueRow struct {
	AdvisoryID        string   `json:"advisoryID"`
	DaysOverdue       any      `json:"daysOverdue"`
	DeadlineAt        any      `json:"deadlineAt"`
	DeviceID          string   `json:"deviceID"`
	DeviceName        string   `json:"deviceName"`
	Evidence          string   `json:"evidence"`
	FirstDetectedAt   any      `json:"firstDetectedAt"`
	InstalledVersions []string `json:"installedVersions"`
	Kind              string   `json:"kind"`
	Package           string   `json:"package"`
	PackageKind       string   `json:"packageKind"`
	Severity          string   `json:"severity"`
}

func (finding overdueFinding) detail() overdueRow {
	var firstDetectedAt, deadlineAt, daysOverdue any
	evidence := "reporting"
	switch {
	case finding.FirstDetectionKnown:
		firstDetectedAt, deadlineAt, daysOverdue = finding.DetectedAt.Format(time.RFC3339Nano), finding.deadline, finding.daysOverdue
		if finding.stale {
			evidence = "stopped-reporting"
		}
	case finding.stale:
		evidence = "stopped-reporting-first-detection-unknown"
	default:
		evidence = "first-detection-unknown"
	}
	return overdueRow{AdvisoryID: finding.AdvisoryID, DaysOverdue: daysOverdue, DeadlineAt: deadlineAt,
		DeviceID: finding.DeviceID.String(), DeviceName: finding.DeviceName, Evidence: evidence,
		FirstDetectedAt: firstDetectedAt, InstalledVersions: finding.InstalledVersions, Kind: "overdue-finding",
		Package: finding.Package.Identity(), PackageKind: finding.Package.Kind, Severity: finding.Severity}
}

func (finding overdueFinding) row() Row {
	item := finding.detail()
	return row(item.Kind, "deviceID", item.DeviceID, "deviceName", item.DeviceName,
		"packageKind", item.PackageKind, "package", item.Package,
		"advisoryID", item.AdvisoryID, "severity", item.Severity, "installedVersions", item.InstalledVersions,
		"firstDetectedAt", item.FirstDetectedAt, "deadlineAt", item.DeadlineAt, "daysOverdue", item.DaysOverdue, "evidence", item.Evidence)
}

// compareOverdue orders exact deadlines before unknown ones, earliest first.
func compareOverdue(left, right overdueFinding) int {
	if left.FirstDetectionKnown != right.FirstDetectionKnown {
		if left.FirstDetectionKnown {
			return -1
		}
		return 1
	}
	if order := cmp.Or(strings.Compare(left.deadline, right.deadline), strings.Compare(left.DeviceName, right.DeviceName), bytes.Compare(left.DeviceID[:], right.DeviceID[:])); order != 0 {
		return order
	}
	return cmp.Or(strings.Compare(left.Package.Identity(), right.Package.Identity()),
		strings.Compare(left.Package.Kind, right.Package.Kind), strings.Compare(left.AdvisoryID, right.AdvisoryID))
}

// timeToPatchFields reports the denominator beside its nearest-rank median
// and 90th percentile; an empty denominator has neither.
func timeToPatchFields(durations []time.Duration) []any {
	var median, p90 any
	if value, ok := patchcompliance.Percentile(durations, 50); ok {
		median = int64(value / time.Second)
	}
	if value, ok := patchcompliance.Percentile(durations, 90); ok {
		p90 = int64(value / time.Second)
	}
	return []any{"timeToPatchDenominator", int64(len(durations)), "medianTimeToPatchSeconds", median, "p90TimeToPatchSeconds", p90}
}

func optionalTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func optionalString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// patchOutdatedDevices lists the active Macs with any outdated package.
func patchOutdatedDevices(ctx context.Context, tx pgx.Tx) ([]uuid.UUID, error) {
	result, err := tx.Query(ctx, `
SELECT outdated.device_id
FROM patch_outdated_devices outdated
JOIN managed_endpoints endpoint ON endpoint.id = outdated.device_id
WHERE endpoint.status = 'active' AND outdated.packages > 0`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(result, pgx.RowTo[uuid.UUID])
}

type patchAvailable struct {
	versions        []string
	firstObservedAt *time.Time
}

// The inventory writer counts every installation, including retired Macs.
// Subtract the inactive ones in this snapshot so retirement takes immediate
// effect without losing a retired Mac's first sighting of an offered version.
func patchInventory(ctx context.Context, tx pgx.Tx) ([]installedPackage, map[patchcompliance.Package]patchAvailable, error) {
	result, err := tx.Query(ctx, `
WITH inactive AS (
 SELECT p.kind,p.tap_key,p.token,coalesce(p.facts->>'currentVersion','') AS version,
        count(*) AS devices,count(*) FILTER (WHERE (p.facts->>'outdated')::boolean) AS outdated
 FROM managed_endpoints endpoint
 JOIN device_homebrew_inventory_current_packages p ON p.device_id=endpoint.id
 WHERE endpoint.status<>'active'
 GROUP BY 1,2,3,4
), active AS (
 SELECT kind,tap_key,token,version,v.devices-coalesce(i.devices,0) AS devices,
        v.outdated-coalesce(i.outdated,0) AS outdated,v.observed_at
 FROM patch_package_versions v LEFT JOIN inactive i USING(kind,tap_key,token,version)
)
SELECT kind, tap_key, token, sum(devices)::bigint, sum(outdated)::bigint,
       array_agg(version ORDER BY version) FILTER (WHERE outdated > 0 AND version <> ''),
       min(observed_at) FILTER (WHERE outdated > 0 AND version <> '')
FROM active
WHERE devices > 0
GROUP BY kind, tap_key, token`)
	if err != nil {
		return nil, nil, err
	}
	defer result.Close()
	var installed []installedPackage
	available := map[patchcompliance.Package]patchAvailable{}
	for result.Next() {
		var pkg installedPackage
		var offer patchAvailable
		if err := result.Scan(&pkg.kind, &pkg.tap, &pkg.token, &pkg.devices, &pkg.outdated, &offer.versions, &offer.firstObservedAt); err != nil {
			return nil, nil, err
		}
		installed = append(installed, pkg)
		if offer.firstObservedAt != nil {
			at := offer.firstObservedAt.UTC()
			offer.firstObservedAt = &at
			available[patchcompliance.Package{Kind: pkg.kind, Tap: pkg.tap, Token: pkg.token}] = offer
		}
	}
	return installed, available, result.Err()
}

type patchGroup struct {
	id      uuid.UUID
	name    string
	members []uuid.UUID
}

func patchGroups(ctx context.Context, tx pgx.Tx) ([]patchGroup, error) {
	result, err := tx.Query(ctx, `
SELECT device_group.id, device_group.name, COALESCE(array_agg(membership.endpoint_id) FILTER (WHERE membership.endpoint_id IS NOT NULL), ARRAY[]::uuid[])
FROM device_groups device_group
LEFT JOIN (device_group_membership_spans membership JOIN managed_endpoints endpoint ON endpoint.id = membership.endpoint_id AND endpoint.status = 'active')
	ON membership.group_id = device_group.id AND membership.added_revision <= device_group.current_revision AND device_group.current_revision < membership.removed_revision
GROUP BY device_group.id, device_group.name`)
	if err != nil {
		return nil, err
	}
	defer result.Close()
	var values []patchGroup
	for result.Next() {
		var group patchGroup
		var members pgtype.FlatArray[pgtype.UUID]
		if err := result.Scan(&group.id, &group.name, &members); err != nil {
			return nil, err
		}
		group.members = make([]uuid.UUID, len(members))
		for i, member := range members {
			group.members[i] = member.Bytes
		}
		values = append(values, group)
	}
	slices.SortFunc(values, func(left, right patchGroup) int {
		return cmp.Or(strings.Compare(strings.ToLower(left.name), strings.ToLower(right.name)), bytes.Compare(left.id[:], right.id[:]))
	})
	return values, result.Err()
}

type patchCoverageState struct {
	devices, stale     int64
	refreshCompletedAt *time.Time
	providerState      string
}

// patchCoverage states what the evidence covers: the latest advisory refresh
// and how many active Macs stopped reporting inventory.
func patchCoverage(ctx context.Context, tx pgx.Tx, generatedAt time.Time, stoppedAfter time.Duration) (patchCoverageState, error) {
	var coverage patchCoverageState
	// PostgreSQL stores microseconds. Round the inclusive lower bound up so
	// an observation even one nanosecond too old still counts as stale.
	cutoff := generatedAt.Add(-stoppedAfter).UTC()
	if cutoff.Nanosecond()%1000 != 0 {
		cutoff = cutoff.Truncate(time.Microsecond).Add(time.Microsecond)
	}
	err := tx.QueryRow(ctx, `
SELECT count(*), count(*) FILTER (WHERE recent.device_id IS NULL)
FROM managed_endpoints endpoint
LEFT JOIN (
    SELECT DISTINCT device_id FROM homebrew_inventory_observations
    WHERE last_seen_accepted_at >= $1
) recent ON recent.device_id = endpoint.id
WHERE endpoint.status = 'active'`, cutoff).Scan(&coverage.devices, &coverage.stale)
	if err != nil {
		return coverage, err
	}
	var completed time.Time
	var state string
	err = tx.QueryRow(ctx, `SELECT completed_at, provider_state FROM advisory_refreshes ORDER BY completed_at DESC, id DESC LIMIT 1`).Scan(&completed, &state)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return coverage, err
	default:
		completed = completed.UTC()
		coverage.refreshCompletedAt, coverage.providerState = &completed, state
	}
	return coverage, nil
}
