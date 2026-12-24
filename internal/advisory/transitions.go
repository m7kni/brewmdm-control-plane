package advisory

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
)

const (
	transitionDetected         = "detected"
	transitionResolved         = "resolved"
	resolutionUninstalled      = "uninstalled"
	resolutionNoLongerReported = "no_longer_reported"
)

type findingTransitionKey struct {
	deviceID   uuid.UUID
	kind       string
	tap        string
	token      string
	advisoryID string
}

type installedPackageKey struct {
	deviceID uuid.UUID
	kind     string
	tap      string
	token    string
}

type plannedFindingTransition struct {
	key               findingTransitionKey
	installedVersions []string
	kind              string
	resolutionReason  string
	// severity is the graded severity a detection is recorded at; empty for
	// a resolution.
	severity string
}

func recordFindingTransitions(ctx context.Context, tx pgx.Tx, refreshID uuid.UUID, occurredAt time.Time, providerResult ProviderResult, packages []currentPackage, findings map[PackageIdentity][]Finding, emptyMacLists []uuid.UUID) error {
	if providerResult.State != ProviderAvailable {
		return nil
	}
	open, detectionSequences, err := loadOpenFindingTransitions(ctx, tx)
	if err != nil {
		return err
	}
	current, installed, severities := currentFindingTransitionState(packages, findings, open)
	planned := planFindingTransitions(providerResult.State, open, current, installed)
	completeApps := map[installedPackageKey]bool{}
	unknownPackages := map[installedPackageKey]bool{}
	explicitlyIncomplete := map[installedPackageKey]bool{}
	reportingEnrolments := make(map[uuid.UUID]bool, len(emptyMacLists))
	for _, enrolmentID := range emptyMacLists {
		reportingEnrolments[enrolmentID] = true
	}
	for _, pkg := range packages {
		key := installedPackageKey{deviceID: pkg.deviceID, kind: pkg.kind, tap: pkg.tap, token: pkg.token}
		if _, incomplete := providerResult.Incomplete[pkg.mapping.Identity]; incomplete && pkg.kind != mdmAppKind {
			unknownPackages[key] = true
		}
		if pkg.kind != mdmAppKind && explicitlyIncompleteAnswer(pkg.mapping, providerResult) {
			explicitlyIncomplete[key] = true
		}
		if pkg.kind == mdmAppKind {
			reportingEnrolments[pkg.deviceID] = true
		}
		if pkg.kind == mdmAppKind && pkg.mapping.Status == MappingMapped && providerStateForMapping(pkg.mapping, providerResult) == ProviderAvailable {
			if _, incomplete := providerResult.Incomplete[pkg.mapping.Identity]; !incomplete {
				completeApps[key] = true
			}
		}
	}
	// Missing inventory, a conflicting bundle ID, and an undecidable NVD
	// configuration do not establish that a previously found app is fixed. An
	// app absent from a current application list is uninstalled; that needs no
	// provider answer, only proof that the enrolment still reports a list.
	var gapDetections []int64
	planned = slices.DeleteFunc(planned, func(t plannedFindingTransition) bool {
		if t.kind != transitionResolved {
			return false
		}
		key := t.key
		pkg := installedPackageKey{deviceID: key.deviceID, kind: key.kind, tap: key.tap, token: key.token}
		if key.kind == mdmAppKind {
			if t.resolutionReason == resolutionUninstalled {
				return !reportingEnrolments[key.deviceID]
			}
			return !completeApps[pkg]
		}
		// An installed version the provider could not assess is not a fix.
		suppressed := unknownPackages[pkg]
		if suppressed && t.resolutionReason == resolutionNoLongerReported && explicitlyIncomplete[pkg] {
			gapDetections = append(gapDetections, detectionSequences[key])
		}
		return suppressed
	})
	if len(gapDetections) > 0 {
		// Assessments and findings are already stored in this refresh transaction.
		// A database refusal leaves no attestation for the report to use.
		if _, err := tx.Exec(ctx, `SELECT public.advisory_record_episode_gap(detection, $1) FROM unnest($2::bigint[]) AS gap(detection)`, refreshID, gapDetections); err != nil {
			return err
		}
	}
	var priorProtected bool
	if slices.ContainsFunc(planned, func(transition plannedFindingTransition) bool { return transition.kind == transitionDetected }) {
		// A pre-step refresh could have lost an open detection. Its mutable
		// finding rows may also be gone, so their absence cannot prove a new
		// episode. After one protected refresh, all open findings survive.
		if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT transition_retention_protected
			FROM advisory_refreshes WHERE provider_state = 'available' AND id <> $1
			ORDER BY completed_at DESC, id DESC LIMIT 1), true)`, refreshID).Scan(&priorProtected); err != nil {
			return err
		}
	}
	// Transition sequence is the historical tie-breaker. Preserve the
	// planner's order across chunks and inside each statement.
	for chunk := range slices.Chunk(planned, advisoryInsertChunkRows) {
		var devices []uuid.UUID
		var kinds, taps, tokens, advisories, events, reasons, versions, grades []string
		for _, transition := range chunk {
			if transition.kind == transitionDetected {
				transition.severity = severities[transition.key]
			}
			raw, err := json.Marshal(transition.installedVersions)
			if err != nil {
				return err
			}
			devices = append(devices, transition.key.deviceID)
			kinds = append(kinds, transition.key.kind)
			taps = append(taps, transition.key.tap)
			tokens = append(tokens, transition.key.token)
			advisories = append(advisories, transition.key.advisoryID)
			events = append(events, transition.kind)
			reasons = append(reasons, transition.resolutionReason)
			versions = append(versions, string(raw))
			grades = append(grades, transition.severity)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO advisory_finding_transitions
 (refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,resolution_reason,installed_versions,occurred_at,severity,first_detection_known)
 SELECT $1,device_id,kind,tap_key,token,advisory_id,event,NULLIF(reason,''),versions::jsonb,$2,NULLIF(grade,''),event='detected' AND $3
 FROM unnest($4::uuid[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[])
 WITH ORDINALITY AS changes(device_id,kind,tap_key,token,advisory_id,event,reason,versions,grade,position)
 ORDER BY position`, refreshID, occurredAt, priorProtected, devices, kinds, taps, tokens, advisories, events, reasons, versions, grades); err != nil {
			return err
		}
	}
	return nil
}

func loadOpenFindingTransitions(ctx context.Context, tx pgx.Tx) (map[findingTransitionKey][]string, map[findingTransitionKey]int64, error) {
	rows, err := tx.Query(ctx, `SELECT device_id,kind,tap_key,token,advisory_id,installed_versions,transition_sequence FROM (
		SELECT DISTINCT ON (device_id,kind,tap_key,token,advisory_id) device_id,kind,tap_key,token,advisory_id,installed_versions,transition_sequence,transition_kind
		FROM advisory_finding_transitions
		ORDER BY device_id,kind,tap_key,token,advisory_id,transition_sequence DESC
	) AS latest WHERE transition_kind='detected'`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	open := make(map[findingTransitionKey][]string)
	sequences := make(map[findingTransitionKey]int64)
	for rows.Next() {
		var key findingTransitionKey
		var raw []byte
		var sequence int64
		if err := rows.Scan(&key.deviceID, &key.kind, &key.tap, &key.token, &key.advisoryID, &raw, &sequence); err != nil {
			return nil, nil, err
		}
		var versions []string
		if err := json.Unmarshal(raw, &versions); err != nil || len(versions) == 0 {
			return nil, nil, ErrUnavailable
		}
		open[key] = versions
		sequences[key] = sequence
	}
	return open, sequences, rows.Err()
}

func currentFindingTransitionState(packages []currentPackage, findings map[PackageIdentity][]Finding, open map[findingTransitionKey][]string) (map[findingTransitionKey][]string, map[installedPackageKey][]string, map[findingTransitionKey]string) {
	current := make(map[findingTransitionKey][]string)
	// Only a previously open advisory can resolve. Avoid retaining a
	// version slice per installed package while holding publication.
	tracked := make(map[installedPackageKey]bool, len(open))
	for k := range open {
		tracked[installedPackageKey{deviceID: k.deviceID, kind: k.kind, tap: k.tap, token: k.token}] = true
	}
	installed := make(map[installedPackageKey][]string, len(tracked))
	raw := make(map[findingTransitionKey][]string)
	for _, pkg := range packages {
		packageKey := installedPackageKey{deviceID: pkg.deviceID, kind: pkg.kind, tap: pkg.tap, token: pkg.token}
		if tracked[packageKey] {
			installed[packageKey] = appendUniqueSorted(installed[packageKey], pkg.version)
		}
		for _, finding := range findings[pkg.mapping.Identity] {
			key := findingTransitionKey{deviceID: pkg.deviceID, kind: pkg.kind, tap: pkg.tap, token: pkg.token, advisoryID: finding.AdvisoryID}
			current[key] = appendUniqueSorted(current[key], pkg.version)
			raw[key] = append(raw[key], finding.Severity)
		}
	}
	severities := make(map[findingTransitionKey]string, len(raw))
	for key, values := range raw {
		severities[key] = patchcompliance.Worst(values)
	}
	return current, installed, severities
}

func planFindingTransitions(providerState ProviderState, open, current map[findingTransitionKey][]string, installed map[installedPackageKey][]string) []plannedFindingTransition {
	if providerState != ProviderAvailable {
		return nil
	}
	var planned []plannedFindingTransition
	for key, versions := range current {
		if _, exists := open[key]; !exists {
			planned = append(planned, plannedFindingTransition{key: key, installedVersions: versions, kind: transitionDetected})
		}
	}
	for key, versions := range open {
		if _, remains := current[key]; remains {
			continue
		}
		reason := resolutionUninstalled
		if currentVersions, present := installed[installedPackageKey{deviceID: key.deviceID, kind: key.kind, tap: key.tap, token: key.token}]; present {
			reason = resolutionNoLongerReported
			versions = currentVersions
		}
		planned = append(planned, plannedFindingTransition{key: key, installedVersions: versions, kind: transitionResolved, resolutionReason: reason})
	}
	sort.Slice(planned, func(left, right int) bool {
		leftKey, rightKey := planned[left].key, planned[right].key
		return leftKey.deviceID.String()+"\x00"+leftKey.kind+"\x00"+leftKey.tap+"\x00"+leftKey.token+"\x00"+leftKey.advisoryID+"\x00"+planned[left].kind < rightKey.deviceID.String()+"\x00"+rightKey.kind+"\x00"+rightKey.tap+"\x00"+rightKey.token+"\x00"+rightKey.advisoryID+"\x00"+planned[right].kind
	})
	return planned
}

func appendUniqueSorted(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	values = append(values, value)
	sort.Strings(values)
	return values
}
