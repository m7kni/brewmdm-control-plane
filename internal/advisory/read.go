package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/openfindings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrForbidden = errors.New("advisory read authority is unavailable")
)

const SeedCoveragePartial = "partial"

// Overview includes Homebrew aggregates and, for actors with fleet read
// authority, per-enrolment app assessments.
type Overview struct {
	Refresh        *Refresh                   `json:"refresh"`
	Coverage       Coverage                   `json:"coverage"`
	States         AssessmentStates           `json:"states"`
	Findings       []FindingSummary           `json:"findings"`
	Truncated      bool                       `json:"truncated"`
	Providers      []AssessmentProviderHealth `json:"providers"`
	AppAssessments *AppAssessmentPage         `json:"appAssessments,omitempty"`
}

// AssessmentProviderHealth exposes the recorded failure count only in the
// vulnerability assessment, not in the standalone platform health response.
type AssessmentProviderHealth struct {
	ProviderHealth
	ConsecutiveFailures int64 `json:"consecutiveFailures"`
	// VersionsWaiting counts the installed versions this provider has not answered
	// for yet, and VersionsStale those with an answer older than
	// ProviderStaleAfter. Neither is shown as clean.
	VersionsWaiting uint64 `json:"versionsWaiting"`
	VersionsStale   uint64 `json:"versionsStale"`
}

type Refresh struct {
	Provider      string        `json:"provider"`
	ProviderState ProviderState `json:"providerState"`
	InventoryAsOf time.Time     `json:"inventoryAsOf"`
	ProviderAsOf  time.Time     `json:"providerAsOf"`
	CompletedAt   time.Time     `json:"completedAt"`
}

type Coverage struct {
	SeedCoverage               string `json:"seedCoverage"`
	AssessedInstallations      uint64 `json:"assessedInstallations"`
	MappedInstallations        uint64 `json:"mappedInstallations"`
	UnmappedInstallations      uint64 `json:"unmappedInstallations"`
	CaskAssessedInstallations  uint64 `json:"caskAssessedInstallations"`
	CaskMappedInstallations    uint64 `json:"caskMappedInstallations"`
	CaskUnmappedInstallations  uint64 `json:"caskUnmappedInstallations"`
	CatalogueVersion           string `json:"catalogueVersion"`
	CatalogueApprovedFormulae  uint64 `json:"catalogueApprovedFormulae"`
	CataloguePendingFormulae   uint64 `json:"cataloguePendingFormulae"`
	CatalogueAmbiguousFormulae uint64 `json:"catalogueAmbiguousFormulae"`
	CatalogueRejectedFormulae  uint64 `json:"catalogueRejectedFormulae"`
	CatalogueStaleFormulae     uint64 `json:"catalogueStaleFormulae"`
}

// CatalogueCoverage is the backend-owned scope summary shown by the console.
// It counts only exact homebrew/core formula identities; cask mappings remain
// on their separate provider surface.
type CatalogueCoverage struct {
	Version           string
	ApprovedFormulae  uint64
	PendingFormulae   uint64
	AmbiguousFormulae uint64
	RejectedFormulae  uint64
	StaleFormulae     uint64
}

func CatalogueCoverageFromCatalogue(catalogue Catalogue) CatalogueCoverage {
	coverage := CatalogueCoverage{Version: catalogue.Version}
	for _, row := range catalogue.Rows {
		if row.Formula.Kind != "formula" || row.Formula.Tap != "homebrew/core" {
			continue
		}
		switch row.Disposition {
		case CatalogueDispositionApproved:
			coverage.ApprovedFormulae++
		case CatalogueDispositionPending:
			coverage.PendingFormulae++
		case CatalogueDispositionAmbiguous:
			coverage.AmbiguousFormulae++
		case CatalogueDispositionRejected:
			coverage.RejectedFormulae++
		case CatalogueDispositionStale:
			coverage.StaleFormulae++
		}
	}
	return coverage
}

// AssessmentStates intentionally has one member per persisted state. In
// particular, availability is not inferred from a zero count of findings.
type AssessmentStates struct {
	Unmapped            uint64 `json:"unmapped"`
	ProviderUnavailable uint64 `json:"providerUnavailable"`
	ZeroFindings        uint64 `json:"zeroFindings"`
	Findings            uint64 `json:"findings"`
	Disabled            uint64 `json:"disabled"`
}

type FindingSummary struct {
	Token                 string            `json:"token"`
	InstalledVersion      string            `json:"installedVersion"`
	AdvisoryID            string            `json:"advisoryId"`
	Severity              string            `json:"severity"`
	FixedVersion          *string           `json:"fixedVersion"`
	Source                string            `json:"source"`
	MappingConfidence     MappingConfidence `json:"mappingConfidence"`
	AffectedInstallations uint64            `json:"affectedInstallations"`
	EPSSScore             *float64          `json:"epssScore"`
	EPSSPercentile        *float64          `json:"epssPercentile"`
	KnownExploited        *bool             `json:"knownExploited"`
	ExploitationAsOf      *time.Time        `json:"exploitationAsOf"`
}

// PackageFindingPage is a bounded package/advisory projection for the console.
// Package totals are repeated on each advisory row so a bounded response never
// makes a partially expanded package look complete.
type PackageFindingPage struct {
	Items     []PackageFinding `json:"items"`
	Truncated bool             `json:"truncated"`
}

type PackageFinding struct {
	Kind                   string            `json:"kind"`
	Identity               string            `json:"identity"`
	AdvisoryID             string            `json:"advisoryId"`
	Severity               string            `json:"severity"`
	SeverityVaries         bool              `json:"severityVaries"`
	FixedVersion           *string           `json:"fixedVersion"`
	Source                 string            `json:"source"`
	AffectedDevices        uint64            `json:"affectedDevices"`
	AcceptedDevices        uint64            `json:"acceptedDevices"`
	PackageAdvisories      uint64            `json:"packageAdvisories"`
	PackageAffectedDevices uint64            `json:"packageAffectedDevices"`
	MappingConfidence      MappingConfidence `json:"mappingConfidence"`
	EPSSScore              *float64          `json:"epssScore"`
	EPSSPercentile         *float64          `json:"epssPercentile"`
	KnownExploited         *bool             `json:"knownExploited"`
	ExploitationAsOf       *time.Time        `json:"exploitationAsOf"`
	// AssessmentIncomplete is true when the provider gave no complete answer
	// for some installed version of the package, so more may be affected.
	AssessmentIncomplete bool `json:"assessmentIncomplete"`
}

type FindingTransitionQuery struct {
	Search string
	State  string
}

type FindingTransitionPage struct {
	Items     []FindingTransition `json:"items"`
	Truncated bool                `json:"truncated"`
}

type FindingTransition struct {
	Kind              string    `json:"kind"`
	Identity          string    `json:"identity"`
	AdvisoryID        string    `json:"advisoryId"`
	Transition        string    `json:"transition"`
	ResolutionReason  *string   `json:"resolutionReason"`
	InstalledVersions []string  `json:"installedVersions"`
	OccurredAt        time.Time `json:"occurredAt"`
	AffectedDevices   uint64    `json:"affectedDevices"`
}

// FindingTrendPoint records the number actually reported, once per device,
// package and advisory. Only a complete point has a known open total.
type FindingTrendPoint struct {
	OccurredAt   time.Time `json:"occurredAt"`
	OpenFindings uint64    `json:"openFindings"`
	Completeness string    `json:"completeness"`
}

type FindingTrend struct {
	Items []FindingTrendPoint `json:"items"`
}

type ReadService struct {
	pool      *pgxpool.Pool
	pageItems uint64
	catalogue CatalogueCoverage
}

func NewReadService(pool *pgxpool.Pool, pageItems uint64, catalogue ...CatalogueCoverage) *ReadService {
	coverage := CatalogueCoverage{}
	if len(catalogue) != 0 {
		coverage = catalogue[0]
	}
	return &ReadService{pool: pool, pageItems: pageItems, catalogue: coverage}
}

type advisoryScope struct {
	actor      auth.Actor
	userID     uuid.UUID
	qualified  []uuid.UUID
	restricted bool
}

func (scope advisoryScope) cte(personParam, idsParam string) string {
	return `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows(` + personParam + `::uuid, ` + idsParam + `::uuid[], false, NULL::uuid[])
) `
}

func (scope advisoryScope) cteClause(personParam, idsParam string) string {
	return `, access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows(` + personParam + `::uuid, ` + idsParam + `::uuid[], false, NULL::uuid[])
)`
}

func (scope advisoryScope) endpointPredicate(endpointExpr string) string {
	return `(
	EXISTS (SELECT 1 FROM access_scope WHERE fleet)
	OR EXISTS (
		SELECT 1 FROM access_scope AS sc
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE dm.endpoint_id = ` + endpointExpr + `
	)
)`
}

func (scope advisoryScope) enrolmentIDPredicate(enrolmentExpr string) string {
	return `(
	EXISTS (SELECT 1 FROM access_scope WHERE fleet)
	OR EXISTS (
		SELECT 1 FROM access_scope AS sc
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_enrolment_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE dm.enrolment_id = ` + enrolmentExpr + `
	)
	OR EXISTS (
		SELECT 1 FROM mdm_enrolments AS corr_e
		JOIN mdm_agent_device_correlations AS corr ON corr.device_channel_id = corr_e.device_channel_id
		JOIN access_scope AS sc ON NOT sc.fleet
		JOIN device_groups AS dg ON dg.id = sc.group_id
		JOIN device_group_memberships AS dm
			ON dm.group_id = dg.id AND dm.revision = dg.current_revision
		WHERE corr_e.id = ` + enrolmentExpr + ` AND corr.status = 'verified' AND dm.endpoint_id = corr.agent_device_id
	)
)`
}

func (service *ReadService) Overview(ctx context.Context, session auth.Session) (Overview, error) {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil {
		return Overview{}, ErrUnavailable
	}
	result := Overview{Coverage: Coverage{
		SeedCoverage:               SeedCoveragePartial,
		CatalogueVersion:           service.catalogue.Version,
		CatalogueApprovedFormulae:  service.catalogue.ApprovedFormulae,
		CataloguePendingFormulae:   service.catalogue.PendingFormulae,
		CatalogueAmbiguousFormulae: service.catalogue.AmbiguousFormulae,
		CatalogueRejectedFormulae:  service.catalogue.RejectedFormulae,
		CatalogueStaleFormulae:     service.catalogue.StaleFormulae,
	}, Findings: []FindingSummary{}, Providers: []AssessmentProviderHealth{}}
	err := service.authorized(ctx, session, "advisory.overview", false, func(tx pgx.Tx, scope advisoryScope) error {
		var refreshID uuid.UUID
		var refresh Refresh
		err := tx.QueryRow(ctx, `SELECT id, provider, provider_state, inventory_as_of, provider_as_of, completed_at
			FROM advisory_refreshes ORDER BY completed_at DESC, id DESC LIMIT 1`).Scan(&refreshID, &refresh.Provider, &refresh.ProviderState, &refresh.InventoryAsOf, &refresh.ProviderAsOf, &refresh.CompletedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || !validRefresh(refresh) {
			return ErrUnavailable
		}
		result.Refresh = &refresh
		health, healthErr := readProviderHealthTx(ctx, tx, time.Now())
		if healthErr != nil {
			return healthErr
		}
		result.Providers = health
		var assessed, mapped, unmapped, caskAssessed, caskMapped, caskUnmapped, unavailable, zeroFindings, findings, disabled int64
		assessmentQuery := `SELECT count(*),
			count(*) FILTER (WHERE assessment_state <> 'unmapped'),
			count(*) FILTER (WHERE assessment_state = 'unmapped'),
			count(*) FILTER (WHERE kind = 'cask'),
			count(*) FILTER (WHERE kind = 'cask' AND assessment_state <> 'unmapped'),
			count(*) FILTER (WHERE kind = 'cask' AND assessment_state = 'unmapped'),
			count(*) FILTER (WHERE assessment_state = 'provider-unavailable'),
			count(*) FILTER (WHERE assessment_state = 'zero-findings'),
			count(*) FILTER (WHERE assessment_state = 'findings'),
			count(*) FILTER (WHERE assessment_state = 'disabled')
			FROM advisory_package_assessments WHERE refresh_id = $1 AND kind IN ('formula','cask')`
		assessmentArgs := []any{refreshID}
		if scope.restricted {
			assessmentQuery = scope.cte("$2", "$3") + assessmentQuery + ` AND ` + scope.endpointPredicate("device_id")
			assessmentArgs = append(assessmentArgs, scope.userID, scope.qualified)
		}
		if err := tx.QueryRow(ctx, assessmentQuery, assessmentArgs...).Scan(
			&assessed, &mapped, &unmapped, &caskAssessed, &caskMapped, &caskUnmapped, &unavailable, &zeroFindings, &findings, &disabled,
		); err != nil || assessed < 0 || mapped < 0 || unmapped < 0 || caskAssessed < 0 || caskMapped < 0 || caskUnmapped < 0 || unavailable < 0 || zeroFindings < 0 || findings < 0 || disabled < 0 {
			return ErrUnavailable
		}
		result.Coverage.AssessedInstallations, result.Coverage.MappedInstallations, result.Coverage.UnmappedInstallations = uint64(assessed), uint64(mapped), uint64(unmapped)
		result.Coverage.CaskAssessedInstallations, result.Coverage.CaskMappedInstallations, result.Coverage.CaskUnmappedInstallations = uint64(caskAssessed), uint64(caskMapped), uint64(caskUnmapped)
		result.States = AssessmentStates{Unmapped: uint64(unmapped), ProviderUnavailable: uint64(unavailable), ZeroFindings: uint64(zeroFindings), Findings: uint64(findings), Disabled: uint64(disabled)}
		limit := int64(service.pageItems + 1) // #nosec G115 -- validated below MaxInt64 before entering the transaction.
		findingsCTE := openfindings.Evidence
		findingsWhere := ""
		findingsArgs := []any{limit}
		if scope.restricted {
			findingsCTE += scope.cteClause("$2", "$3")
			findingsWhere = ` WHERE ` + scope.endpointPredicate("finding.device_id")
			findingsArgs = append(findingsArgs, scope.userID, scope.qualified)
		}
		rows, err := tx.Query(ctx, findingsCTE+`
			SELECT finding.token, finding.installed_version, finding.advisory_id, finding.severity,
			finding.fixed_version, finding.source, finding.mapping_confidence, finding.epss_score, finding.epss_percentile,
			finding.known_exploited, finding.exploitation_as_of, count(*)
			FROM open_findings AS finding`+findingsWhere+`
			GROUP BY finding.token, finding.installed_version, finding.advisory_id, finding.severity,
			  finding.fixed_version, finding.source, finding.mapping_confidence, finding.epss_score, finding.epss_percentile,
			  finding.known_exploited, finding.exploitation_as_of
			ORDER BY finding.severity DESC, finding.advisory_id ASC, finding.token ASC, finding.installed_version ASC
			LIMIT $1`, findingsArgs...)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item FindingSummary
			var affected int64
			if err := rows.Scan(&item.Token, &item.InstalledVersion, &item.AdvisoryID, &item.Severity, &item.FixedVersion, &item.Source, &item.MappingConfidence, &item.EPSSScore, &item.EPSSPercentile, &item.KnownExploited, &item.ExploitationAsOf, &affected); err != nil || affected <= 0 || !validFinding(item) {
				return ErrUnavailable
			}
			item.AffectedInstallations = uint64(affected)
			result.Findings = append(result.Findings, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if uint64(len(result.Findings)) > service.pageItems {
			result.Truncated = true
			result.Findings = result.Findings[:service.pageItems]
		}
		rows.Close()
		appScope, canReadApps, err := resolveAppAssessmentScope(ctx, tx, session, scope)
		if err != nil {
			return ErrUnavailable
		}
		if canReadApps {
			result.AppAssessments, err = readAppAssessments(ctx, tx, refreshID, limit, appScope)
		}
		return err
	})
	if err != nil {
		return Overview{}, err
	}
	return result, nil
}

func resolveAppAssessmentScope(ctx context.Context, tx pgx.Tx, session auth.Session, parent advisoryScope) (advisoryScope, bool, error) {
	if session.ReadGrant != nil {
		return advisoryScope{}, false, nil
	}
	if session.AgentGrant != nil {
		// Optional app evidence must belong to this exact admitted use. The
		// agent branch checks expiry against the database clock itself.
		err := auth.RequireActorSecondaryRead(ctx, tx, session, time.Time{}, authz.VulnerabilitiesRead, authz.FleetRead, false)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return advisoryScope{}, false, nil
		}
		return parent, err == nil, err
	}
	qualified, err := auth.QualifyForList(ctx, tx, parent.actor, auth.OperationFor("advisory.app-assessments", authz.VulnerabilitiesRead, authz.FleetRead))
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return advisoryScope{}, false, nil
	}
	if err != nil {
		return advisoryScope{}, false, err
	}
	restricted, err := auth.AccessRestricted(ctx, tx, parent.actor, qualified)
	if err != nil {
		return advisoryScope{}, false, err
	}
	return advisoryScope{actor: parent.actor, userID: parent.userID, qualified: qualified, restricted: restricted || parent.restricted}, true, nil
}

func (service *ReadService) PackageFindings(ctx context.Context, session auth.Session) (PackageFindingPage, error) {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil {
		return PackageFindingPage{}, ErrUnavailable
	}
	result := PackageFindingPage{Items: []PackageFinding{}}
	err := service.authorized(ctx, session, "advisory.packages", false, func(tx pgx.Tx, scope advisoryScope) error {
		limit := int64(service.pageItems + 1) // #nosec G115 -- validated below MaxInt64 before entering the transaction.
		// Only group grants depend on the device. For fleet or package
		// grants, evaluate the same scope and expiry predicate once per
		// advisory. A null endpoint cannot match a group member.
		scopeCTE := ""
		findingFilter := ""
		assessmentFilter := ""
		args := []any{limit}
		if scope.restricted {
			scopeCTE = scope.cteClause("$2", "$3")
			findingFilter = ` WHERE ` + scope.endpointPredicate("finding.device_id")
			assessmentFilter = ` AND ` + scope.endpointPredicate("assessment.device_id")
			args = append(args, scope.userID, scope.qualified)
		}
		rows, err := tx.Query(ctx, openfindings.Evidence+scopeCTE+`, current_findings AS (
				SELECT finding.kind,finding.tap_key,finding.token,finding.advisory_id,finding.package_severity AS severity,
				       finding.fixed_version,finding.source,finding.mapping_confidence,finding.epss_score,
				       finding.epss_percentile,finding.known_exploited,finding.exploitation_as_of,finding.device_id,finding.incomplete,
				       CASE WHEN finding.advisory_id IN (SELECT advisory_id FROM advisory_risk_acceptances WHERE group_id IS NOT NULL)
				            THEN advisory_risk_accepted(finding.device_id, finding.kind, finding.tap_key, finding.token,
				                 finding.advisory_id, statement_timestamp()) ELSE false END AS accepted
				FROM open_findings AS finding`+findingFilter+`
			), package_totals AS (
				SELECT kind,tap_key,token,count(DISTINCT advisory_id) AS advisories,count(DISTINCT device_id) AS affected_devices,
				       bool_or(incomplete) AS incomplete
				FROM current_findings GROUP BY kind,tap_key,token
			), advisory_totals AS (
				SELECT kind,tap_key,token,advisory_id,min(severity) AS severity,count(DISTINCT severity)>1 AS severity_varies,
				       CASE WHEN count(*) FILTER (WHERE fixed_version IS NULL)=0 AND count(DISTINCT fixed_version)=1 THEN min(fixed_version) ELSE NULL::text END AS fixed_version,
				       min(source) AS source,min(mapping_confidence) AS mapping_confidence,max(epss_score) AS epss_score,
				       max(epss_percentile) AS epss_percentile,bool_or(known_exploited) AS known_exploited,
				       max(exploitation_as_of) AS exploitation_as_of,count(DISTINCT device_id) AS affected_devices,
				       CASE WHEN advisory_risk_accepted(NULL,kind,tap_key,token,advisory_id,statement_timestamp())
				            THEN count(DISTINCT device_id)
				            ELSE count(DISTINCT device_id) FILTER (WHERE accepted) END AS accepted_devices
				FROM current_findings GROUP BY kind,tap_key,token,advisory_id
			)
			SELECT advisory.kind,CASE WHEN advisory.tap_key='' THEN advisory.token ELSE advisory.tap_key || '/' || advisory.token END,
			       advisory.advisory_id,advisory.severity,advisory.severity_varies,advisory.fixed_version,advisory.source,
			       advisory.mapping_confidence,advisory.epss_score,advisory.epss_percentile,advisory.known_exploited,
			       advisory.exploitation_as_of,advisory.affected_devices,advisory.accepted_devices,package.advisories,package.affected_devices,
			       package.incomplete OR EXISTS (SELECT 1 FROM advisory_package_assessments AS assessment JOIN latest ON latest.id=assessment.refresh_id
			           WHERE assessment.kind=package.kind AND assessment.tap_key=package.tap_key AND assessment.token=package.token
			             AND assessment.assessment_state='provider-unavailable'`+assessmentFilter+`)
			FROM advisory_totals AS advisory JOIN package_totals AS package USING (kind,tap_key,token)
			ORDER BY advisory.kind,CASE WHEN advisory.tap_key='' THEN advisory.token ELSE advisory.tap_key || '/' || advisory.token END,advisory.advisory_id
			LIMIT $1`, args...)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item PackageFinding
			var affectedDevices, acceptedDevices, packageAdvisories, packageAffectedDevices int64
			if err := rows.Scan(&item.Kind, &item.Identity, &item.AdvisoryID, &item.Severity, &item.SeverityVaries, &item.FixedVersion, &item.Source, &item.MappingConfidence, &item.EPSSScore, &item.EPSSPercentile, &item.KnownExploited, &item.ExploitationAsOf, &affectedDevices, &acceptedDevices, &packageAdvisories, &packageAffectedDevices, &item.AssessmentIncomplete); err != nil ||
				acceptedDevices < 0 || acceptedDevices > affectedDevices || affectedDevices <= 0 || packageAdvisories <= 0 || packageAffectedDevices <= 0 || affectedDevices > packageAffectedDevices || !validPackageFinding(item) {
				return ErrUnavailable
			}
			item.AffectedDevices = uint64(affectedDevices)
			item.AcceptedDevices = uint64(acceptedDevices)
			item.PackageAdvisories = uint64(packageAdvisories)
			item.PackageAffectedDevices = uint64(packageAffectedDevices)
			result.Items = append(result.Items, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if uint64(len(result.Items)) > service.pageItems {
			result.Truncated = true
			result.Items = result.Items[:service.pageItems]
		}
		return nil
	})
	if err != nil {
		return PackageFindingPage{}, err
	}
	return result, nil
}

func (service *ReadService) FindingTransitions(ctx context.Context, session auth.Session, query FindingTransitionQuery) (FindingTransitionPage, error) {
	query.Search = strings.TrimSpace(query.Search)
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil ||
		(query.State != transitionDetected && query.State != transitionResolved) || !utf8.ValidString(query.Search) || utf8.RuneCountInString(query.Search) > 200 {
		return FindingTransitionPage{}, ErrUnavailable
	}
	result := FindingTransitionPage{Items: []FindingTransition{}}
	err := service.authorized(ctx, session, "advisory.changes", false, func(tx pgx.Tx, scope advisoryScope) error {
		limit := int64(service.pageItems + 1) // #nosec G115 -- validated below MaxInt64 before entering the transaction.
		scopeCTE := ""
		scopeFilter := ""
		args := []any{query.State, escapeTransitionILIKE(query.Search), limit}
		if scope.restricted {
			scopeCTE = scope.cte("$4", "$5")
			scopeFilter = ` AND ` + scope.endpointPredicate("device_id")
			args = append(args, scope.userID, scope.qualified)
		}
		rows, err := tx.Query(ctx, scopeCTE+`SELECT kind,CASE WHEN tap_key='' THEN token ELSE tap_key || '/' || token END,advisory_id,transition_kind,resolution_reason,
			installed_versions,occurred_at,count(DISTINCT device_id)
			FROM advisory_finding_transitions
			WHERE kind IN ('formula','cask') AND transition_kind=$1 AND (transition_kind <> 'detected' OR first_detection_known) AND ($2::text='' OR (CASE WHEN tap_key='' THEN token ELSE tap_key || '/' || token END) ILIKE '%' || $2 || '%' ESCAPE E'\\')`+scopeFilter+`
			GROUP BY kind,tap_key,token,advisory_id,transition_kind,resolution_reason,installed_versions,occurred_at
			ORDER BY occurred_at DESC,CASE WHEN tap_key='' THEN token ELSE tap_key || '/' || token END,advisory_id
			LIMIT $3`, args...)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item FindingTransition
			var versions []byte
			var affected int64
			if err := rows.Scan(&item.Kind, &item.Identity, &item.AdvisoryID, &item.Transition, &item.ResolutionReason, &versions, &item.OccurredAt, &affected); err != nil || affected <= 0 ||
				json.Unmarshal(versions, &item.InstalledVersions) != nil || !validFindingTransition(item) {
				return ErrUnavailable
			}
			item.AffectedDevices = uint64(affected)
			result.Items = append(result.Items, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if uint64(len(result.Items)) > service.pageItems {
			result.Truncated = true
			result.Items = result.Items[:service.pageItems]
		}
		return nil
	})
	if err != nil {
		return FindingTransitionPage{}, err
	}
	return result, nil
}

func (service *ReadService) OpenFindingTrend(ctx context.Context, session auth.Session) (FindingTrend, error) {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil {
		return FindingTrend{}, ErrUnavailable
	}
	result := FindingTrend{Items: []FindingTrendPoint{}}
	err := service.authorized(ctx, session, "advisory.trend", true, func(tx pgx.Tx, _ advisoryScope) error {
		limit := int64(service.pageItems) // #nosec G115 -- the guard above proves the value is below MaxInt64.
		rows, err := tx.Query(ctx, `WITH recent AS (
				SELECT * FROM advisory_refreshes WHERE provider_state = 'available' ORDER BY completed_at DESC, id DESC LIMIT $1
			)
			SELECT recent.completed_at,
				COALESCE(recent.agent_reported, legacy.agent_count) + COALESCE(recent.mac_reported, legacy.mac_count),
				CASE WHEN recent.agent_complete AND recent.mac_complete THEN 'complete'
				     WHEN COALESCE(recent.agent_observed, 0) + COALESCE(recent.mac_observed, 0) > 0 THEN 'partial'
				     ELSE 'missing' END
			FROM recent CROSS JOIN LATERAL (
				SELECT count(DISTINCT (device_id, kind, tap_key, token, advisory_id)) FILTER (WHERE kind <> 'mdm-app') AS agent_count,
				       count(DISTINCT (device_id, kind, tap_key, token, advisory_id)) FILTER (WHERE kind = 'mdm-app') AS mac_count
				FROM advisory_findings WHERE refresh_id = recent.id
				  AND ((kind <> 'mdm-app' AND recent.agent_reported IS NULL) OR (kind = 'mdm-app' AND recent.mac_reported IS NULL))
			) legacy
			ORDER BY recent.completed_at DESC, recent.id DESC`, limit)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var point FindingTrendPoint
			var open int64
			if err := rows.Scan(&point.OccurredAt, &open, &point.Completeness); err != nil || point.OccurredAt.IsZero() || open < 0 {
				return ErrUnavailable
			}
			point.OpenFindings = uint64(open)
			result.Items = append(result.Items, point)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return FindingTrend{}, err
	}
	// The query selects the newest window; return it in chronological order.
	slices.Reverse(result.Items)
	return result, nil
}

func (service *ReadService) authorized(ctx context.Context, session auth.Session, opKey string, requireFleet bool, operation func(pgx.Tx, advisoryScope) error) error {
	if operation == nil {
		return ErrForbidden
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrForbidden
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.VulnerabilitiesRead, auth.LockNone)
		if err != nil {
			return ErrForbidden
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor(opKey, authz.VulnerabilitiesRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		if requireFleet && restricted {
			return ErrForbidden
		}
		return operation(tx, advisoryScope{
			actor:      actor,
			userID:     actor.Principal.UserID,
			qualified:  qualified,
			restricted: restricted,
		})
	})
}

func validRefresh(value Refresh) bool {
	return (value.Provider == "osv" || value.Provider == "nvd" || value.Provider == "multi") && (value.ProviderState == ProviderAvailable || value.ProviderState == ProviderUnavailable || value.ProviderState == ProviderDisabled) &&
		!value.InventoryAsOf.IsZero() && !value.ProviderAsOf.IsZero() && !value.CompletedAt.IsZero()
}

func validFinding(value FindingSummary) bool {
	return value.Token != "" && value.InstalledVersion != "" && value.AdvisoryID != "" && (value.Source == "osv.dev" || value.Source == "nvd.nist.gov") && value.MappingConfidence == ConfidenceCurated
}

func validPackageFinding(value PackageFinding) bool {
	return (value.Kind == "formula" || value.Kind == "cask") && value.Identity != "" && value.AdvisoryID != "" && (value.Source == "osv.dev" || value.Source == "nvd.nist.gov") && value.MappingConfidence == ConfidenceCurated && (value.FixedVersion == nil || *value.FixedVersion != "")
}

func readProviderHealthTx(ctx context.Context, tx pgx.Tx, now time.Time) ([]AssessmentProviderHealth, error) {
	rows, err := tx.Query(ctx, `SELECT provider,enabled,state,last_attempt_at,last_success_at,advisories_seen,consecutive_failures,
 CASE WHEN enabled AND provider='nvd' THEN answers.waiting ELSE 0 END,CASE WHEN enabled AND provider='nvd' THEN answers.stale ELSE 0 END
 FROM advisory_provider_health CROSS JOIN (
  SELECT count(*) FILTER (WHERE answered_at IS NULL) AS waiting,count(*) FILTER (WHERE answered_at<$1) AS stale
  FROM advisory_source_answers WHERE ecosystem='CPE'
 ) answers ORDER BY provider`, now.Add(-ProviderStaleAfter))
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make([]AssessmentProviderHealth, 0, 4)
	for rows.Next() {
		var item AssessmentProviderHealth
		var enabled bool
		var state ProviderState
		var seen, waiting, stale int64
		if rows.Scan(&item.Provider, &enabled, &state, &item.LastAttemptAt, &item.LastSuccessAt, &seen, &item.ConsecutiveFailures, &waiting, &stale) != nil || seen < 0 || waiting < 0 || stale < 0 || item.ConsecutiveFailures < 0 {
			return nil, ErrUnavailable
		}
		item.AdvisoriesSeen = uint64(seen)
		item.VersionsWaiting, item.VersionsStale = uint64(waiting), uint64(stale)
		item.ProviderHealth = projectProviderHealth(item.ProviderHealth, enabled, state, item.ConsecutiveFailures, now)
		result = append(result, item)
	}
	if rows.Err() != nil || len(result) != 4 {
		return nil, ErrUnavailable
	}
	return result, nil
}

func validFindingTransition(value FindingTransition) bool {
	if (value.Kind != "formula" && value.Kind != "cask") || value.Identity == "" || value.AdvisoryID == "" || value.OccurredAt.IsZero() || len(value.InstalledVersions) == 0 {
		return false
	}
	for _, version := range value.InstalledVersions {
		if version == "" {
			return false
		}
	}
	return value.Transition == transitionDetected && value.ResolutionReason == nil ||
		value.Transition == transitionResolved && value.ResolutionReason != nil && (*value.ResolutionReason == resolutionUninstalled || *value.ResolutionReason == resolutionNoLongerReported)
}

func escapeTransitionILIKE(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `%`, `\%`)
	return strings.ReplaceAll(value, `_`, `\_`)
}
