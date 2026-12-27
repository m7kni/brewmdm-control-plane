package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	ErrForbidden   = errors.New("conformance authority is unavailable")
	ErrUnavailable = errors.New("conformance service is unavailable")
)

type InstalledFinding struct {
	DeviceID            string         `json:"deviceId"`
	Kind                string         `json:"kind"`
	Identity            string         `json:"identity"`
	Tap                 *string        `json:"tap"`
	LicenceExpression   *string        `json:"licenceExpression"`
	Finding             string         `json:"finding"`
	Outcome             LicenceOutcome `json:"outcome"`
	ObservationID       string         `json:"observationId"`
	CollectedAt         time.Time      `json:"collectedAt"`
	ChangeObservationID string         `json:"changeObservationId"`
}

type Page struct {
	Items             []InstalledFinding `json:"items"`
	CandidateEvidence []CandidateReport  `json:"candidateEvidence"`
	// AssessedDeviceIDs lists every endpoint with a current Homebrew inventory.
	// An endpoint missing from it has never been evaluated, so having no
	// finding does not mean it passes.
	AssessedDeviceIDs []string `json:"assessedDeviceIds"`
	Truncated         bool     `json:"truncated"`
}

type CandidateReport struct {
	DeviceID        string          `json:"deviceId"`
	ObservationID   string          `json:"observationId"`
	CollectedAt     time.Time       `json:"collectedAt"`
	Candidate       PackageKey      `json:"candidate"`
	ClosureComplete bool            `json:"closureComplete"`
	Result          CandidateResult `json:"result"`
}

type Service struct {
	pool      *pgxpool.Pool
	pageItems uint64
}

func NewService(pool *pgxpool.Pool, pageItems uint64) *Service {
	return &Service{pool: pool, pageItems: pageItems}
}

type conformanceScope struct {
	userID     uuid.UUID
	qualified  []uuid.UUID
	restricted bool
}

func (scope conformanceScope) cte(personParam, idsParam string) string {
	return `WITH access_scope AS MATERIALIZED (
	SELECT fleet, group_id FROM public.access_rows(` + personParam + `::uuid, ` + idsParam + `::uuid[], false, NULL::uuid[])
) `
}

func (scope conformanceScope) endpointPredicate(endpointExpr string) string {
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

func (service *Service) List(ctx context.Context, session auth.Session) (Page, error) {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil {
		return Page{}, ErrForbidden
	}
	result := Page{Items: []InstalledFinding{}, CandidateEvidence: []CandidateReport{}, AssessedDeviceIDs: []string{}}
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionConformanceList)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrForbidden
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.ConformanceRead, auth.LockNone)
		if err != nil {
			return ErrForbidden
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("conformance.list", authz.ConformanceRead))
		if err != nil {
			return ErrForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return ErrUnavailable
		}
		scope := conformanceScope{userID: actor.Principal.UserID, qualified: qualified, restricted: restricted}
		terms, err := activeTerms(ctx, tx)
		if err != nil {
			return err
		}
		// Only named identities need change evidence for a package-only
		// policy. Licence and tap checks can apply to any installation.
		identities := make([]string, 0, len(terms.packages))
		for key := range terms.packages {
			identities = append(identities, key.Identity)
		}
		checkAll := len(terms.licences) > 0 || len(terms.taps) > 0
		scopeCTE := ""
		scopeFilter := ""
		args := []any{checkAll, identities}
		if scope.restricted {
			scopeCTE = scope.cte("$3", "$4")
			scopeFilter = ` AND ` + scope.endpointPredicate("package.device_id")
			args = append(args, scope.userID, scope.qualified)
		}
		rows, err := tx.Query(ctx, scopeCTE+`
			SELECT package.device_id::text, package.kind,
			       CASE WHEN package.tap_key='' THEN package.token ELSE package.tap_key || '/' || package.token END,
			       NULLIF(package.tap_key,''), package.license, package.observation_id::text,
			       observation.collected_at, change.after_observation_id::text
			FROM device_homebrew_inventory_current_packages AS package
			JOIN homebrew_inventory_observations AS observation
			  ON observation.device_id=package.device_id AND observation.observation_id=package.observation_id
			JOIN LATERAL (
			  SELECT history.after_observation_id
			  FROM device_homebrew_inventory_package_changes AS history
			  JOIN homebrew_inventory_observations AS history_observation
			    ON history_observation.device_id=history.device_id
			   AND history_observation.observation_id=history.after_observation_id
			  WHERE history.device_id=package.device_id AND history.kind=package.kind
			    AND history.tap_key=package.tap_key AND history.token=package.token
			    AND history.change_kind IN ('added','changed')
			  ORDER BY history_observation.collected_at DESC,history.after_observation_id DESC LIMIT 1
			) AS change ON true
			WHERE ($1::boolean OR
			      CASE WHEN package.tap_key='' THEN package.token ELSE package.tap_key || '/' || package.token END = ANY($2::text[]))`+scopeFilter+`
			ORDER BY package.device_id, package.kind, package.tap_key, package.token`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var base InstalledFinding
			if err := rows.Scan(&base.DeviceID, &base.Kind, &base.Identity, &base.Tap, &base.LicenceExpression, &base.ObservationID, &base.CollectedAt, &base.ChangeObservationID); err != nil {
				return err
			}
			base.CollectedAt = base.CollectedAt.UTC()
			key := PackageKey{Kind: base.Kind, Identity: base.Identity}
			if _, denied := terms.packages[key]; denied {
				item := base
				item.Finding, item.Outcome = "forbidden-package", LicenceForbidden
				result.Items = append(result.Items, item)
			}
			if len(terms.licences) > 0 && base.LicenceExpression == nil {
				item := base
				item.Finding, item.Outcome = "licence-coverage-gap", LicenceUnknown
				result.Items = append(result.Items, item)
			} else if len(terms.licences) > 0 && base.LicenceExpression != nil {
				outcome := EvaluateSPDX(*base.LicenceExpression, terms.licences)
				if outcome != LicencePermitted {
					item := base
					item.Outcome = outcome
					if outcome == LicenceForbidden {
						item.Finding = "forbidden-licence"
					} else {
						item.Finding = "licence-coverage-gap"
					}
					result.Items = append(result.Items, item)
				}
			}
			if len(terms.taps) > 0 && (base.Tap == nil || !terms.taps[*base.Tap]) {
				item := base
				item.Finding, item.Outcome = "tap-not-allowed", LicenceForbidden
				result.Items = append(result.Items, item)
			}
			if uint64(len(result.Items)) > service.pageItems {
				result.Items = result.Items[:service.pageItems]
				result.Truncated = true
				break
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if result.AssessedDeviceIDs, err = assessedDevices(ctx, tx, scope); err != nil {
			return err
		}
		var candidateTruncated bool
		result.CandidateEvidence, candidateTruncated, err = candidateEvidenceReports(ctx, tx, terms, service.pageItems, scope)
		result.Truncated = result.Truncated || candidateTruncated
		return err
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			return Page{}, ErrForbidden
		}
		return Page{}, ErrUnavailable
	}
	return result, nil
}

// assessedDevices lists the endpoints whose current Homebrew inventory the
// findings were evaluated against.
func assessedDevices(ctx context.Context, tx pgx.Tx, scope conformanceScope) ([]string, error) {
	query := `SELECT device_id::text FROM device_homebrew_inventory_heads`
	var args []any
	if scope.restricted {
		query = scope.cte("$1", "$2") + query + ` WHERE ` + scope.endpointPredicate("device_id")
		args = []any{scope.userID, scope.qualified}
	}
	rows, err := tx.Query(ctx, query+` ORDER BY device_id`, args...)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	if ids == nil {
		ids = []string{}
	}
	return ids, nil
}

func candidateEvidenceReports(ctx context.Context, tx pgx.Tx, terms policyTerms, limit uint64, scope conformanceScope) ([]CandidateReport, bool, error) {
	query := `SELECT device_id,observation_id,collected_at,candidate_kind,candidate_identity,closure_complete
		FROM install_candidate_licence_evidence`
	args := []any{int64(limit + 1)} // #nosec G115 -- List rejects values at MaxInt64.
	if scope.restricted {
		query = scope.cte("$2", "$3") + query + ` WHERE ` + scope.endpointPredicate("device_id")
		args = append(args, scope.userID, scope.qualified)
	}
	rows, err := tx.Query(ctx, query+` ORDER BY collected_at DESC,device_id,observation_id LIMIT $1`, args...)
	if err != nil {
		return nil, false, err
	}
	reports := []CandidateReport{}
	var devices, observations []uuid.UUID
	truncated := false
	for rows.Next() {
		if uint64(len(reports)) == limit {
			truncated = true
			break
		}
		var device, observation uuid.UUID
		var report CandidateReport
		if err := rows.Scan(&device, &observation, &report.CollectedAt, &report.Candidate.Kind, &report.Candidate.Identity, &report.ClosureComplete); err != nil {
			rows.Close()
			return nil, false, err
		}
		report.DeviceID, report.ObservationID = device.String(), observation.String()
		report.CollectedAt = report.CollectedAt.UTC()
		reports = append(reports, report)
		devices = append(devices, device)
		observations = append(observations, observation)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(reports) == 0 {
		return reports, truncated, nil
	}

	// Pair the keys from the returned page only. The extra header signals
	// truncation but its packages must not participate in the evaluation.
	entries, err := tx.Query(ctx, `SELECT requested.ordinality,package_kind,package_identity,direct,closure_depth,licence_expression
		FROM unnest($1::uuid[], $2::uuid[]) WITH ORDINALITY AS requested(device_id,observation_id,ordinality)
		JOIN install_candidate_licence_evidence_packages USING (device_id,observation_id)
		ORDER BY requested.ordinality,direct DESC,closure_depth,package_kind,package_identity`, devices, observations)
	if err != nil {
		return nil, false, err
	}
	defer entries.Close()
	var packages []CandidatePackageEvidence
	var current int64
	finish := func() {
		report := &reports[current]
		report.Result = EvaluateCandidate(packages, report.ClosureComplete, terms.licences, terms.packages)
		packages = packages[:0]
		current++
	}
	for entries.Next() {
		var ordinal int64
		var entry CandidatePackageEvidence
		if err := entries.Scan(&ordinal, &entry.Kind, &entry.Identity, &entry.Direct, &entry.ClosureDepth, &entry.LicenceExpression); err != nil {
			return nil, false, err
		}
		for current < ordinal-1 {
			finish()
		}
		packages = append(packages, entry)
	}
	if err := entries.Err(); err != nil {
		return nil, false, err
	}
	// Reports with no package rows still have a result, including any
	// incomplete-closure finding.
	for current < int64(len(reports)) {
		finish()
	}
	return reports, truncated, nil
}

type policyTerms struct {
	licences map[string]struct{}
	packages map[PackageKey]struct{}
	taps     map[string]bool
}

func activeTerms(ctx context.Context, tx pgx.Tx) (policyTerms, error) {
	result := policyTerms{licences: map[string]struct{}{}, packages: map[PackageKey]struct{}{}, taps: map[string]bool{}}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT canonical_payload FROM policy_baselines ORDER BY revision DESC LIMIT 1`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return policyTerms{}, err
	}
	var payload protocol.EffectivePolicyPayloadV2
	if json.Unmarshal(raw, &payload) != nil {
		return policyTerms{}, ErrUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil || !bytes.Equal(canonical, raw) {
		return policyTerms{}, ErrUnavailable
	}
	payload, _ = policyname.Stored(payload)
	if payload.ForbiddenLicences != nil {
		for _, value := range *payload.ForbiddenLicences {
			result.licences[value] = struct{}{}
		}
	}
	if payload.ForbiddenPackages != nil {
		for _, value := range *payload.ForbiddenPackages {
			result.packages[PackageKey{Kind: string(value.Kind), Identity: value.Identity}] = struct{}{}
		}
	}
	if payload.AllowedTaps != nil {
		for _, value := range *payload.AllowedTaps {
			result.taps[value] = true
		}
	}
	return result, nil
}
