package report

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// PostgreSQLGenerator reads only normalized/current fleet state. maxRows is
// deliberately supplied by the caller from the protocol-generated limit; a
// missing limit is an error rather than an invented product bound.
type PostgreSQLGenerator struct {
	pool    *pgxpool.Pool
	maxRows int
}

func NewPostgreSQLGenerator(pool *pgxpool.Pool, maxRows int) (*PostgreSQLGenerator, error) {
	if pool == nil || maxRows <= 0 {
		return nil, ErrInvalidInput
	}
	return &PostgreSQLGenerator{pool: pool, maxRows: maxRows}, nil
}

func validInputs(input Inputs) bool {
	if !Known(input.Type) || input.TitleID != "" && (input.Type != TitlePatch || !canonicalid.Valid(input.TitleID)) {
		return false
	}
	if input.Window.Start.IsZero() || input.Window.End.IsZero() || !input.Window.Start.Before(input.Window.End) || input.GeneratedAt.IsZero() {
		return false
	}
	return input.Window.Start.Location() == time.UTC && input.Window.End.Location() == time.UTC && input.GeneratedAt.Location() == time.UTC
}

func endpointUpdateVariants(ctx context.Context, tx pgx.Tx, scope reportScope) rowSource {
	return queryRows(func() (pgx.Rows, error) {
		if !scope.restricted {
			return tx.Query(ctx, `
SELECT id::text, name, endpoint_update_variant
FROM managed_endpoints
WHERE status = 'active' AND platform = 'macos'
ORDER BY endpoint_update_variant COLLATE "C", name COLLATE "C", id`)
		}
		return tx.Query(ctx, scope.cte("$1", "$2")+`
SELECT endpoint.id::text, endpoint.name, endpoint.endpoint_update_variant
FROM managed_endpoints endpoint
WHERE endpoint.status = 'active' AND endpoint.platform = 'macos' AND `+devicescope.EndpointPredicate("endpoint.id")+`
ORDER BY endpoint.endpoint_update_variant COLLATE "C", endpoint.name COLLATE "C", endpoint.id`, scope.userID, scope.qualified)
	}, func(result pgx.Rows) (Row, error) {
		var deviceID, deviceName, variant string
		if err := result.Scan(&deviceID, &deviceName, &variant); err != nil {
			return nil, err
		}
		if variant != "test" && variant != "production" {
			return nil, ErrGap
		}
		return row("endpoint-update-variant", "deviceID", deviceID, "deviceName", deviceName, "endpointUpdateVariant", variant), nil
	})
}

func utcWindow(value Window) Window { return Window{Start: value.Start.UTC(), End: value.End.UTC()} }

func withReadOnlyTx(ctx context.Context, pool *pgxpool.Pool, operation func(pgx.Tx) error) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return operation(tx)
}

func reportAvailability(ctx context.Context, tx pgx.Tx, input Inputs) (Availability, error) {
	var horizon time.Time
	err := tx.QueryRow(ctx, `
SELECT $1::timestamptz - (history_retention_days * interval '1 day')
FROM retention_runtime_policy
WHERE singleton`, input.GeneratedAt.UTC()).Scan(&horizon)
	if errors.Is(err, pgx.ErrNoRows) {
		return Availability{}, fmt.Errorf("%w: retention runtime policy is not configured", ErrGap)
	}
	if err != nil {
		return Availability{}, err
	}
	horizon = horizon.UTC()
	availability := Availability{Complete: !input.Window.Start.Before(horizon), RetentionHorizon: &horizon}
	if !availability.Complete {
		availability.Notice = "requested window begins before the retained-history horizon; historical aggregates may be incomplete"
	}
	return availability, nil
}

func compliancePosture(ctx context.Context, tx pgx.Tx, window Window, scope reportScope) (rowSource, error) {
	rows := make([]Row, 0)
	var compliant, nonCompliant, unknown int64
	summaryQuery := `
SELECT
  count(*) FILTER (WHERE state.status = 'compliant')::bigint,
  count(*) FILTER (WHERE state.status = 'non-compliant')::bigint,
  count(*) FILTER (WHERE state.device_id IS NULL OR state.status = 'not-evaluated')::bigint
FROM managed_endpoints endpoint
LEFT JOIN device_homebrew_compliance_state state ON state.device_id = endpoint.id
WHERE endpoint.status = 'active'`
	var summaryArgs []any
	if scope.restricted {
		summaryQuery = scope.cte("$1", "$2") + summaryQuery + ` AND ` + devicescope.EndpointPredicate("endpoint.id")
		summaryArgs = []any{scope.userID, scope.qualified}
	}
	err := tx.QueryRow(ctx, summaryQuery, summaryArgs...).Scan(&compliant, &nonCompliant, &unknown)
	if err != nil {
		return nil, err
	}
	rows = append(rows, row("summary", "compliant", compliant, "nonCompliant", nonCompliant, "unknown", unknown))

	reasonsQuery := `
SELECT breach.outcome, count(*)::bigint
FROM device_homebrew_compliance_state state
JOIN managed_endpoints endpoint ON endpoint.id = state.device_id
JOIN LATERAL (
    SELECT report.outcome
    FROM homebrew_containment_reports report
    WHERE report.device_id = state.device_id AND report.accepted_at = state.last_violation_at
      AND report.outcome IN ('containment-breach', 'containment-unknown')
    ORDER BY report.execution_id
    LIMIT 1
) breach ON true
WHERE endpoint.status = 'active' AND state.status = 'non-compliant'`
	var reasonsArgs []any
	if scope.restricted {
		reasonsQuery = scope.cte("$1", "$2") + reasonsQuery + ` AND ` + devicescope.EndpointPredicate("endpoint.id")
		reasonsArgs = []any{scope.userID, scope.qualified}
	}
	reasons, err := tx.Query(ctx, reasonsQuery+`
GROUP BY breach.outcome
ORDER BY breach.outcome COLLATE "C"`, reasonsArgs...)
	if err != nil {
		return nil, err
	}
	defer reasons.Close()
	for reasons.Next() {
		var reason string
		var count int64
		if err := reasons.Scan(&reason, &count); err != nil {
			return nil, err
		}
		rows = append(rows, row("non-compliant-reason", "reason", reason, "deviceCount", count))
	}
	if err := reasons.Err(); err != nil {
		return nil, err
	}
	rules, err := homebrewRules(ctx, tx, scope)
	if err != nil {
		return nil, err
	}
	rows = append(rows, rules...)

	trend := queryRows(func() (pgx.Rows, error) {
		if !scope.restricted {
			return tx.Query(ctx, `
SELECT accepted_at, compliance_status, count(*)::bigint
FROM homebrew_containment_reports
WHERE accepted_at >= $1 AND accepted_at < $2
GROUP BY accepted_at, compliance_status
ORDER BY accepted_at, compliance_status COLLATE "C"`, window.Start.UTC(), window.End.UTC())
		}
		return tx.Query(ctx, scope.cte("$3", "$4")+`
SELECT accepted_at, compliance_status, count(*)::bigint
FROM homebrew_containment_reports
WHERE accepted_at >= $1 AND accepted_at < $2 AND `+devicescope.EndpointPredicate("device_id")+`
GROUP BY accepted_at, compliance_status
ORDER BY accepted_at, compliance_status COLLATE "C"`, window.Start.UTC(), window.End.UTC(), scope.userID, scope.qualified)
	}, func(result pgx.Rows) (Row, error) {
		var at time.Time
		var status string
		var count int64
		if err := result.Scan(&at, &status, &count); err != nil {
			return nil, err
		}
		return row("trend", "at", at.UTC().Format(time.RFC3339Nano), "status", status, "reportCount", count), nil
	})
	return joinRows(sliceRows(rows), trend), nil
}

// homebrewRules counts the Macs in each state of each Homebrew health rule of
// the device posture verdict, evaluated in the report's own snapshot. A Mac
// whose compliance policies do not require a rule is not counted under it.
// Unknown holds every Mac with no result either way that is not stale, so a
// missing fact is never counted as a pass.
func homebrewRules(ctx context.Context, tx pgx.Tx, scope reportScope) ([]Row, error) {
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		return nil, err
	}
	var devices []posture.HomebrewResult
	if scope.restricted {
		devices, err = posture.HomebrewResultsForScope(ctx, tx, limits, scope.userID, scope.qualified)
	} else {
		devices, err = posture.HomebrewResults(ctx, tx, limits)
	}
	if err != nil {
		return nil, err
	}
	counts := map[string]map[posture.RuleState]int64{}
	for _, device := range devices {
		for _, rule := range device.Rules {
			if counts[rule.RuleID] == nil {
				counts[rule.RuleID] = map[posture.RuleState]int64{}
			}
			switch rule.State {
			case posture.RuleCompliant, posture.RuleNonCompliant, posture.RuleStale, posture.RuleExcepted, posture.RuleSwitchedOff:
				counts[rule.RuleID][rule.State]++
			default:
				counts[rule.RuleID][posture.RuleUnknown]++
			}
		}
	}
	rows := make([]Row, 0, len(posture.HomebrewRuleIDs))
	for _, id := range posture.HomebrewRuleIDs {
		state := counts[id]
		rows = append(rows, row("posture-rule", "rule", id, "compliant", state[posture.RuleCompliant], "nonCompliant", state[posture.RuleNonCompliant],
			"stale", state[posture.RuleStale], "unknown", state[posture.RuleUnknown], "excepted", state[posture.RuleExcepted], "switchedOff", state[posture.RuleSwitchedOff]))
	}
	return rows, nil
}

func softwareInventory(ctx context.Context, tx pgx.Tx, scope reportScope) (rowSource, error) {
	policy, err := currentPolicy(ctx, tx)
	if err != nil {
		return nil, err
	}
	return queryRows(func() (pgx.Rows, error) {
		query := `
SELECT package.kind, package.tap_key, package.token,
       COALESCE(package.facts->>'linkedVersion', package.facts->>'installedVersion', ''),
       count(*)::bigint
FROM device_homebrew_inventory_current_packages package
JOIN managed_endpoints endpoint ON endpoint.id = package.device_id
WHERE endpoint.status = 'active'`
		var args []any
		if scope.restricted {
			query = scope.cte("$1", "$2") + query + ` AND ` + devicescope.EndpointPredicate("endpoint.id")
			args = []any{scope.userID, scope.qualified}
		}
		return tx.Query(ctx, query+`
GROUP BY package.kind, package.tap_key, package.token,
         COALESCE(package.facts->>'linkedVersion', package.facts->>'installedVersion', '')
ORDER BY package.kind COLLATE "C", package.tap_key COLLATE "C", package.token COLLATE "C",
         COALESCE(package.facts->>'linkedVersion', package.facts->>'installedVersion', '') COLLATE "C"`, args...)
	}, func(result pgx.Rows) (Row, error) {
		var kind, tap, token, version string
		var deviceCount int64
		if err := result.Scan(&kind, &tap, &token, &version, &deviceCount); err != nil {
			return nil, err
		}
		identity := tap + "/" + token
		return row("package-version", "packageKind", kind, "package", identity, "version", version, "deviceCount", deviceCount, "permitted", permitted(policy, kind, identity)), nil
	}), nil
}

// policyViolations decides each package of the fleet once. The database then
// lists the Macs that have a refused one or miss a required one, so memory
// follows the number of different packages and not the number of installations.
func policyViolations(ctx context.Context, tx pgx.Tx, scope reportScope) (rowSource, error) {
	policy, err := currentPolicy(ctx, tx)
	if err != nil {
		return nil, err
	}
	var active int64
	activeQuery := `SELECT count(*) FROM managed_endpoints endpoint WHERE endpoint.status = 'active'`
	var activeArgs []any
	if scope.restricted {
		activeQuery = scope.cte("$1", "$2") + activeQuery + ` AND ` + devicescope.EndpointPredicate("endpoint.id")
		activeArgs = []any{scope.userID, scope.qualified}
	}
	if err := tx.QueryRow(ctx, activeQuery, activeArgs...).Scan(&active); err != nil {
		return nil, err
	}
	installed, err := installedPackages(ctx, tx, scope)
	if err != nil {
		return nil, err
	}
	present := map[requirement]int64{}
	disallowed := map[requirement]int64{}
	var refusedKinds, refusedTaps, refusedTokens []string
	for _, item := range installed {
		key := requirement{kind: item.kind, identity: item.tap + "/" + item.token}
		present[key] += item.devices
		if !permitted(policy, key.kind, key.identity) {
			disallowed[key] += item.devices
			refusedKinds, refusedTaps, refusedTokens = append(refusedKinds, item.kind), append(refusedTaps, item.tap), append(refusedTokens, item.token)
		}
	}
	absent := map[requirement]int64{}
	var requiredKinds, requiredIdentities []string
	for _, item := range append(sectionRequirements("formula", policy.Formulae), sectionRequirements("cask", policy.Casks)...) {
		requiredKinds, requiredIdentities = append(requiredKinds, item.kind), append(requiredIdentities, item.identity)
		if missing := active - present[item]; missing > 0 {
			absent[item] += missing
		}
	}
	devices := queryRows(func() (pgx.Rows, error) {
		scopeCTE := ""
		scopeFilter := ""
		args := []any{requiredKinds, requiredIdentities, refusedKinds, refusedTaps, refusedTokens}
		if scope.restricted {
			scopeCTE = scope.cte("$6", "$7")
			scopeFilter = ` AND ` + devicescope.EndpointPredicate("endpoint.id")
			args = append(args, scope.userID, scope.qualified)
		}
		// A Mac's missing packages come first, in policy order, then its
		// refused ones in byte order, which is the order Go compares in.
		return tx.Query(ctx, scopeCTE+`
SELECT violation.device_id::text, violation.present, violation.kind, violation.identity
FROM (
	SELECT endpoint.id AS device_id, false AS present, required.place, required.kind, required.identity
	FROM managed_endpoints endpoint
	CROSS JOIN unnest($1::text[], $2::text[]) WITH ORDINALITY AS required(kind, identity, place)
	WHERE endpoint.status = 'active'`+scopeFilter+` AND NOT EXISTS (
		SELECT 1 FROM device_homebrew_inventory_current_packages package
		WHERE package.device_id = endpoint.id AND package.kind = required.kind AND package.tap_key || '/' || package.token = required.identity)
	UNION ALL
	SELECT package.device_id, true, 0, package.kind, package.tap_key || '/' || package.token
	FROM unnest($3::text[], $4::text[], $5::text[]) AS refused(kind, tap_key, token)
	JOIN device_homebrew_inventory_current_packages package ON (package.kind, package.tap_key, package.token) = (refused.kind, refused.tap_key, refused.token)
	JOIN managed_endpoints endpoint ON endpoint.id = package.device_id AND endpoint.status = 'active'
	WHERE true`+scopeFilter+`
) violation
ORDER BY violation.device_id, violation.present, violation.place, violation.kind COLLATE "C", violation.identity COLLATE "C"`,
			args...)
	}, func(result pgx.Rows) (Row, error) {
		var deviceID, packageKind, identity string
		var isPresent bool
		if err := result.Scan(&deviceID, &isPresent, &packageKind, &identity); err != nil {
			return nil, err
		}
		kind := "required-absent"
		if isPresent {
			kind = "present-not-allowed"
		}
		return row(kind, "deviceID", deviceID, "packageKind", packageKind, "package", identity), nil
	})
	return joinRows(devices, sliceRows(append(violationAggregates("required-absent", absent), violationAggregates("present-not-allowed", disallowed)...))), nil
}

func violationAggregates(kind string, counts map[requirement]int64) []Row {
	keys := slices.SortedFunc(maps.Keys(counts), func(left, right requirement) int {
		return cmp.Or(strings.Compare(left.kind, right.kind), strings.Compare(left.identity, right.identity))
	})
	rows := make([]Row, 0, len(keys))
	for _, key := range keys {
		rows = append(rows, row(kind+"-aggregate", "packageKind", key.kind, "package", key.identity, "deviceCount", counts[key]))
	}
	return rows
}

type installedPackage struct {
	kind, tap, token  string
	devices, outdated int64
}

// installedPackages counts, for each package on an active Mac, the Macs that
// have it and those where it is outdated.
func installedPackages(ctx context.Context, tx pgx.Tx, scope reportScope) ([]installedPackage, error) {
	query := `
SELECT package.kind, package.tap_key, package.token, count(*)::bigint,
       count(*) FILTER (WHERE (package.facts->>'outdated')::boolean)::bigint
FROM device_homebrew_inventory_current_packages package
JOIN managed_endpoints endpoint ON endpoint.id = package.device_id
WHERE endpoint.status = 'active'`
	var args []any
	if scope.restricted {
		query = scope.cte("$1", "$2") + query + ` AND ` + devicescope.EndpointPredicate("endpoint.id")
		args = []any{scope.userID, scope.qualified}
	}
	result, err := tx.Query(ctx, query+`
GROUP BY package.kind, package.tap_key, package.token`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(result, func(item pgx.CollectableRow) (installedPackage, error) {
		var value installedPackage
		err := item.Scan(&value.kind, &value.tap, &value.token, &value.devices, &value.outdated)
		return value, err
	})
}

func operationOutcomes(ctx context.Context, tx pgx.Tx, window Window, scope reportScope) rowSource {
	return joinRows(operationOutcomeView(ctx, tx, window, packageOutcomeDimension, scope), operationOutcomeView(ctx, tx, window, targetOutcomeDimension, scope))
}

type outcomeDimension string

const (
	packageOutcomeDimension outcomeDimension = "package"
	targetOutcomeDimension  outcomeDimension = "target"
)

func operationOutcomeView(ctx context.Context, tx pgx.Tx, window Window, dimension outcomeDimension, scope reportScope) rowSource {
	scopeCTE := ""
	scopeFilter := ""
	args := []any{window.Start.UTC(), window.End.UTC()}
	if scope.restricted {
		scopeCTE = scope.cte("$3", "$4")
		scopeFilter = ` AND ` + devicescope.EndpointPredicate("target.endpoint_id")
		args = append(args, scope.userID, scope.qualified)
	}
	var statement string
	switch dimension {
	case packageOutcomeDimension:
		statement = scopeCTE + `
SELECT operation.package_kind, operation.package_identity, target.state, count(*)::bigint,
       sum(count(*)) OVER (PARTITION BY operation.package_kind, operation.package_identity)::bigint
FROM operation_targets target
JOIN operations operation ON operation.id = target.operation_id
WHERE target.terminal_at >= $1 AND target.terminal_at < $2
  AND target.state IN ('succeeded', 'failed', 'cancelled', 'expired', 'target-authority-revoked')` + scopeFilter + `
GROUP BY operation.package_kind, operation.package_identity, target.state
ORDER BY operation.package_kind COLLATE "C", operation.package_identity COLLATE "C", target.state COLLATE "C"`
	case targetOutcomeDimension:
		statement = scopeCTE + `
SELECT target.endpoint_id::text, target.state, count(*)::bigint,
       sum(count(*)) OVER (PARTITION BY target.endpoint_id)::bigint
FROM operation_targets target
WHERE target.terminal_at >= $1 AND target.terminal_at < $2
  AND target.state IN ('succeeded', 'failed', 'cancelled', 'expired', 'target-authority-revoked')` + scopeFilter + `
GROUP BY target.endpoint_id, target.state
ORDER BY target.endpoint_id, target.state COLLATE "C"`
	}
	return queryRows(func() (pgx.Rows, error) {
		return tx.Query(ctx, statement, args...)
	}, func(result pgx.Rows) (Row, error) {
		var count, total int64
		if dimension == targetOutcomeDimension {
			var target, outcome string
			if err := result.Scan(&target, &outcome, &count, &total); err != nil {
				return nil, err
			}
			return row("target-outcome", "targetID", target, "outcome", outcome, "operationCount", count, "totalOperationCount", total, "rate", float64(count)/float64(total)), nil
		}
		var kind, pkg, outcome string
		if err := result.Scan(&kind, &pkg, &outcome, &count, &total); err != nil {
			return nil, err
		}
		return row("package-outcome", "packageKind", kind, "package", pkg, "outcome", outcome, "operationCount", count, "totalOperationCount", total, "rate", float64(count)/float64(total)), nil
	})
}

func currentPolicy(ctx context.Context, tx pgx.Tx) (protocol.EffectivePolicyPayloadV2, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT canonical_payload FROM policy_baselines ORDER BY revision DESC LIMIT 1`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return protocol.EffectivePolicyPayloadV2{}, fmt.Errorf("%w: no active policy baseline exists", ErrGap)
	}
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, err
	}
	var payload protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(raw, &payload); err != nil {
		return protocol.EffectivePolicyPayloadV2{}, fmt.Errorf("%w: active policy baseline cannot be decoded", ErrGap)
	}
	if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
		return protocol.EffectivePolicyPayloadV2{}, fmt.Errorf("%w: active policy baseline is invalid", ErrGap)
	}
	payload, _ = policyname.Stored(payload)
	return payload, nil
}

func permitted(policy protocol.EffectivePolicyPayloadV2, kind, identity string) bool {
	section := policy.Formulae
	if kind == "cask" {
		section = policy.Casks
	}
	if contains(section.Prohibited, identity) {
		return false
	}
	return section.Admission == protocol.EffectivePolicyAdmissionV2Open || contains(section.Allowed, identity)
}

type requirement struct{ kind, identity string }

func sectionRequirements(kind string, section protocol.EffectivePolicySectionV2) []requirement {
	values := append([]string(nil), section.Required...)
	sort.Strings(values)
	result := make([]requirement, 0, len(values))
	for _, value := range values {
		result = append(result, requirement{kind: kind, identity: value})
	}
	return result
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
func row(kind string, values ...any) Row {
	if len(values)%2 != 0 {
		panic("report row fields must be pairs")
	}
	fields := make(map[string]any, len(values)/2)
	fields["kind"] = kind
	for len(values) > 0 {
		pair := values[:2]
		fields[pair[0].(string)] = pair[1]
		values = values[2:]
	}
	return Row(fields)
}

var (
	_ Generator         = (*PostgreSQLGenerator)(nil)
	_ OnDemandGenerator = (*PostgreSQLGenerator)(nil)
)
