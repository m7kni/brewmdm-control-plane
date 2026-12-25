package auth

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type syntheticCoverageRow struct {
	personID     uuid.UUID
	assignmentID uuid.UUID
	fleet        bool
	groupID      uuid.NullUUID
}

// installSyntheticAccessCoverage replaces public.access_coverage in an
// isolated test database with a union of the production view and synthetic
// multi-assignment rows so Release A tests exercise unmodified production
// Decide and access_* SQL functions across multiple role assignments.
func installSyntheticAccessCoverage(ctx context.Context, t *testing.T, harness *testdb.Harness, rows []syntheticCoverageRow) {
	t.Helper()
	pool := harness.MigrationPool()
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS public.synthetic_access_coverage (
			person_id uuid NOT NULL,
			assignment_id uuid NOT NULL,
			fleet boolean NOT NULL,
			group_id uuid
		)`,
		`GRANT SELECT ON public.synthetic_access_coverage TO brewmdm_app`,
		`CREATE OR REPLACE VIEW public.access_coverage AS
			SELECT u.id AS person_id, u.id AS assignment_id, (s.user_id IS NULL) AS fleet, g.group_id
			FROM public.users u
			LEFT JOIN public.user_device_group_scopes s ON s.user_id = u.id AND u.role <> 'owner'
			LEFT JOIN public.user_device_group_scope_groups g ON g.user_id = s.user_id
			WHERE u.state = 'active' AND u.removed_at IS NULL AND u.role IS NOT NULL
			UNION ALL
			SELECT person_id, assignment_id, fleet, group_id
			FROM public.synthetic_access_coverage`,
		`GRANT SELECT ON public.access_coverage TO brewmdm_app`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("install synthetic access_coverage: %v", err)
		}
	}
	for _, row := range rows {
		var group any
		if row.groupID.Valid {
			group = row.groupID.UUID
		}
		if _, err := pool.Exec(ctx, `INSERT INTO public.synthetic_access_coverage (person_id, assignment_id, fleet, group_id) VALUES ($1, $2, $3, $4)`,
			row.personID, row.assignmentID, row.fleet, group); err != nil {
			t.Fatalf("insert synthetic access_coverage row: %v", err)
		}
	}
}

func TestDecideRequiresOneCompleteAssignmentAndSupportsPerTargetAssignments(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startCustomRoleSchema(t)
	owner, _ := scopeFixtureSession(ctx, t, harness, "owner")
	person, _ := scopeFixtureSession(ctx, t, harness, "operator")

	labGroup, labDevice := scopeFixtureGroup(ctx, t, harness, owner)
	officeGroup, officeDevice := scopeFixtureGroup(ctx, t, harness, owner)
	_, hiddenDevice := scopeFixtureGroup(ctx, t, harness, owner)

	labAssignment := uuid.New()
	officeAssignment := uuid.New()
	auditorAssignment := uuid.New()
	if slices.Compare(labAssignment[:], officeAssignment[:]) > 0 {
		labAssignment, officeAssignment = officeAssignment, labAssignment
	}
	installSyntheticAccessCoverage(ctx, t, harness, []syntheticCoverageRow{
		{personID: person, assignmentID: labAssignment, fleet: false, groupID: uuid.NullUUID{UUID: labGroup, Valid: true}},
		{personID: person, assignmentID: officeAssignment, fleet: false, groupID: uuid.NullUUID{UUID: officeGroup, Valid: true}},
		{personID: person, assignmentID: auditorAssignment, fleet: true},
	})

	labAndOfficeActor := Actor{
		Principal: Principal{
			UserID: person,
			Assignments: []Assignment{
				{ID: labAssignment, Role: authz.Operator, Capabilities: authz.Preset(authz.Operator), Limited: true},
				{ID: officeAssignment, Role: authz.Operator, Capabilities: authz.Preset(authz.Operator), Limited: true},
			},
		},
	}

	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	labTarget := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: labDevice}
	officeTarget := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: officeDevice}
	hiddenTarget := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: hiddenDevice}
	missingTarget := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: uuid.New()}

	opCreate := CapabilityOperation("POST /api/v1/operations", authz.OperationsCreate)

	// AC3: Different complete role assignments cover different targets in one batch.
	batchDecision, err := Decide(ctx, tx, labAndOfficeActor, opCreate, labTarget, officeTarget)
	if err != nil {
		t.Fatalf("batch decide: %v", err)
	}
	if batchDecision.Result != Permit {
		t.Fatalf("batch across lab+office assignments = %v, want Permit", batchDecision.Result)
	}
	if len(batchDecision.Evidence) != 2 {
		t.Fatalf("evidence count = %d, want 2", len(batchDecision.Evidence))
	}
	if !batchDecision.Evidence[0].Assignment.Valid || batchDecision.Evidence[0].Assignment.UUID != labAssignment ||
		!batchDecision.Evidence[0].Group.Valid || batchDecision.Evidence[0].Group.UUID != labGroup {
		t.Fatalf("evidence[0] = %+v, want assignment %s group %s", batchDecision.Evidence[0], labAssignment, labGroup)
	}
	if !batchDecision.Evidence[1].Assignment.Valid || batchDecision.Evidence[1].Assignment.UUID != officeAssignment ||
		!batchDecision.Evidence[1].Group.Valid || batchDecision.Evidence[1].Group.UUID != officeGroup {
		t.Fatalf("evidence[1] = %+v, want assignment %s group %s", batchDecision.Evidence[1], officeAssignment, officeGroup)
	}

	// AC3: Adding one uncovered target fails the entire batch.
	mixedDecision, err := Decide(ctx, tx, labAndOfficeActor, opCreate, labTarget, hiddenTarget)
	if err != nil {
		t.Fatalf("mixed batch decide: %v", err)
	}
	if mixedDecision.Result != Deny || len(mixedDecision.Evidence) != 0 {
		t.Fatalf("mixed batch = %+v, want Deny with no partial evidence", mixedDecision)
	}

	// AC3: Hidden and missing single targets both yield Invisible (404).
	hiddenDecision, err := Decide(ctx, tx, labAndOfficeActor, opCreate, hiddenTarget)
	if err != nil {
		t.Fatalf("hidden target decide: %v", err)
	}
	missingDecision, err := Decide(ctx, tx, labAndOfficeActor, opCreate, missingTarget)
	if err != nil {
		t.Fatalf("missing target decide: %v", err)
	}
	if hiddenDecision.Result != Invisible || missingDecision.Result != Invisible {
		t.Fatalf("hidden=%v missing=%v, want both Invisible", hiddenDecision.Result, missingDecision.Result)
	}

	// AC3: ReadableTargets is true only when every target is readable under fleet.read.
	if readable, err := ReadableTargets(ctx, tx, labAndOfficeActor, labTarget, officeTarget); err != nil || !readable {
		t.Fatalf("ReadableTargets(lab, office) = %t, %v, want true", readable, err)
	}
	if readable, err := ReadableTargets(ctx, tx, labAndOfficeActor, labTarget, hiddenTarget); err != nil || readable {
		t.Fatalf("ReadableTargets(lab, hidden) = %t, %v, want false", readable, err)
	}

	// AC4: Global action (zero targets) requires fleet-wide coverage on a complete assignment.
	globalScoped, err := Decide(ctx, tx, labAndOfficeActor, opCreate)
	if err != nil {
		t.Fatalf("global scoped decide: %v", err)
	}
	if globalScoped.Result != Deny {
		t.Fatalf("global action for scoped assignments = %v, want Deny", globalScoped.Result)
	}

	// AC2 + AC3: Fleet-wide Auditor + Lab Operator cannot borrow fleet-wide
	// scope from Auditor to satisfy global operations.create or office write,
	// nor combine split capabilities across two assignments.
	fleetAuditorLabOperator := Actor{
		Principal: Principal{
			UserID: person,
			Assignments: []Assignment{
				{ID: auditorAssignment, Role: authz.Auditor, Capabilities: authz.Preset(authz.Auditor), Limited: false},
				{ID: labAssignment, Role: authz.Operator, Capabilities: authz.Preset(authz.Operator), Limited: true},
			},
		},
	}
	if d, err := Decide(ctx, tx, fleetAuditorLabOperator, opCreate); err != nil || d.Result != Deny {
		t.Fatalf("global operations.create with Fleet Auditor + Lab Operator = %+v, %v, want Deny", d, err)
	}
	if d, err := Decide(ctx, tx, fleetAuditorLabOperator, opCreate, officeTarget); err != nil || d.Result != Deny {
		t.Fatalf("office operations.create with Fleet Auditor + Lab Operator = %+v, %v, want Deny (readable so Deny, not Invisible)", d, err)
	}
	// Combined capability clause (AuditRead + OperationsCreate) must not combine
	// AuditRead from Auditor with OperationsCreate from Operator.
	splitOp := Operation{
		Key:   "test.split-capabilities",
		AnyOf: []Requirement{{All: []authz.Capability{authz.AuditRead, authz.OperationsCreate}}},
	}
	if d, err := Decide(ctx, tx, fleetAuditorLabOperator, splitOp, labTarget); err != nil || d.Result != Deny {
		t.Fatalf("split capabilities across two assignments = %+v, %v, want Deny", d, err)
	}
	// ReadableTargets is true for officeTarget because Fleet Auditor has fleet.read.
	if readable, err := ReadableTargets(ctx, tx, fleetAuditorLabOperator, labTarget, officeTarget); err != nil || !readable {
		t.Fatalf("ReadableTargets for Fleet Auditor + Lab Operator = %t, %v, want true", readable, err)
	}

	// AC2: API token group limits narrow coverage; empty non-nil limit admits nothing.
	limitedToLab := labAndOfficeActor
	limitedToLab.TokenGroups = []uuid.UUID{labGroup}
	if d, err := Decide(ctx, tx, limitedToLab, opCreate, labTarget); err != nil || d.Result != Permit {
		t.Fatalf("token limited to lab on labTarget = %+v, %v, want Permit", d, err)
	}
	if d, err := Decide(ctx, tx, limitedToLab, opCreate, officeTarget); err != nil || d.Result != Invisible {
		t.Fatalf("token limited to lab on officeTarget = %+v, %v, want Invisible", d, err)
	}
	emptyTokenLimit := fleetAuditorLabOperator
	emptyTokenLimit.TokenGroups = []uuid.UUID{}
	if d, err := Decide(ctx, tx, emptyTokenLimit, CapabilityOperation("test.read", authz.FleetRead), labTarget); err != nil || d.Result != Invisible {
		t.Fatalf("empty token group limit = %+v, %v, want Invisible", d, err)
	}
	if restricted, err := AccessRestricted(ctx, tx, emptyTokenLimit, []uuid.UUID{auditorAssignment}); err != nil || !restricted {
		t.Fatalf("AccessRestricted with empty token group limit = %t, %v, want true", restricted, err)
	}
}

func TestAccessSQLFunctionsDenyNullActorsAndEmptySetsAndSystemActorsAreExplicit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startCustomRoleSchema(t)
	owner, _ := scopeFixtureSession(ctx, t, harness, "owner")
	group, endpoint := scopeFixtureGroup(ctx, t, harness, owner)

	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// AC2: NULL actors and empty assignment sets admit nothing.
	var rowCount int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.access_rows(NULL::uuid, ARRAY[$1::uuid], false, NULL::uuid[])`, owner).Scan(&rowCount); err != nil || rowCount != 0 {
		t.Fatalf("access_rows(NULL person) count=%d err=%v, want 0", rowCount, err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.access_rows($1::uuid, ARRAY[]::uuid[], false, NULL::uuid[])`, owner).Scan(&rowCount); err != nil || rowCount != 0 {
		t.Fatalf("access_rows(empty ids) count=%d err=%v, want 0", rowCount, err)
	}
	var restricted, admitted bool
	if err := tx.QueryRow(ctx, `SELECT public.access_restricted(NULL::uuid, ARRAY[$1::uuid], false, NULL::uuid[])`, owner).Scan(&restricted); err != nil || !restricted {
		t.Fatalf("access_restricted(NULL person) = %t, %v, want true", restricted, err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.access_endpoint(NULL::uuid, NULL::uuid[], false, NULL::uuid[], $1::uuid)`, endpoint).Scan(&admitted); err != nil || admitted {
		t.Fatalf("access_endpoint(NULL person) = %t, %v, want false", admitted, err)
	}
	if err := tx.QueryRow(ctx, `SELECT public.access_group(NULL::uuid, ARRAY[$1::uuid], false, NULL::uuid[], $2::uuid, 1)`, owner, group).Scan(&admitted); err != nil || admitted {
		t.Fatalf("access_group(NULL person) = %t, %v, want false", admitted, err)
	}

	// AC2: Explicit system actors succeed ONLY for their own operation and reject
	// arbitrary operations, mismatched purposes, or non-zero person/token fields.
	removalActor := SystemJobActor(SystemPurposeDynamicAppRemoval)
	removalOp := Operation{Key: OpKeyDynamicAppRemoval}
	if d, err := Decide(ctx, tx, removalActor, removalOp, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpoint}); err != nil || d.Result != Permit {
		t.Fatalf("dynamic app removal system actor = %+v, %v, want Permit", d, err)
	}
	scriptActor := SystemJobActor(SystemPurposeScriptRetry)
	scriptOp := Operation{Key: OpKeyScriptRetry}
	if d, err := Decide(ctx, tx, scriptActor, scriptOp, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpoint}); err != nil || d.Result != Permit {
		t.Fatalf("script retry system actor = %+v, %v, want Permit", d, err)
	}
	// Crossed purpose/op key denies.
	if d, err := Decide(ctx, tx, removalActor, scriptOp, devicescope.Target{Kind: devicescope.TargetEndpoint, ID: endpoint}); err != nil || d.Result != Deny {
		t.Fatalf("mismatched system purpose/op = %+v, %v, want Deny", d, err)
	}
	// Unknown purpose denies.
	if d, err := Decide(ctx, tx, SystemJobActor("arbitrary-job"), Operation{Key: "arbitrary-op"}); err != nil || d.Result != Deny {
		t.Fatalf("arbitrary system job = %+v, %v, want Deny", d, err)
	}
	// System actor carrying a person ID denies.
	badSystem := removalActor
	badSystem.Principal.UserID = owner
	if d, err := Decide(ctx, tx, badSystem, removalOp); err != nil || d.Result != Deny {
		t.Fatalf("system job with user ID = %+v, %v, want Deny", d, err)
	}
}

func TestAccessRowsListPlanPlacesRoleSelectionOutsideDeviceLoopAndPreservesVisibility(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startCustomRoleSchema(t)
	owner, _ := scopeFixtureSession(ctx, t, harness, "owner")
	scopedUser, _ := scopeFixtureSession(ctx, t, harness, "operator")

	var syntheticRows []syntheticCoverageRow
	var qualifyingIDs []uuid.UUID
	var expectedVisible []uuid.UUID
	for i := range 20 {
		groupID, endpointID := scopeFixtureGroup(ctx, t, harness, owner)
		if i < 20 {
			assignmentID := uuid.New()
			qualifyingIDs = append(qualifyingIDs, assignmentID)
			syntheticRows = append(syntheticRows, syntheticCoverageRow{
				personID:     scopedUser,
				assignmentID: assignmentID,
				fleet:        false,
				groupID:      uuid.NullUUID{UUID: groupID, Valid: true},
			})
			expectedVisible = append(expectedVisible, endpointID)
		}
	}
	// Seed additional devices outside all 20 synthetic groups.
	for range 10 {
		_, _ = scopeFixtureGroup(ctx, t, harness, owner)
	}
	installSyntheticAccessCoverage(ctx, t, harness, syntheticRows)

	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// AC5: List query uses one materialized access_rows CTE + EXISTS with no locks.
	const listSQL = `WITH access_scope AS MATERIALIZED (
		SELECT fleet, group_id
		FROM public.access_rows($1::uuid, $2::uuid[], false, NULL::uuid[])
	)
	SELECT me.id
	FROM managed_endpoints me
	WHERE EXISTS (
		SELECT 1 FROM access_scope a
		WHERE a.fleet OR EXISTS (
			SELECT 1 FROM device_groups g
			JOIN device_group_memberships m
				ON m.group_id = g.id AND m.revision = g.current_revision
			WHERE g.id = a.group_id AND m.endpoint_id = me.id
		)
	)
	ORDER BY me.id`

	var explainJSON []byte
	if err := tx.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+listSQL, scopedUser, qualifyingIDs).Scan(&explainJSON); err != nil {
		t.Fatalf("EXPLAIN list query: %v", err)
	}
	planText := string(explainJSON)
	if strings.Contains(planText, `"LockRows"`) {
		t.Fatalf("list plan must take no row locks:\n%s", planText)
	}
	var parsed []struct {
		Plan map[string]any `json:"Plan"`
	}
	if err := json.Unmarshal(explainJSON, &parsed); err != nil || len(parsed) == 0 {
		t.Fatalf("unmarshal EXPLAIN JSON: %v", err)
	}
	if !planHasCTEScanOutsideDeviceLoop(parsed[0].Plan, "access_scope") {
		t.Fatalf("EXPLAIN did not place access_scope CTE outside the device loop:\n%s", planText)
	}

	// Verify exact visible set for the 20 synthetic assignments.
	rows, err := tx.Query(ctx, listSQL, scopedUser, qualifyingIDs)
	if err != nil {
		t.Fatalf("execute list query: %v", err)
	}
	defer rows.Close()
	var gotVisible []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		gotVisible = append(gotVisible, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(expectedVisible, compareUUID)
	slices.SortFunc(gotVisible, compareUUID)
	if !slices.Equal(gotVisible, expectedVisible) {
		t.Fatalf("visible endpoints = %d, want %d exact matches", len(gotVisible), len(expectedVisible))
	}

	// AC5: Prove equivalent visible rows for current single-role callers
	// (unscoped Owner and scoped Operator) vs legacy device_scope_admits_endpoint.
	singleGroup, _ := scopeFixtureGroup(ctx, t, harness, owner)
	singleOperator, _ := scopeFixtureSession(ctx, t, harness, "operator")
	if _, err := tx.Exec(ctx, `INSERT INTO user_device_group_scopes(user_id,set_by_user_id,set_at) VALUES($1,$2,clock_timestamp())`, singleOperator, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_device_group_scope_groups(user_id,group_id) VALUES($1,$2)`, singleOperator, singleGroup); err != nil {
		t.Fatal(err)
	}
	for name, userID := range map[string]uuid.UUID{"owner": owner, "scoped-operator": singleOperator} {
		var newIDs, legacyIDs []uuid.UUID
		if err := tx.QueryRow(ctx, `WITH access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows($1::uuid, ARRAY[$1::uuid], false, NULL::uuid[])
		)
		SELECT COALESCE(array_agg(me.id ORDER BY me.id), ARRAY[]::uuid[])
		FROM managed_endpoints me
		WHERE EXISTS (
			SELECT 1 FROM access_scope a
			WHERE a.fleet OR EXISTS (
				SELECT 1 FROM device_groups g
				JOIN device_group_memberships m
					ON m.group_id = g.id AND m.revision = g.current_revision
				WHERE g.id = a.group_id AND m.endpoint_id = me.id
			)
		)`, userID).Scan(&newIDs); err != nil {
			t.Fatalf("%s access_rows query: %v", name, err)
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(me.id ORDER BY me.id), ARRAY[]::uuid[])
		FROM managed_endpoints me
		WHERE public.device_scope_admits_endpoint($1::uuid, me.id)`, userID).Scan(&legacyIDs); err != nil {
			t.Fatalf("%s legacy query: %v", name, err)
		}
		if !slices.Equal(newIDs, legacyIDs) {
			t.Fatalf("%s visible endpoints mismatch: access_rows=%d legacy=%d", name, len(newIDs), len(legacyIDs))
		}
	}
}

func planHasCTEScanOutsideDeviceLoop(root map[string]any, cteName string) bool {
	foundInitPlan := false
	foundUsersUnderDevice := false
	var walk func(node map[string]any, underDeviceScan bool)
	walk = func(node map[string]any, underDeviceScan bool) {
		if subplan, _ := node["Subplan Name"].(string); subplan == "CTE "+cteName {
			foundInitPlan = true
			return
		}
		rel, _ := node["Relation Name"].(string)
		nowUnderDevice := underDeviceScan || rel == "managed_endpoints"
		if underDeviceScan && (rel == "users" || rel == "synthetic_access_coverage") {
			foundUsersUnderDevice = true
		}
		if children, ok := node["Plans"].([]any); ok {
			for _, child := range children {
				if childMap, ok := child.(map[string]any); ok {
					walk(childMap, nowUnderDevice)
				}
			}
		}
	}
	walk(root, false)
	return foundInitPlan && !foundUsersUnderDevice
}
