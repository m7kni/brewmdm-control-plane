package rolefixture_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func TestMain(m *testing.M) { testdb.Main(m) }

func TestRoleFixtureLifecycleAndScopes(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Create a fleet-wide Owner.
	ownerID, err := rolefixture.Create(ctx, tx, rolefixture.RoleSpec{Role: "owner", Source: "local"})
	if err != nil {
		t.Fatalf("Create owner: %v", err)
	}
	ownerRec, err := rolefixture.Read(ctx, tx, ownerID)
	if err != nil || ownerRec.Role != "owner" || ownerRec.Source != "local" || ownerRec.Limited || ownerRec.GroupIDs != nil {
		t.Fatalf("Read owner = %+v, err=%v", ownerRec, err)
	}

	// Create a person with no console role.
	rolelessID, err := rolefixture.Create(ctx, tx, rolefixture.RoleSpec{})
	if err != nil {
		t.Fatalf("Create roleless: %v", err)
	}
	rolelessRec, err := rolefixture.Read(ctx, tx, rolelessID)
	if err != nil || rolelessRec.Role != "" || rolelessRec.Limited {
		t.Fatalf("Read roleless = %+v, err=%v", rolelessRec, err)
	}

	assignmentID := func() uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM access_assignments WHERE user_id=$1`, rolelessID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	assertUnassigned := func() {
		t.Helper()
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM access_assignments WHERE user_id=$1)`, rolelessID).Scan(&exists); err != nil || exists {
			t.Fatalf("roleless user has assignment = %v, err=%v", exists, err)
		}
	}
	assertUnassigned()

	// Set preset role and populated scope.
	groupA, groupB := uuid.New(), uuid.New()
	for _, group := range []uuid.UUID{groupA, groupB} {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,$4,$4)`,
			group, "Fixture "+group.String(), ownerID, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := rolefixture.Set(ctx, tx, rolefixture.RoleSpec{UserID: rolelessID, Role: "operator", Source: "local"}); err != nil {
		t.Fatalf("Set operator: %v", err)
	}
	id := assignmentID()
	if id == rolelessID {
		t.Fatal("new fixture must exercise a distinct assignment ID")
	}
	if err := rolefixture.SetScope(ctx, tx, rolefixture.ScopeSpec{
		UserID:      rolelessID,
		Limited:     true,
		SetByUserID: uuid.NullUUID{UUID: ownerID, Valid: true},
		SetAt:       now,
		GroupIDs:    []uuid.UUID{groupB, groupA, groupA},
	}); err != nil {
		t.Fatalf("SetScope populated: %v", err)
	}
	wantGroups := []uuid.UUID{groupA, groupB}
	slices.SortFunc(wantGroups, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	popRec, err := rolefixture.Read(ctx, tx, rolelessID)
	if err != nil || popRec.Role != "operator" || !popRec.Limited || !slices.Equal(popRec.GroupIDs, wantGroups) {
		t.Fatalf("Read populated = %+v, want role=operator limited=true groups=%v (err=%v)", popRec, wantGroups, err)
	}

	if err := rolefixture.Set(ctx, tx, rolefixture.RoleSpec{UserID: rolelessID, Role: "auditor", Source: "local"}); err != nil {
		t.Fatal(err)
	}
	changed, err := rolefixture.Read(ctx, tx, rolelessID)
	if err != nil || assignmentID() != id || changed.Role != "auditor" || !changed.Limited || !changed.SetByUserID.Valid || changed.SetByUserID.UUID != ownerID || !changed.SetAt.Equal(now) || !slices.Equal(changed.GroupIDs, wantGroups) {
		t.Fatalf("role change did not preserve assignment and scope: %+v, err=%v", changed, err)
	}

	// Empty limit (Limited true, zero groups) stays distinct from fleet-wide.
	if err := rolefixture.SetScope(ctx, tx, rolefixture.ScopeSpec{
		UserID:      rolelessID,
		Limited:     true,
		SetByUserID: uuid.NullUUID{UUID: ownerID, Valid: true},
		SetAt:       now,
	}); err != nil {
		t.Fatalf("SetScope empty: %v", err)
	}
	emptyRec, err := rolefixture.Read(ctx, tx, rolelessID)
	if err != nil || !emptyRec.Limited || emptyRec.GroupIDs == nil || len(emptyRec.GroupIDs) != 0 {
		t.Fatalf("Read empty limit = %+v, want limited=true non-nil empty groups (err=%v)", emptyRec, err)
	}

	// Fleet-wide clears the limit and its attribution.
	if err := rolefixture.SetScope(ctx, tx, rolefixture.ScopeSpec{UserID: rolelessID, Limited: false}); err != nil {
		t.Fatalf("SetScope fleet: %v", err)
	}
	fleetRec, err := rolefixture.Read(ctx, tx, rolelessID)
	if err != nil || fleetRec.Limited || fleetRec.GroupIDs != nil || fleetRec.SetByUserID.Valid || !fleetRec.SetAt.IsZero() {
		t.Fatalf("Read fleet = %+v, want limited=false nil groups (err=%v)", fleetRec, err)
	}

	// Clear removes the role.
	if err := rolefixture.Clear(ctx, tx, rolelessID); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	assertUnassigned()
	clearedRec, err := rolefixture.Read(ctx, tx, rolelessID)
	if err != nil || clearedRec.Role != "" || clearedRec.Source != "" {
		t.Fatalf("Read cleared = %+v, err=%v", clearedRec, err)
	}

	// Negative constraint test: invalid role value is rejected by DB CHECK.
	if _, err := rolefixture.Create(ctx, tx, rolefixture.RoleSpec{Role: "superadmin"}); err == nil {
		t.Fatal("expected CHECK violation for invalid role")
	}
}
