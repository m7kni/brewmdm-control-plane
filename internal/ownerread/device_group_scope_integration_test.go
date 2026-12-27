package ownerread

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A person scoped to a device group finds only that group's devices in the
// device list and its search once the HTTP boundary marks the request as
// narrowed; the Owner still sees the whole fleet, even if a request of theirs
// were marked (#2927).
func TestDeviceListAndSearchShowAScopedPersonOnlyTheirGroups(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	person := seedOwnerReadSession(ctx, t, harness, "operator", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	now := time.Now().UTC()
	inside := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Scoped device", "lab", now)
	outside := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Other device", "lab", now)
	group := uuid.NewString()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Scope',1,$2,$3,$3)`, []any{group, owner.UserID, now}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Scope',$2,$3,$4)`, []any{group, make([]byte, 32), owner.UserID, now}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, []any{group, inside}},
		{`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=$3 WHERE user_id=$1`, []any{person.UserID, owner.UserID, now}},
		{`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, []any{person.UserID, group}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed scope: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	narrowed := devicescope.WithNarrowed(ctx)
	t.Run("compliance roster honours the same group", func(t *testing.T) {
		page, err := service.ListDevicesQuery(narrowed, person, ListQuery{Sort: "createdAt", Direction: "desc", Filters: map[string]string{"view": "compliance"}})
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != inside || page.NextCursor != nil {
			t.Fatalf("scoped roster: %d items err=%v", len(page.Items), err)
		}
	})
	listed := func(ctx context.Context, session auth.Session) ([]string, []string) {
		t.Helper()
		page, err := service.ListDevices(ctx, session, "")
		if err != nil {
			t.Fatalf("ListDevices: %v", err)
		}
		searched, err := service.ListDevicesQuery(ctx, session, ListQuery{Search: "device", Sort: "name", Direction: "asc"})
		if err != nil {
			t.Fatalf("ListDevicesQuery: %v", err)
		}
		var list, search []string
		for _, item := range page.Items {
			list = append(list, item.ID)
		}
		for _, item := range searched.Items {
			search = append(search, item.ID)
		}
		slices.Sort(list)
		slices.Sort(search)
		return list, search
	}
	everything := []string{inside, outside}
	slices.Sort(everything)
	if list, search := listed(narrowed, person); !slices.Equal(list, []string{inside}) || !slices.Equal(search, []string{inside}) {
		t.Fatalf("scoped person list=%v search=%v, want only %s", list, search, inside)
	}
	for name, ctx := range map[string]context.Context{"unmarked": ctx, "marked": narrowed} {
		if list, search := listed(ctx, owner); !slices.Equal(list, everything) || !slices.Equal(search, everything) {
			t.Fatalf("%s Owner list=%v search=%v, want %v", name, list, search, everything)
		}
	}
}

// A scoped person combining device-list tag, warranty and lease filters uses
// the shifted dynamic parameter slots ($29 for scope, $30..$32 for metadata
// filters) without leaking out-of-scope devices that match the same filters,
// and tag search remains bounded to the scope (#2927).
func TestScopedPersonCombinesDeviceListWithTagWarrantyAndLeaseFilters(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	person := seedOwnerReadSession(ctx, t, harness, "operator", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 10)
	now := time.Now().UTC().Truncate(time.Microsecond)

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}

	inSoon := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Scoped Soon", "lab", now.Add(-4*time.Hour))
	inLater := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Scoped Later", "lab", now.Add(-3*time.Hour))
	outMatch := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Outside Match", "lab", now.Add(-2*time.Hour))
	inPlain := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Scoped Plain", "lab", now.Add(-time.Hour))

	day := func(offset int) string { return now.AddDate(0, 0, offset).Format("2006-01-02") }
	text := func(value string) *string { return &value }
	insertDetails := func(device string, tags []string, warranty, lease *string) {
		t.Helper()
		exec(`INSERT INTO device_details(device_id,tags,warranty_end,lease_end,updated_by_user_id,updated_at) VALUES($1,$2::text[],$3::date,$4::date,$5,$6)`,
			device, tags, warranty, lease, owner.UserID, now)
	}
	insertDetails(inSoon, []string{"Loan-Pool", "finance"}, text(day(10)), nil)
	insertDetails(inLater, []string{"finance"}, text(day(90)), text(day(20)))
	// outMatch satisfies every filter simultaneously; it must never leak to the scoped person.
	insertDetails(outMatch, []string{"Loan-Pool", "finance"}, text(day(5)), text(day(10)))

	group := uuid.NewString()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Scope',1,$2,$3,$3)`, []any{group, owner.UserID, now}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Scope',$2,$3,$4)`, []any{group, make([]byte, 32), owner.UserID, now}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2),($1,1,$3),($1,1,$4)`, []any{group, inSoon, inLater, inPlain}},
		{`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=$3 WHERE user_id=$1`, []any{person.UserID, owner.UserID, now}},
		{`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, []any{person.UserID, group}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed scope: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	narrowed := devicescope.WithNarrowed(ctx)
	ids := func(callCtx context.Context, session auth.Session, filters map[string]string, search string) []string {
		t.Helper()
		page, err := service.ListDevicesQuery(callCtx, session, ListQuery{Search: search, Sort: "createdAt", Direction: "asc", Filters: filters})
		if err != nil {
			t.Fatalf("ListDevicesQuery(%v, %q): %v", filters, search, err)
		}
		var found []string
		for _, item := range page.Items {
			found = append(found, item.ID)
		}
		return found
	}
	want := func(label string, got []string, expected ...string) {
		t.Helper()
		if !slices.Equal(got, expected) {
			t.Errorf("%s = %v, want %v", label, got, expected)
		}
	}

	want("scoped tag", ids(narrowed, person, map[string]string{"tag": "loan-pool"}, ""), inSoon)
	want("scoped shared tag", ids(narrowed, person, map[string]string{"tag": "FINANCE"}, ""), inSoon, inLater)
	want("scoped warranty 30", ids(narrowed, person, map[string]string{"warrantyEndsWithinDays": "30"}, ""), inSoon)
	want("scoped lease 30", ids(narrowed, person, map[string]string{"leaseEndsWithinDays": "30"}, ""), inLater)
	want("scoped tag + warranty + lease", ids(narrowed, person, map[string]string{
		"tag":                    "finance",
		"warrantyEndsWithinDays": "90",
		"leaseEndsWithinDays":    "30",
	}, ""), inLater)
	want("scoped tag search", ids(narrowed, person, nil, "loan-pool"), inSoon)

	for id, model := range map[string]string{inSoon: "Fixture_One", inLater: "Fixture_Two", outMatch: "Fixture_Three", inPlain: "FixtureXFour"} {
		observation := uuid.New()
		exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
			VALUES($1,$2,$3,$3,sha256(uuid_send($1)),jsonb_build_object('operatingSystem',jsonb_build_object('version','27.0','build','26A1'),
				'hardware',jsonb_build_object('architecture','arm64','marketingName',$4::text,'modelIdentifier',$5::text)))`,
			observation, id, now, model, model+",1")
		exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,$3,$3)`, id, observation, now)
	}
	t.Run("hardware model search", func(t *testing.T) {
		paged := newOwnerReadTestService(t, harness, 1)
		check := func(query ListQuery, expected string, more bool) *string {
			t.Helper()
			page, err := paged.ListDevicesQuery(narrowed, person, query)
			if err != nil {
				t.Fatal(err)
			}
			if len(page.Items) != 1 || page.Items[0].ID != expected || (page.NextCursor != nil) != more {
				t.Fatalf("scoped model search %q: got %+v, want only %s on this page (more: %t)", query.Search, page, expected, more)
			}
			return page.NextCursor
		}
		// Outside Match sorts first but is not in scope. Scoped Plain would be a
		// false match if the underscore were treated as an SQL wildcard.
		query := ListQuery{Search: "fIXTURE_", Sort: "name", Direction: "asc"}
		query.Cursor = *check(query, inLater, true)
		check(query, inSoon, false)
		query.Search, query.Cursor = "fixture_one,1", ""
		check(query, inSoon, false)
	})

	// An Owner sees matching devices across the entire fleet regardless of narrowed context.
	for name, callCtx := range map[string]context.Context{"unmarked": ctx, "marked": narrowed} {
		want(name+" owner tag", ids(callCtx, owner, map[string]string{"tag": "loan-pool"}, ""), inSoon, outMatch)
		want(name+" owner tag + warranty + lease", ids(callCtx, owner, map[string]string{
			"tag":                    "finance",
			"warrantyEndsWithinDays": "90",
			"leaseEndsWithinDays":    "30",
		}, ""), inLater, outMatch)
	}
}

func TestAccessGroupListControls(t *testing.T) {
	t.Parallel()
	ctx := devicescope.WithNarrowed(t.Context())
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	actor := seedOwnerReadSession(ctx, t, h, "operator", "general", "active", false)
	device := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Scoped device", "lab", time.Now().UTC())
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "fleet.ring.read", "fleet.ring.manage", "fleet.metadata.read", "fleet.metadata.manage")
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device)
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"any":[{"predicate":{"fact":"operator.tags","op":"contains","value":"Team"}},{"predicate":{"fact":"ring","op":"equals","value":"broad"}}]}`)
	service := newOwnerReadTestService(t, h, 10)
	fields := func(session auth.Session) []string {
		t.Helper()
		page, err := service.ListDevicesQuery(ctx, session, ListQuery{})
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Fields []string `json:"readOnlyFields"`
		}
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		return result.Fields
	}
	if got := fields(actor); !slices.Equal(got, []string{"tags", "updateRing"}) {
		t.Errorf("scoped fields = %v", got)
	}
	if got := fields(owner); len(got) > 0 {
		t.Errorf("fleet-wide fields = %v", got)
	}
}

func TestDeviceListUsesTheFieldAssignmentsOwnScope(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	reader := seedOwnerReadSession(ctx, t, h, "operator", "general", "active", false)
	now := time.Now().UTC()
	lab := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Lab Mac", "lab", now.Add(-time.Hour))
	office := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Office Mac", "office", now)
	testdb.AssignCustomRole(t, h, owner.UserID, reader.UserID, "fleet.read", "fleet.metadata.read", "fleet.ring.read")
	testdb.DeviceAccessGroup(t, h, owner.UserID, reader.UserID, lab)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES ($1,'operator','local',false)`, reader.UserID)
	exec(`UPDATE managed_endpoints SET update_ring='early' WHERE id IN ($1,$2)`, lab, office)
	service := newOwnerReadTestService(t, h, 10)
	page, err := service.ListDevicesQuery(ctx, reader, ListQuery{})
	if err != nil || len(page.Items) != 2 || page.Items[0].ID != office || page.Items[0].UpdateRing != nil || page.Items[1].ID != lab || page.Items[1].UpdateRing == nil || *page.Items[1].UpdateRing != "early" {
		t.Fatalf("scoped ring on fleet list: %+v, %v", page.Items, err)
	}
	page, err = service.ListDevicesQuery(ctx, reader, ListQuery{Filters: map[string]string{"ring": "early"}})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != lab {
		t.Fatalf("ring filter: %+v, %v", page.Items, err)
	}
	// The Operator holds group read but not ring read; the custom role is the reverse.
	if _, err = service.ListDevicesQuery(ctx, reader, ListQuery{Filters: map[string]string{"ring": "early", "group": uuid.NewString()}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("combined grants authorised a joint filter: %v", err)
	}
	exec(`UPDATE access_assignments SET role='auditor' WHERE user_id=$1 AND role='operator'`, reader.UserID)
	device, err := service.Device(ctx, reader, office)
	if err != nil || device.UpdateRing == nil || *device.UpdateRing != "early" {
		t.Fatalf("fleet auditor ring: %+v, %v", device.UpdateRing, err)
	}
}

func TestSelectedFleetReadUsesCurrentMembersBeforePaging(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	person := seedOwnerReadSession(ctx, t, h, "operator", "general", "active", false)
	now := time.Now().UTC()
	first := seedOwnerReadDevice(ctx, t, h, owner.UserID, "First Mac", "lab", now.Add(-2*time.Hour))
	second := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Second Mac", "lab", now.Add(-time.Hour))
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, person.UserID, first)
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.EnableReadScopes().Mint(ctx, owner, apitoken.MintInput{
		Name: "Device reader", ExpiresAt: now.Add(time.Hour), Actions: []string{"fleet:read"},
		Scope: &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group}},
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := tokens.AdmitSelected(ctx, minted.Secret, "fleet:read", "GET /api/v1/devices")
	if err != nil {
		t.Fatal(err)
	}
	service := newOwnerReadTestService(t, h, 1)
	check := func(visible, hidden string) {
		t.Helper()
		page, err := service.ListDevices(ctx, session, "")
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != visible || page.NextCursor != nil {
			t.Fatalf("wrong scoped first page: %v", err)
		}
		page, err = service.ListDevicesQuery(ctx, session, ListQuery{Search: "Mac", Sort: "createdAt", Direction: "desc"})
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != visible || page.NextCursor != nil {
			t.Fatalf("wrong scoped search page: %v", err)
		}
		if d, err := service.Device(ctx, session, visible); err != nil || d.ID != visible || d.UpdateRing != nil {
			t.Fatalf("wrong scoped detail: %v", err)
		}
		if _, err := service.Device(ctx, session, hidden); !errors.Is(err, ErrNotFound) {
			t.Fatalf("outside detail: %v", err)
		}
	}
	check(first, second)
	if _, err := service.Policy(ctx, session); !errors.Is(err, ErrForbidden) {
		t.Fatalf("fleet token read policy: %v", err)
	}
	if _, err := service.Timeline(ctx, session, first, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("fleet token read timeline: %v", err)
	}
	if _, err := service.ListDevicesQuery(ctx, session, ListQuery{Sort: "name", Direction: "asc", Filters: map[string]string{"group": group}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("token inherited issuer's group search: %v", err)
	}
	// Reuse the admitted session: the service must recheck its live limits.
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,2,1,'Access',$2,$3,now())`, group, make([]byte, 32), owner.UserID)
	exec(`UPDATE device_group_membership_spans SET removed_revision=2 WHERE group_id=$1 AND endpoint_id=$2`, group, first)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,2,$2)`, group, second)
	exec(`UPDATE device_groups SET current_revision=2 WHERE id=$1`, group)
	check(second, first)
	exec(`SELECT fleet_config_delete_resource('group',$1)`, group)
	if page, err := service.ListDevicesQuery(ctx, session, ListQuery{Sort: "createdAt", Direction: "desc"}); err != nil || len(page.Items) != 0 || page.NextCursor != nil {
		t.Fatalf("last group deletion did not empty the page: %v", err)
	}
	if _, err := service.Device(ctx, session, second); !errors.Is(err, ErrNotFound) {
		t.Fatalf("detail after group deletion: %v", err)
	}
	if err := tokens.Revoke(ctx, owner, minted.Token.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ListDevices(ctx, session, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked read: %v", err)
	}
}

func TestScopedDeviceReadsGroupFilterFieldPermissionsAndMove(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	operator := seedOwnerReadSession(ctx, t, h, "operator", "general", "active", false)
	auditor := seedOwnerReadSession(ctx, t, h, "auditor", "general", "active", false)
	service := newOwnerReadTestService(t, h, 10)
	now := time.Now().UTC()

	inDev := seedOwnerReadDevice(ctx, t, h, owner.UserID, "London Mac", "lab", now.Add(-2*time.Hour))
	outDev := seedOwnerReadDevice(ctx, t, h, owner.UserID, "Paris Mac", "lab", now.Add(-time.Hour))

	permittedGroup := uuid.NewString()
	hiddenGroup := uuid.NewString()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'London',1,$2,$3,$3),($4,'Paris',1,$2,$3,$3)`, []any{permittedGroup, owner.UserID, now, hiddenGroup}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'London',$2,$3,$4),($5,1,'Paris',$2,$3,$4)`, []any{permittedGroup, make([]byte, 32), owner.UserID, now, hiddenGroup}},
		{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2),($3,1,$2),($3,1,$4)`, []any{permittedGroup, inDev, hiddenGroup, outDev}},
	} {
		if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("seed groups: %v", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for _, userID := range []string{operator.UserID, auditor.UserID} {
		exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=$3 WHERE user_id=$1`, userID, owner.UserID, now)
		exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, userID, permittedGroup)
	}
	exec(`UPDATE managed_endpoints SET update_ring='early' WHERE id=$1`, inDev)

	// AC1 + AC2: Group filter on device list cannot probe membership of an out-of-scope group.
	narrowed := devicescope.WithNarrowed(ctx)
	probed, err := service.ListDevicesQuery(narrowed, operator, ListQuery{
		Sort:      "name",
		Direction: "asc",
		Filters:   map[string]string{"group": hiddenGroup},
	})
	if err != nil || len(probed.Items) != 0 {
		t.Fatalf("ListDevicesQuery(group=hidden) = %+v, %v; want empty", probed.Items, err)
	}

	// AC1: Field permissions on device detail: auditor holds fleet.ring.read, operator does not.
	auditorDev, err := service.Device(ctx, auditor, inDev)
	if err != nil || auditorDev.UpdateRing == nil || *auditorDev.UpdateRing != "early" {
		t.Fatalf("auditor Device() ring = %v, err=%v; want early", auditorDev.UpdateRing, err)
	}
	operatorDev, err := service.Device(ctx, operator, inDev)
	if err != nil || operatorDev.UpdateRing != nil {
		t.Fatalf("operator Device() ring = %v, err=%v; want nil", operatorDev.UpdateRing, err)
	}

	// AC1: Timeline and history follow current membership and fail with ErrNotFound after a move.
	timelineBefore, err := service.Timeline(ctx, operator, inDev, "")
	if err != nil || len(timelineBefore.Items) == 0 {
		t.Fatalf("Timeline while in scope = %+v, %v", timelineBefore, err)
	}
	exec(`INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,2,1,'London',$2,$3,$4)`,
		permittedGroup, make([]byte, 32), owner.UserID, now)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE device_group_membership_spans SET removed_revision=2 WHERE group_id=$1 AND endpoint_id=$2 AND removed_revision=9223372036854775807`, permittedGroup, inDev); err != nil {
		t.Fatalf("close membership span: %v", err)
	}
	exec(`UPDATE device_groups SET current_revision=2 WHERE id=$1`, permittedGroup)

	if _, err := service.Device(ctx, operator, inDev); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Device after move = %v, want ErrNotFound", err)
	}
	if _, err := service.Timeline(ctx, operator, inDev, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Timeline after move = %v, want ErrNotFound", err)
	}
	if _, err := service.InventoryHistory(ctx, operator, inDev, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("InventoryHistory after move = %v, want ErrNotFound", err)
	}

	// AC2: Deleting the only assigned group leaves an empty scope (0 devices), never fleet-wide access.
	exec(`SELECT fleet_config_delete_resource('group',$1)`, permittedGroup)
	emptyDevices, err := service.ListDevices(narrowed, operator, "")
	if err != nil || len(emptyDevices.Items) != 0 {
		t.Fatalf("ListDevices after group deletion = %+v, %v; want empty", emptyDevices.Items, err)
	}
}
