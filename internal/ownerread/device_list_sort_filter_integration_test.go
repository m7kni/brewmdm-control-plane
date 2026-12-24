package ownerread

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The device list orders and filters on columns, joins and derived keys that
// only PostgreSQL can evaluate: version-aware OS ordering, the worst posture
// verdict, the active device-channel enrolment, the current group revision and
// the current assignment sources.
func TestDeviceListSortsAndFiltersOnDerivedColumns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	fleetReader := seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead)
	service := newOwnerReadTestService(t, harness, 1)
	now := time.Now().UTC().Truncate(time.Microsecond)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	newer := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Newer OS", "lab", now.Add(-3*time.Hour))
	older := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Older OS", "lab", now.Add(-2*time.Hour))
	bare := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, "Bare Linux", "lab", "linux", now.Add(-time.Hour))
	exec(`UPDATE managed_endpoints SET last_seen_at = $2 WHERE id = $1`, older, now.Add(-30*time.Minute))
	exec(`UPDATE managed_endpoints SET last_seen_at = $2 WHERE id = $1`, bare, now.Add(-20*time.Minute))
	exec(`UPDATE managed_endpoints SET last_seen_at = $2 WHERE id = $1`, newer, now.Add(-10*time.Minute))

	for id, version := range map[string]string{newer: "15.10", older: "15.9"} {
		observation := uuid.New()
		exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
			VALUES($1,$2,$3,$3,sha256(uuid_send($1)),jsonb_build_object('operatingSystem',jsonb_build_object('version',$4::text,'build','25A1'),'hardware',jsonb_build_object('architecture','arm64')))`, observation, id, now, version)
		exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,$3,$3)`, id, observation, now)
	}
	enrol := func(device, enrolmentType string, supervised bool, verdict string) {
		t.Helper()
		channel, enrolment := "sort-"+uuid.NewString(), uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'macos','Mac','macOS','26.0')`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)
			VALUES($1,$2,$2,$3,'com.example.test','magic','aa',true,1,$4)`, enrolment, channel, enrolmentType, supervised)
		exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
			VALUES(gen_random_uuid(),$1,$2,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, channel, device)
		exec(`INSERT INTO posture_verdict_states(enrolment_id,policy_id,state,decisive_state,changed_at)
			VALUES($1,'macos',$2,$2,$3)`, enrolment, verdict, now)
	}
	enrol(newer, "device", true, "compliant")
	enrol(older, "device", false, "non-compliant")

	exec(`INSERT INTO device_details(device_id,asset_tag,department,location,updated_by_user_id,updated_at) VALUES($1,'TAG-NEWER','Research','London',$2,$3)`, newer, owner.UserID, now)
	exec(`INSERT INTO device_custodian_assignments(id,device_id,label,effective_from,effective_until,assigned_by_user_id,recorded_at)
		VALUES(gen_random_uuid(),$1,'Ada Holder',$3,NULL,$2,$3)`, newer, owner.UserID, now)
	group := uuid.New()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []string{
		`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Sort group',1,$2,$3,$3)`,
		`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Sort group',decode(repeat('ab',32),'hex'),$2,$3)`,
	} {
		if _, err := tx.Exec(ctx, statement, group, owner.UserID, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, newer); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// Every page holds one device, so each sort also proves its cursor.
	walk := func(query ListQuery) []string {
		t.Helper()
		var ids []string
		for pages := 0; pages < 10; pages++ {
			page, err := service.ListDevicesQuery(ctx, owner, query)
			if err != nil {
				t.Fatalf("%+v: %v", query, err)
			}
			for _, item := range page.Items {
				ids = append(ids, item.ID)
			}
			if page.NextCursor == nil {
				return ids
			}
			query.Cursor = *page.NextCursor
		}
		t.Fatalf("%+v did not end", query)
		return nil
	}
	same := func(label string, got, want []string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s = %v, want %v", label, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s = %v, want %v", label, got, want)
			}
		}
	}
	// A version sorts by number and a device without one sorts last both ways.
	same("osVersion asc", walk(ListQuery{Sort: "osVersion", Direction: "asc"}), []string{older, newer, bare})
	same("osVersion desc", walk(ListQuery{Sort: "osVersion", Direction: "desc"}), []string{newer, older, bare})
	same("lastSeenAt asc", walk(ListQuery{Sort: "lastSeenAt", Direction: "asc"}), []string{older, bare, newer})
	same("lastSeenAt desc", walk(ListQuery{Sort: "lastSeenAt", Direction: "desc"}), []string{newer, bare, older})
	same("createdAt asc", walk(ListQuery{Sort: "createdAt", Direction: "asc"}), []string{newer, older, bare})
	same("createdAt desc", walk(ListQuery{Sort: "createdAt", Direction: "desc"}), []string{bare, older, newer})
	// Worst verdict first when ascending; no verdict sorts last both ways.
	same("compliance asc", walk(ListQuery{Sort: "compliance", Direction: "asc"}), []string{older, newer, bare})
	same("compliance desc", walk(ListQuery{Sort: "compliance", Direction: "desc"}), []string{newer, older, bare})
	platformAsc := walk(ListQuery{Sort: "platform", Direction: "asc"})
	platformDesc := walk(ListQuery{Sort: "platform", Direction: "desc"})
	if len(platformAsc) != 3 || platformAsc[0] != bare || len(platformDesc) != 3 || platformDesc[2] != bare {
		t.Fatalf("platform asc = %v, desc = %v, want linux first then last", platformAsc, platformDesc)
	}

	filter := func(label string, filters map[string]string, want ...string) {
		t.Helper()
		same(label, walk(ListQuery{Sort: "createdAt", Direction: "asc", Filters: filters}), want)
	}
	filter("osVersion", map[string]string{"osVersion": "15.10"}, newer)
	filter("supervised", map[string]string{"supervised": "true"}, newer)
	filter("not supervised", map[string]string{"supervised": "false"}, older)
	filter("device enrolment", map[string]string{"enrolmentType": "device"}, newer, older)
	// The database never correlates a User Enrollment device to an owned one.
	filter("user enrollment device", map[string]string{"enrolmentType": "user-enrollment-device"})
	filter("user", map[string]string{"user": "ada"}, newer)
	filter("group", map[string]string{"group": group.String()}, newer)
	filter("filters combine", map[string]string{"supervised": "true", "osVersion": "15.9"})

	page, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: "Newer", Sort: "name", Direction: "asc"})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("metadata page = %+v, %v", page, err)
	}
	row := page.Items[0]
	if row.AssignedUser == nil || *row.AssignedUser != "Ada Holder" || row.AssetTag == nil || *row.AssetTag != "TAG-NEWER" ||
		row.Department == nil || *row.Department != "Research" || row.Location == nil || *row.Location != "London" {
		t.Fatalf("metadata columns = %+v", row)
	}
	page, err = service.ListDevicesQuery(ctx, fleetReader, ListQuery{Search: "Newer", Sort: "name", Direction: "asc"})
	if err != nil || len(page.Items) != 1 || page.Items[0].AssignedUser != nil || page.Items[0].AssetTag != nil {
		t.Fatalf("fleet.read page = %+v, %v", page, err)
	}
	for name, filters := range map[string]map[string]string{"user": {"user": "ada"}, "group": {"group": group.String()}} {
		if _, err := service.ListDevicesQuery(ctx, fleetReader, ListQuery{Filters: filters}); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s filter with fleet.read = %v, want forbidden", name, err)
		}
	}
}
