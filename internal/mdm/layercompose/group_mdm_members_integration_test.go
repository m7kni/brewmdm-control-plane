package layercompose

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestGroupProfileCompilesForMDMMembers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		mixed bool
	}{{"MDM-only", false}, {"mixed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := layerHarness(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			admin, writer := layerSession(t, h, "admin"), layerSession(t, h, "admin")
			mdmOnly, second, outside := layerEnrolment(t, h), layerEnrolment(t, h), layerEnrolment(t, h)
			for _, enrolment := range []uuid.UUID{mdmOnly, second, outside} {
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
					t.Fatal(err)
				}
			}
			mdmMembers := []uuid.UUID{mdmOnly}
			var endpoints []string
			var channel string
			links, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
			if err != nil {
				t.Fatal(err)
			}
			suggested := func() {
				t.Helper()
				if err := links.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
				var status string
				if err := pool.QueryRow(ctx, `SELECT status FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status); err != nil || status != "high" {
					t.Fatalf("expected a suggestion, got %q, %v", status, err)
				}
			}
			if tc.mixed {
				endpoint := uuid.New()
				if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Profile member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, admin.UserID); err != nil {
					t.Fatal(err)
				}
				if err := pool.QueryRow(ctx, `UPDATE mdm_devices SET serial_number='MIXED' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1) RETURNING device_channel_id`, second).Scan(&channel); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `WITH observation AS (
 INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
 VALUES(gen_random_uuid(),$1,now(),now(),sha256('mixed'), '{"hardware":{"serialNumber":"MIXED","modelIdentifier":"Mac1"},"operatingSystem":{"name":"macOS","version":"14.0"}}')
 RETURNING device_id,id,collected_at,accepted_at)
 INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT * FROM observation`, endpoint); err != nil {
					t.Fatal(err)
				}
				suggested()
				endpoints = append(endpoints, endpoint.String())
			} else {
				mdmMembers = append(mdmMembers, second)
			}
			group := layerGroup(t, h, admin)
			groupService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
			publish := func(previous uint64, members []uuid.UUID, agents []string) {
				t.Helper()
				enrolments := make([]string, 0, len(members))
				for _, member := range members {
					enrolments = append(enrolments, member.String())
				}
				digest := sha256.Sum256([]byte(fmt.Sprintf("group profile fixture %s %d", group, previous)))
				result, err := groupService.ReviseAt(ctx, groups.ReviseInput{
					UserID: admin.UserID, SessionID: admin.ID, GroupID: group.String(), Name: "Layer group",
					EndpointIDs: agents, EnrolmentIDs: enrolments, IdempotencyDigest: digest[:], RequestFingerprint: digest[:],
				}, previous)
				if err != nil || result.Revision.Revision != previous+1 || result.Revision.CreatedByUserID != admin.UserID {
					t.Fatalf("publish group revision %d: %+v: %v", previous+1, result, err)
				}
			}
			publish(1, []uuid.UUID{outside}, nil)
			publish(2, mdmMembers, endpoints)
			visible, err := groupService.ReadRevision(ctx, admin.UserID, admin.ID, group.String(), 3)
			if err != nil || len(visible.MDMMembers) != len(mdmMembers) || len(visible.EndpointIDs) != len(endpoints) {
				t.Fatalf("group revision fixture: %+v: %v", visible, err)
			}
			for _, enrolment := range mdmMembers {
				if !slices.ContainsFunc(visible.MDMMembers, func(member groups.MDMMember) bool { return member.EnrolmentID == enrolment.String() }) {
					t.Fatalf("group revision %d does not list MDM enrolment %s", visible.Revision, enrolment)
				}
			}
			if tc.mixed && visible.EndpointIDs[0] != endpoints[0] {
				t.Fatalf("group revision %d lists unexpected endpoint %v", visible.Revision, visible.EndpointIDs)
			}
			worker := NewWorker(pool, profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), nil)
			t.Cleanup(func() { _ = worker.Close() })
			tick := func() {
				t.Helper()
				if err := worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
			}
			tick() // Start with clean enrolment heads; the group change must fan out.
			validator, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			authoring := NewAuthoring(pool, validator, nil)
			if _, err := authoring.SetGroupPriority(ctx, writer, group, 20, "mdm-group-profile-priority"); err != nil {
				t.Fatal(err)
			}
			claim, err := authoring.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Group contacts policy", ProfileRaw: q4Profile()}, "mdm-group-profile-assignment")
			if err != nil {
				t.Fatal(err)
			}
			tick()
			if tc.mixed {
				var deliveries int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND desired_present`, second).Scan(&deliveries); err != nil || deliveries != 0 {
					t.Fatalf("suggested link received a group profile: %d, %v", deliveries, err)
				}
				endpoint := uuid.MustParse(endpoints[0])
				if bound, err := links.ResolveCorrelation(ctx, admin, channel, &endpoint, "layer-bind-group-member"); err != nil || bound.Status != "verified" {
					t.Fatalf("bind: %+v, %v", bound, err)
				}
				tick()
			}
			for _, enrolment := range []uuid.UUID{mdmOnly, second} {
				var revision uint64
				var targeting string
				err := pool.QueryRow(ctx, `SELECT entry.selector_revision,entry.targeting FROM mdm_layer_units unit
JOIN mdm_profile_assignments delivery ON delivery.id=unit.profile_assignment_id AND delivery.desired_present
JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=unit.enrolment_id AND entry.generation=unit.authority_generation AND entry.compile_unit=unit.compile_unit
WHERE unit.enrolment_id=$1 AND unit.compile_unit='pppc' AND entry.source_assignment_id=$2 AND entry.selector_id=$3`, enrolment, claim.AssignmentID, group.String()).Scan(&revision, &targeting)
				if err != nil || revision != visible.Revision || targeting != "live" {
					t.Errorf("member %s missing live compiled group profile from visible revision %d: revision=%d targeting=%s: %v", enrolment, visible.Revision, revision, targeting, err)
				}
			}
			if t.Failed() {
				return
			}
			page, err := authoring.ListMembers(ctx, writer, claim.AssignmentID, "", 10)
			if err != nil || len(page.Items) != 2 || page.NextCursor != nil {
				t.Fatalf("assignment member roster: %+v: %v", page, err)
			}
			for _, item := range page.Items {
				if (item.EnrolmentID != mdmOnly && item.EnrolmentID != second) || item.Membership != "member" || item.State != "imperative_install_pending" {
					t.Errorf("unexpected member delivery: %+v", item)
				}
			}
			checkDesired := func(enrolment uuid.UUID, want bool) {
				t.Helper()
				var desired bool
				err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments WHERE enrolment_id=$1 AND owner='layer' AND desired_present)`, enrolment).Scan(&desired)
				if err != nil || desired != want {
					t.Errorf("enrolment %s desired=%t, want %t: %v", enrolment, desired, want, err)
				}
			}
			checkDesired(outside, false)
			// The same assignment must follow a revision change without a new
			// assignment trigger, and must not carry an old MDM-only member.
			publish(3, []uuid.UUID{outside}, endpoints)
			tick()
			checkDesired(mdmOnly, false)
			checkDesired(second, tc.mixed)
			checkDesired(outside, true)
			if tc.mixed {
				// The agent still reports this Mac's serial number after the link is
				// rejected. That alone must not withdraw an existing profile.
				if rejected, err := links.ResolveCorrelation(ctx, admin, channel, nil, "layer-unbind-group-member"); err != nil || rejected.Status != "uncorrelated" {
					t.Fatalf("reject: %+v, %v", rejected, err)
				}
				tick()
				checkDesired(second, true)
				checkDesired(outside, true)
				if _, err := authoring.Revise(ctx, writer, claim.AssignmentID, RevisionInput{State: "retracted"}, "layer-retract-group-profile"); err != nil {
					t.Fatal(err)
				}
				tick()
				checkDesired(second, false)
				checkDesired(outside, false)
			}
		})
	}
}
