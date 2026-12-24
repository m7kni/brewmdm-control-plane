package layercompose

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestGroupDeliveryUsesCurrentPPPCProvenance(t *testing.T) {
	t.Parallel()
	for _, membership := range []string{"member", "removed"} {
		t.Run(membership, func(t *testing.T) {
			h := layerHarness(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			enrolment := layerEnrolment(t, h)
			admin, writer := layerSession(t, h, "admin"), layerSession(t, h, "admin")
			endpoint := uuid.New()
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'PPPC member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, admin.UserID); err != nil {
				t.Fatal(err)
			}
			proof := sha256.Sum256([]byte("group delivery correlation"))
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
SELECT $2,device_channel_id,$3,'verified','verified','{}',$4,clock_timestamp() FROM mdm_enrolments WHERE id=$1`, enrolment, uuid.New(), endpoint, proof[:]); err != nil {
				t.Fatal(err)
			}
			groupService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
			validator, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			authoring := NewAuthoring(pool, validator, nil)
			claimProfile := func(group uuid.UUID, name string, raw []byte) uuid.UUID {
				t.Helper()
				claim, err := authoring.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: name, ProfileRaw: raw}, "group-delivery-"+name)
				if err != nil {
					t.Fatal(err)
				}
				return claim.AssignmentID
			}
			createClaim := func(name string, raw []byte) (uuid.UUID, uuid.UUID) {
				t.Helper()
				key, fingerprint := sha256.Sum256([]byte("create "+name)), sha256.Sum256([]byte("members "+name))
				group, err := groupService.Create(ctx, groups.CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: name, EndpointIDs: []string{endpoint.String()}, IdempotencyDigest: key[:], RequestFingerprint: fingerprint[:]})
				if err != nil {
					t.Fatal(err)
				}
				id := uuid.MustParse(group.Group.ID)
				if _, err := authoring.SetGroupPriority(ctx, writer, id, 20, "group-priority-"+name); err != nil {
					t.Fatal(err)
				}
				return id, claimProfile(id, name, raw)
			}
			group, contacts := createClaim("Contacts", q4Profile())
			calendarRaw := strings.NewReplacer(
				"com.example.layer-adapter", "com.example.calendar",
				"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
				"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
				"AddressBook", "Calendar",
			).Replace(string(q4Profile()))
			steadyGroup, calendar := createClaim("Calendar", []byte(calendarRaw))
			const loginIdentifier = "com.example.login"
			loginRaw, err := plist.Marshal(map[string]any{
				"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": loginIdentifier, "PayloadUUID": uuid.NewString(),
				"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1,
					"PayloadIdentifier": loginIdentifier + ".payload", "PayloadUUID": uuid.NewString(), "SHOWFULLNAME": true}},
			})
			if err != nil {
				t.Fatal(err)
			}
			login := claimProfile(steadyGroup, "Login", loginRaw)
			worker := NewWorker(pool, profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), nil)
			readUnit := func(wantContacts bool) (uuid.UUID, int64) {
				t.Helper()
				var delivery uuid.UUID
				var generation int64
				var hasContacts, hasCalendar bool
				err := pool.QueryRow(ctx, `SELECT u.profile_assignment_id,u.authority_generation,
EXISTS(SELECT 1 FROM mdm_layer_generation_entries e WHERE e.enrolment_id=u.enrolment_id AND e.generation=u.authority_generation AND e.compile_unit=u.compile_unit AND e.source_assignment_id=$2),
EXISTS(SELECT 1 FROM mdm_layer_generation_entries e WHERE e.enrolment_id=u.enrolment_id AND e.generation=u.authority_generation AND e.compile_unit=u.compile_unit AND e.source_assignment_id=$3)
FROM mdm_layer_units u JOIN mdm_profile_assignments a ON a.id=u.profile_assignment_id
WHERE u.enrolment_id=$1 AND u.compile_unit='pppc' AND a.desired_present AND a.layer_generation=u.authority_generation`, enrolment, contacts, calendar).Scan(&delivery, &generation, &hasContacts, &hasCalendar)
				if err != nil || hasContacts != wantContacts || !hasCalendar {
					t.Fatalf("current PPPC generation %d: contacts=%t (want %t), calendar=%t: %v", generation, hasContacts, wantContacts, hasCalendar, err)
				}
				return delivery, generation
			}
			read := func(assignment uuid.UUID, wantMembership, wantState string) {
				t.Helper()
				page, err := authoring.ListMembers(ctx, writer, assignment, "", 10)
				if err != nil || page.AssignmentID != assignment || page.NextCursor != nil || len(page.Items) != 1 {
					t.Fatalf("members page: %+v: %v", page, err)
				}
				item := page.Items[0]
				if item.EnrolmentID != enrolment || item.Membership != wantMembership || item.State != wantState {
					t.Fatalf("delivery %s/%s, want %s/%s: %+v", item.Membership, item.State, wantMembership, wantState, item)
				}
				if wantState == "evaluation_pending" {
					if item.SelectedRoute != nil || item.UpdatedAt != nil {
						t.Fatalf("pending delivery borrowed route or timestamp: %+v", item)
					}
				} else if item.SelectedRoute == nil || *item.SelectedRoute != "imperative" || item.UpdatedAt == nil {
					t.Fatalf("compiled delivery missing route or timestamp: %+v", item)
				}
			}

			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			delivery, generation := readUnit(true)
			// The shared privacy profile stays while the other group contributes.
			edit := groups.AppRemovalsInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: group.String()}
			checkProfilePreview(t, groupService, edit, "")
			edit.GroupID = steadyGroup.String()
			checkProfilePreview(t, groupService, edit, loginIdentifier)
			read(contacts, "member", "imperative_install_pending")
			if membership == "member" {
				if _, err := authoring.Revise(ctx, writer, contacts, RevisionInput{State: "retracted"}, "group-delivery-retract"); err != nil {
					t.Fatal(err)
				}
			} else {
				key, fingerprint := sha256.Sum256([]byte("leave Contacts")), sha256.Sum256([]byte("empty Contacts"))
				if _, err := groupService.Revise(ctx, groups.ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: group.String(), Name: "Contacts", IdempotencyDigest: key[:], RequestFingerprint: fingerprint[:]}); err != nil {
					t.Fatal(err)
				}
				// The roster changes immediately. Until evaluation changes the
				// unit, the removed member still has real delivery provenance.
				read(contacts, "removed", "imperative_install_pending")
				// Contacts still appears in the accepted privacy profile, but the
				// last live contributor is now Calendar.
				preview, err := groupService.PreviewAppRemovals(ctx, edit, PreviewProfileRemovals)
				if err != nil {
					t.Fatal(err)
				}
				if len(preview.Profiles) != 2 || preview.Profiles[0].Identifier != "com.brewmdm.layer.pppc" || preview.Profiles[0].DeviceCount != 1 || preview.Profiles[1].Identifier != loginIdentifier {
					t.Errorf("after leaving Contacts, removing Calendar would withdraw both profiles, got %+v", preview.Profiles)
				}
			}
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			if updatedDelivery, updatedGeneration := readUnit(false); updatedDelivery != delivery || updatedGeneration <= generation {
				t.Fatalf("expected the same unit with new provenance: delivery %s -> %s, generation %d -> %d", delivery, updatedDelivery, generation, updatedGeneration)
			}
			var loginGeneration int64
			if err := pool.QueryRow(ctx, `SELECT authority_generation FROM mdm_layer_units WHERE enrolment_id=$1 AND compile_unit=$2`, enrolment, "opaque:"+loginIdentifier).Scan(&loginGeneration); err != nil || loginGeneration != generation {
				t.Fatalf("unchanged login unit authority generation=%d, want %d: %v", loginGeneration, generation, err)
			}
			read(login, "member", "imperative_install_pending")
			read(calendar, "member", "imperative_install_pending")
			read(contacts, membership, "evaluation_pending")
		})
	}
}

func TestGroupRemovalPreviewFollowsSurvivingClaims(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                      string
		absentPriority            int
		leftSecond, revisedSecond bool
		large                     bool
		wantPresent               bool
	}{
		{"absence wins", 20, false, false, false, false},
		{"presence wins", 10, false, false, false, true},
		{"left second group before composition", 10, true, false, false, false},
		{"second now delivers another profile", 10, false, true, false, false},
		{"5000 Macs with the same claims", 10, false, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := layerHarness(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			mac := layerEnrolment(t, h)
			admin := layerSession(t, h, "admin")
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac); err != nil {
				t.Fatal(err)
			}
			service := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
			validator, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			authoring := NewAuthoring(pool, validator, nil)
			const identifier = "com.example.legacy"
			var secondClaim uuid.UUID
			claim := func(name string, priority int) string {
				t.Helper()
				key, body := sha256.Sum256([]byte("create "+name)), sha256.Sum256([]byte("member "+name))
				created, err := service.Create(ctx, groups.CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: name, EnrolmentIDs: []string{mac.String()}, IdempotencyDigest: key[:], RequestFingerprint: body[:]})
				if err != nil {
					t.Fatal(err)
				}
				id := uuid.MustParse(created.Group.ID)
				if _, err := authoring.SetGroupPriority(ctx, admin, id, priority, "preview-priority-"+name); err != nil {
					t.Fatal(err)
				}
				input := AssignmentInput{SelectorKind: "group", GroupID: id, DisplayName: name}
				if priority == tc.absentPriority {
					input.AbsentKeys = []string{"opaque/profile/" + identifier}
				} else {
					input.ProfileRaw = layerOpaqueProfile(t)
				}
				createdClaim, err := authoring.Create(ctx, admin, input, "preview-claim-"+name)
				if err != nil {
					t.Fatal(err)
				}
				if name == "Second" {
					secondClaim = createdClaim.AssignmentID
				}
				return created.Group.ID
			}
			winner := claim("First", 30)
			second := claim("Second", 20)
			claim("Third", 10)
			worker := NewWorker(pool, profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), nil)
			checkDelivery := func(want bool) {
				t.Helper()
				if err := worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
				var present bool
				if err := pool.QueryRow(ctx, `SELECT desired_present FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2 AND owner='layer'`, mac, identifier).Scan(&present); err != nil || present != want {
					t.Fatalf("delivery present=%t, want %t: %v", present, want, err)
				}
			}
			leave := func(id, name string) {
				t.Helper()
				key, body := sha256.Sum256([]byte("remove member "+name)), sha256.Sum256([]byte("empty group "+name))
				if _, err := service.ReviseAt(ctx, groups.ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: id, Name: name, EnrolmentIDs: []string{}, IdempotencyDigest: key[:], RequestFingerprint: body[:]}, 1); err != nil {
					t.Fatal(err)
				}
			}
			checkDelivery(true)
			if tc.leftSecond {
				// The accepted generation still cites Second when the preview runs.
				leave(second, "Second")
			}
			if tc.revisedSecond {
				revised := bytes.ReplaceAll(layerOpaqueProfile(t), []byte(identifier), []byte("com.example.modern"))
				if _, err := authoring.Revise(ctx, admin, secondClaim, RevisionInput{State: "claim", ProfileRaw: revised}, "replace-second-profile"); err != nil {
					t.Fatal(err)
				}
			}
			edit := groups.AppRemovalsInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: winner, EnrolmentIDs: []string{}}
			if tc.large {
				// Replicate the one accepted delivery before the worker next runs.
				// All 5,000 Macs belong to all three groups.
				for _, stmt := range []string{
					`INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version,platform,model_family,authentication_generation)
                    SELECT 'scale-'||i,'S'||i,'Mac1','macOS','14.0','macos','Mac',gen_random_uuid() FROM generate_series(1,4999) i`,
					`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
                    SELECT gen_random_uuid(),device_channel_id,device_channel_id,'device','com.apple.mgmt.test','magic','aa',true,1 FROM mdm_devices WHERE device_channel_id LIKE 'scale-%'`,
					`INSERT INTO device_group_enrolment_membership_spans(group_id,enrolment_id,added_revision)
                    SELECT g.id,e.id,g.current_revision FROM device_groups g CROSS JOIN mdm_enrolments e WHERE e.device_channel_id LIKE 'scale-%'`,
					`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,owner,layer_generation)
                    SELECT gen_random_uuid(),e.id,a.profile_identifier,a.desired_profile_id,true,a.desired_route,a.route_reason,a.route_input_digest,a.generation,a.transition_state,a.owner,a.layer_generation FROM mdm_profile_assignments a CROSS JOIN mdm_enrolments e WHERE e.device_channel_id LIKE 'scale-%'`,
					`INSERT INTO mdm_layer_units(enrolment_id,compile_unit,profile_assignment_id,last_changed_generation,authority_generation,contributors_digest,profile_id)
                    SELECT a.enrolment_id,u.compile_unit,a.id,u.last_changed_generation,u.authority_generation,u.contributors_digest,u.profile_id FROM mdm_layer_units u CROSS JOIN mdm_profile_assignments a WHERE a.enrolment_id<>u.enrolment_id`,
					`INSERT INTO mdm_layer_generation_entries(enrolment_id,generation,canonical_key,desired,value,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,selector_revision,group_priority,group_priority_revision,targeting,compile_unit,suppressed)
                    SELECT a.enrolment_id,g.generation,g.canonical_key,g.desired,g.value,g.source_assignment_id,g.source_revision,g.authoring_kind,g.selector_kind,g.selector_id,g.selector_revision,g.group_priority,g.group_priority_revision,g.targeting,g.compile_unit,g.suppressed FROM mdm_layer_generation_entries g CROSS JOIN mdm_profile_assignments a WHERE a.enrolment_id<>g.enrolment_id`,
				} {
					if _, err := pool.Exec(ctx, stmt); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				answer, err := service.PreviewAppRemovals(ctx, edit, PreviewProfileRemovals)
				t.Logf("5,000 Macs answered in %s", time.Since(start))
				if err != nil || len(answer.Profiles) != 1 || answer.Profiles[0].Identifier != identifier || answer.Profiles[0].DeviceCount != 5000 {
					t.Fatalf("preview %+v: %v", answer, err)
				}
				return
			}
			want := identifier
			if tc.wantPresent {
				want = ""
			}
			t.Run("preview", func(t *testing.T) { checkProfilePreview(t, service, edit, want) })
			leave(winner, "First")
			checkDelivery(tc.wantPresent)
		})
	}
}
