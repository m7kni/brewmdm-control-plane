package devicemeta

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestNativeMetadataAssignmentAndDetailsStayOnExactEnrolment(t *testing.T) {
	t.Parallel()
	h := startDeviceMetadataSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	service := newDeviceMetadataService(t, h)
	actor := seedDeviceMetadataSession(ctx, t, h, "operator")
	reader := seedDeviceMetadataSession(ctx, t, h, "auditor")
	seedDirectoryUser(ctx, t, h, "one", "same@example.test")
	seedDirectoryUser(ctx, t, h, "two", "SAME@example.test")
	id := seedDeviceMetadataEndpoint(ctx, t, h, actor.UserID)
	other := uuid.NewString()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{id, other} {
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, target)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1::uuid,$1::uuid::text,$1::uuid::text,'device',true,1,'fixture','fixture','01')`, target)
	}
	assign := DirectoryInput{Action: DirectoryActionAssign, UserName: "same@example.test"}
	if _, err := service.SetNativeDirectoryAssignment(ctx, actor, id, "native-ambiguous-assignment", assign); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("ambiguous native assignment: %v", err)
	}
	exec(`UPDATE scim_identities SET user_name='other@example.test' WHERE oidc_subject='two'`)
	if _, err := service.SetNativeDirectoryAssignment(ctx, reader, id, "native-reader-assignment", assign); !errors.Is(err, ErrForbidden) {
		t.Fatalf("read-only user wrote assignment: %v", err)
	}
	first, err := service.SetNativeDirectoryAssignment(ctx, actor, id, "native-accepted-assignment", assign)
	if err != nil || first.Replayed {
		t.Fatalf("assign: %#v, %v", first, err)
	}
	replay, err := service.SetNativeDirectoryAssignment(ctx, actor, id, "native-accepted-assignment", assign)
	if err != nil || !replay.Replayed || replay.SubjectID != first.SubjectID {
		t.Fatalf("assignment replay: %#v, %v", replay, err)
	}
	exec(`UPDATE scim_identities SET user_name='renamed@example.test' WHERE oidc_subject='one'`)
	view, err := service.ReadNativeMetadata(ctx, reader, id)
	if err != nil || view.Directory.Current == nil || view.Directory.Current.UserName == nil || *view.Directory.Current.UserName != "renamed@example.test" || view.Directory.Current.DirectoryUserID == nil {
		t.Fatalf("renamed holder: %#v, %v", view.Directory, err)
	}
	people, err := service.ListDirectoryUsers(ctx, reader, PageInput{Search: "renamed@example.test"})
	if err != nil || len(people.Items) != 1 || people.Items[0].CurrentDevices != 1 || people.Items[0].ID != *view.Directory.Current.DirectoryUserID {
		t.Fatalf("People search after rename: %#v, %v", people, err)
	}
	devices, err := service.ListDirectoryUserDevices(ctx, reader, people.Items[0].ID, PageInput{})
	if err != nil || len(devices.Items) != 1 || devices.Items[0].ID != first.SubjectID || devices.Items[0].DeviceID != id || devices.Items[0].TargetKind != "enrolment" {
		t.Fatalf("reverse native target: %#v, %v", devices, err)
	}
	legacy, err := service.ListCustodians(ctx, reader, id, PageInput{})
	if err != nil || legacy.Directory.Holder != deviceassignment.HolderUnassigned {
		t.Fatalf("colliding endpoint was assigned: %#v, %v", legacy.Directory, err)
	}
	asset := "fixture asset"
	details := map[string]*string{"assetTag": &asset, "location": nil}
	missing := uuid.NewString()
	if _, err := service.SetNativeDetails(ctx, reader, missing, "missing-reader", details); !errors.Is(err, ErrForbidden) {
		t.Fatalf("reader must not learn whether the target exists: %v", err)
	}
	if _, err := service.SetNativeDetails(ctx, actor, missing, "missing-writer", details); !errors.Is(err, ErrNotFound) {
		t.Fatalf("authorised writer with missing target: %v", err)
	}
	if _, err := service.SetNativeDetails(ctx, actor, id, "native-details-first", details); err != nil {
		t.Fatal(err)
	}
	view, err = service.ReadNativeMetadata(ctx, reader, id)
	if err != nil || view.Details.AssetTag.Value == nil || *view.Details.AssetTag.Value != asset || view.Details.Location.Value != nil || view.Details.Location.At == nil || view.Details.Location.Editor == nil || *view.Details.Location.Editor != actor.UserID || view.Details.Department.At != nil {
		t.Fatalf("explicit clear versus omission: %#v, %v", view.Details, err)
	}
	untouched, err := service.ReadNativeMetadata(ctx, reader, other)
	if err != nil || untouched.Directory.Holder != deviceassignment.HolderUnassigned || untouched.Details.Location.At != nil {
		t.Fatalf("unrelated native target changed: %#v, %v", untouched, err)
	}
	// CheckOut and re-enrolment of the same record do not rewrite metadata.
	exec(`UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id)
	if _, err := service.SetNativeDetails(ctx, actor, id, "native-details-first", details); !errors.Is(err, ErrNotFound) {
		t.Fatalf("checked-out target replay: %v", err)
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, id)
	exec(`UPDATE mdm_enrolments SET enabled=true,checked_out=false,token_update_tally=1,topic='fixture',push_magic='fixture',token_hex='02' WHERE id=$1`, id)
	if _, err := service.SetNativeDetails(ctx, actor, id, "native-details-first", details); !errors.Is(err, ErrConflict) {
		t.Fatalf("new generation reused an old receipt: %v", err)
	}
	view, err = service.ReadNativeMetadata(ctx, reader, id)
	if err != nil || view.Directory.Current == nil || view.Directory.Current.ID != first.SubjectID || view.Details.AssetTag.Value == nil || *view.Details.AssetTag.Value != asset {
		t.Fatalf("carried assignment and details: %#v, %v", view, err)
	}
	// A retained identity still names the recorded interval, but it must not
	// resolve as a current directory user or be assigned to another Mac.
	exec(`UPDATE oidc_connections SET issuer='https://current.example.test',updated_at=clock_timestamp()`)
	// A session proved under the previous issuer has no authority, so the two
	// signed-in users sign in again under the current one.
	exec(`UPDATE oidc_identities SET issuer='https://current.example.test' WHERE user_id IN ($1,$2)`, actor.UserID, reader.UserID)
	view, err = service.ReadNativeMetadata(ctx, reader, id)
	if err != nil || view.Directory.Current == nil || view.Directory.Current.ID != first.SubjectID || view.Directory.Current.DirectoryUserID != nil {
		t.Fatalf("previous issuer holder: %#v, %v", view.Directory, err)
	}
	people, err = service.ListDirectoryUsers(ctx, reader, PageInput{Search: "renamed@example.test"})
	if err != nil || len(people.Items) != 0 {
		t.Fatalf("previous issuer appeared in current holders: %#v, %v", people, err)
	}
	assign.UserName = "renamed@example.test"
	if _, err := service.SetNativeDirectoryAssignment(ctx, actor, other, "native-historical-assignment", assign); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("previous issuer assignment: %v", err)
	}
	var assignmentEvents, detailEvents int
	var namesOnly bool
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='mdm.directory-assignment.set' AND data->>'assignmentId'=$3),
 count(*) FILTER (WHERE event_type='mdm.operator-details.changed'),
 bool_and(CASE WHEN event_type='mdm.operator-details.changed' THEN data=jsonb_build_object('schemaVersion',1,'fields',jsonb_build_array('assetTag','location')) ELSE true END)
 FROM audit_events WHERE subject_id=$1::uuid AND actor_user_id=$2::uuid`, id, actor.UserID, first.SubjectID).Scan(&assignmentEvents, &detailEvents, &namesOnly); err != nil || assignmentEvents != 1 || detailEvents != 1 || !namesOnly {
		t.Fatalf("audit set=%d details=%d names-only=%v, %v", assignmentEvents, detailEvents, namesOnly, err)
	}
	shared, err := service.SetNativeDirectoryAssignment(ctx, actor, id, "native-shared-assignment", DirectoryInput{Action: DirectoryActionShared})
	if err != nil {
		t.Fatal(err)
	}
	view, err = service.ReadNativeMetadata(ctx, reader, id)
	if err != nil || view.Directory.Holder != deviceassignment.HolderShared || view.Directory.Current == nil || view.Directory.Current.ID != shared.SubjectID || len(view.Directory.History) != 1 {
		t.Fatalf("shared Mac: %#v, %v", view.Directory, err)
	}
	prior := view.Directory.History[0]
	if prior.ID != first.SubjectID || prior.EndReason == nil || *prior.EndReason != "reassigned" || prior.EndedAt == nil || !prior.EndedAt.Equal(view.Directory.Current.StartedAt) {
		t.Fatalf("reassigned interval: %#v", prior)
	}
	if _, err := service.SetNativeDirectoryAssignment(ctx, actor, id, "native-clear-assignment", DirectoryInput{Action: DirectoryActionClear}); err != nil {
		t.Fatal(err)
	}
	view, err = service.ReadNativeMetadata(ctx, reader, id)
	if err != nil || view.Directory.Holder != deviceassignment.HolderUnassigned || view.Directory.Current != nil || len(view.Directory.History) != 2 {
		t.Fatalf("unassigned Mac: %#v, %v", view.Directory, err)
	}

	// Equal UUIDs in different namespaces are not a link.
	agentName, nativeName := "Studio", "Design desk"
	if _, err := service.SetLogicalName(ctx, reader, id, "read-only-logical-name", &agentName); !errors.Is(err, ErrForbidden) {
		t.Fatalf("read-only rename: %v", err)
	}
	if _, err := service.SetLogicalName(ctx, actor, id, "endpoint-logical-name", &agentName); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetNativeDetails(ctx, actor, id, "native-logical-name", map[string]*string{"logicalName": &nativeName}); err != nil {
		t.Fatal(err)
	}
	check := func(expected *string) {
		t.Helper()
		var agent string
		var native *string
		if err := pool.QueryRow(ctx, `SELECT a.logical_name,n.logical_name FROM device_logical_names a JOIN device_logical_names n ON n.enrolment_id=a.device_id WHERE a.device_id=$1`, id).Scan(&agent, &native); err != nil || agent != agentName || !sameText(native, expected) {
			t.Fatalf("independent names: %q, %v, %v", agent, native, err)
		}
	}
	check(&nativeName)
	if _, err := service.SetNativeDetails(ctx, actor, id, "native-logical-name-clear", map[string]*string{"logicalName": nil}); err != nil {
		t.Fatal(err)
	}
	check(nil)
	var agentEdits, nativeEdits int
	if err := pool.QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE event_type='device.details.changed' AND data='{"schemaVersion":1,"source":"console","fields":["logicalName"]}'::jsonb),
 count(*) FILTER (WHERE event_type='mdm.operator-details.changed' AND data='{"schemaVersion":1,"fields":["logicalName"]}'::jsonb)
 FROM audit_events WHERE subject_id=$1::uuid AND actor_user_id=$2::uuid`, id, actor.UserID).Scan(&agentEdits, &nativeEdits); err != nil || agentEdits != 1 || nativeEdits != 2 {
		t.Fatalf("logical name audit events: agent=%d native=%d, %v", agentEdits, nativeEdits, err)
	}
	view, err = service.ReadNativeMetadata(ctx, reader, id)
	if err != nil || view.Details.AssetTag.Value == nil || *view.Details.AssetTag.Value != asset {
		t.Fatalf("logical name replaced unrelated details: %+v, %v", view, err)
	}
}

// TestReadNativeMetadataAllowsAuditorAndReadOnlyCustomRoleWithinScope verifies
// that ReadNativeMetadata checks FleetMetadataRead (not FleetMetadataManage)
// against the target scope so Auditors and read-only custom roles can read
// covered enrolments while writes still require FleetMetadataManage and
// out-of-scope enrolments stay hidden as ErrNotFound.
func TestReadNativeMetadataAllowsAuditorAndReadOnlyCustomRoleWithinScope(t *testing.T) {
	t.Parallel()
	h := startDeviceMetadataSchema(t)
	ctx := t.Context()
	service := newDeviceMetadataService(t, h)
	owner := seedDeviceMetadataSession(ctx, t, h, "owner")
	auditor := seedDeviceMetadataSession(ctx, t, h, "auditor")
	scopedAuditor := seedDeviceMetadataSession(ctx, t, h, "auditor")

	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}

	// Seed a read-only custom role holding only fleet.metadata.read (+ fleet.read).
	customRoleID, customUserID, customSessionID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Metadata Reader',1,$2,clock_timestamp(),$2,clock_timestamp())`, customRoleID, owner.UserID)
	exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read'),($1,'fleet.metadata.read')`, customRoleID)
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,'custom',$2,false FROM person`, customUserID, customRoleID)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, customSessionID, customUserID, metadataDigest(customSessionID+"token"), metadataDigest(customSessionID+"csrf"))
	testdb.SignIn(ctx, t, h.ApplicationPool(), customSessionID)
	customReader := auth.Session{ID: customSessionID, UserID: customUserID, Scope: authz.GeneralSession}

	// Seed two enrolments and place only coveredID in scopeGroup.
	coveredID, outsideID, scopeGroup := uuid.NewString(), uuid.NewString(), uuid.NewString()
	for _, target := range []string{coveredID, outsideID} {
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, target)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1::uuid,$1::uuid::text,$1::uuid::text,'device',true,1,'fixture','fixture','01')`, target)
	}
	exec(`WITH g AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Covered Enrolments',1,$2,clock_timestamp(),clock_timestamp()) RETURNING id
	)
	INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
	SELECT id,1,'Covered Enrolments',$3,$2,clock_timestamp() FROM g`, scopeGroup, owner.UserID, make([]byte, 32))
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2::uuid)`, scopeGroup, coveredID)
	for _, uid := range []string{scopedAuditor.UserID, customReader.UserID} {
		exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, uid, owner.UserID)
		exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, uid, scopeGroup)
	}

	asset := "TAG-42"
	if _, err := service.SetNativeDetails(ctx, owner, coveredID, "owner-seed-covered", map[string]*string{"assetTag": &asset}); err != nil {
		t.Fatalf("owner seed covered: %v", err)
	}

	// Unscoped Auditor, scoped Auditor, and scoped read-only custom role can all
	// read covered native metadata, while writes still require FleetMetadataManage.
	for name, caller := range map[string]auth.Session{
		"unscoped auditor":     auditor,
		"scoped auditor":       scopedAuditor,
		"scoped custom reader": customReader,
	} {
		view, err := service.ReadNativeMetadata(ctx, caller, coveredID)
		if err != nil || view.Details.AssetTag.Value == nil || *view.Details.AssetTag.Value != asset {
			t.Fatalf("%s ReadNativeMetadata(covered) = %+v, err=%v; want assetTag %q", name, view.Details, err, asset)
		}
		if _, err := service.SetNativeDetails(ctx, caller, coveredID, "deny-write-"+name, map[string]*string{"assetTag": &asset}); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s SetNativeDetails(covered) err = %v, want ErrForbidden", name, err)
		}
	}

	// Scoped readers must not observe outsideID.
	for name, caller := range map[string]auth.Session{
		"scoped auditor":       scopedAuditor,
		"scoped custom reader": customReader,
	} {
		if _, err := service.ReadNativeMetadata(ctx, caller, outsideID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s ReadNativeMetadata(outside) err = %v, want ErrNotFound", name, err)
		}
	}
}
