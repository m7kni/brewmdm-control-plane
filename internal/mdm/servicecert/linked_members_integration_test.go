package servicecert_test

import (
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// A single published group drives three independent delivery readers.
func TestOneMembershipPerMacAcrossDelivery(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, pool := f.ctx, f.h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	confirmed := f.enrol(t, "CONFIRMED", "macos", "Mac", "macOS")
	suggested := f.enrol(t, "SUGGESTED", "macos", "Mac", "macOS")
	exec(`UPDATE mdm_devices SET serial_number=device_channel_id,model_identifier='Mac1'`)
	report := func(serial string) uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,now(),'macos','/opt/homebrew')`, id, serial, f.owner.UserID)
		exec(`WITH obs AS (INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
 VALUES(gen_random_uuid(),$1,now(),now(),sha256(uuid_send($1)),jsonb_build_object('hardware',jsonb_build_object('serialNumber',$2::text,'modelIdentifier','Mac1'),'operatingSystem',jsonb_build_object('name','macOS','version','15.0')))
 RETURNING *) INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM obs`, id, serial)
		return id
	}
	bound, other, alone := report("CONFIRMED"), report("SUGGESTED"), report("STANDALONE")
	links, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := links.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := links.ResolveCorrelation(ctx, f.owner, "CONFIRMED", &bound, "mixed-group-confirmation"); err != nil {
		t.Fatal(err)
	}
	group := testCertificateGroup(t, f, "Delivery")
	roster, err := groups.ReadSerialRoster(ctx, pool, group, []string{"CONFIRMED", "SUGGESTED", "STANDALONE"})
	if err != nil || len(roster.Endpoints) != 2 || !slices.Contains(roster.Endpoints, bound.String()) || !slices.Contains(roster.Endpoints, alone.String()) || !slices.Equal(roster.Enrolments, []string{suggested.String()}) {
		t.Fatalf("expected two agents and the suggested enrolment, got %+v, %v", roster, err)
	}
	service := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	digest := sha256.Sum256([]byte("publish mixed roster"))
	if _, err := service.ReviseAt(ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: group.String(), Name: "Delivery", EndpointIDs: roster.Endpoints, EnrolmentIDs: roster.Enrolments, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]}, 1); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	author := layercompose.NewAuthoring(pool, validator, nil)
	if _, err := author.SetGroupPriority(ctx, f.owner, group, 20, "delivery-group-priority"); err != nil {
		t.Fatal(err)
	}
	profile := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.layer-adapter</string>
<key>PayloadUUID</key><string>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</string>
<key>PayloadDisplayName</key><string>Adapter profile</string>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string>
<key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>com.example.layer-adapter.payload</string>
<key>PayloadUUID</key><string>bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb</string>
<key>Services</key><dict><key>AddressBook</key><array><dict><key>Identifier</key><string>com.example.app</string><key>IdentifierType</key><string>bundleID</string><key>CodeRequirement</key><string>identifier com.example.app</string><key>Authorization</key><string>Allow</string></dict></array></dict>
</dict></array></dict></plist>`)
	if _, err := author.Create(ctx, f.owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Group contacts policy", ProfileRaw: profile}, "mixed-delivery-profile"); err != nil {
		t.Fatal(err)
	}
	worker := layercompose.NewWorker(pool, profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), nil)
	defer func() { _ = worker.Close() }()
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	input := servicecert.Input{Settings: settings(), Challenge: []byte(canary), GroupIDs: []string{group.String()}}
	input.SoleManagementRoute = false
	if _, err := f.service.Save(ctx, f.owner, groupCertSlug, input); err != nil {
		t.Fatal(err)
	}
	if got := f.reconcile(t); got != 2 {
		t.Fatalf("certificate commands = %d, want two", got)
	}
	for _, mac := range []uuid.UUID{confirmed, suggested} {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND desired_present`, mac).Scan(&count); err != nil || count != 1 || f.state(t, mac).Generation != 1 {
			t.Fatalf("want one profile and certificate per enrolment, profiles=%d, %v", count, err)
		}
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	script := uuid.New()
	for _, sql := range []string{
		`INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Group script',$2,now(),1)`,
		`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at) VALUES($1,1,'bash','root','echo fixture','[]',10000,4096,$2,now())`,
	} {
		if _, err := tx.Exec(ctx, sql, script, f.owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,retry_count,assigned_by_user_id,assigned_at,approved_revision) VALUES(gen_random_uuid(),$1,$2,'once',0,$3,now(),1)`, script, group, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	deliveryCtx := auth.NewDeliveryFixture(t)(ctx)
	for agent, want := range map[uuid.UUID]int{bound: 1, alone: 1, other: 0} {
		if work, err := managedscript.PendingWork(deliveryCtx, tx, agent); err != nil || len(work) != want {
			t.Fatalf("script entries = %d, want %d: %v", len(work), want, err)
		}
	}
}
