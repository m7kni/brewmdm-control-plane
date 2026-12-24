package checkin

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

func TestStandingAllDevicesFirstEnrolment(t *testing.T) {
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	_, profileStore, authoring, worker := checkoutReplayServices(t, f)
	owner := reenrolmentOwner(t, f)
	const channel, identifier = "fixture-standing-first-enrolment", "com.example.standing-wifi"
	var exists bool
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1)`, channel).Scan(&exists); err != nil || exists {
		t.Fatalf("fixture channel exists before standing authoring: %v", err)
	}
	raw := checkoutReplayProfile(t, identifier)
	var expected struct{ PayloadUUID string }
	if err := plist.Unmarshal(raw, &expected); err != nil || expected.PayloadUUID == "" {
		t.Fatalf("invalid fixture profile UUID: %v", err)
	}
	platform := "macos"
	source, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{SelectorKind: "all-devices", Platform: &platform, DisplayName: "Standing Wi-Fi", ProfileRaw: raw}, "standing-first-enrolment")
	if err != nil || source.AssignmentID == uuid.Nil || source.Revision != 1 || source.State != "claim" {
		t.Fatalf("save standing profile before enrolment: %v", err)
	}
	transport, _ := issuedSignerTransport(t, f.h, f.server)
	requireSignedStatus(f.ctx, t, transport, raceAuthenticate(channel), 200)
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments a JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE e.device_channel_id=$1)`, channel).Scan(&exists); err != nil || exists {
		t.Fatalf("Authenticate alone granted a profile effect: %v", err)
	}
	requireSignedStatus(f.ctx, t, transport, raceToken(t, channel, "standing"), 200)
	// Supply only observed target facts; signer, generation and rights all come
	// from the real signed check-in path above.
	if _, err := pool.Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='14.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	var enrolment, generation uuid.UUID
	var rights int64
	if err := pool.QueryRow(f.ctx, `SELECT e.id,d.authentication_generation,r.rights_mask FROM mdm_enrolments e
JOIN mdm_devices d USING(device_channel_id) JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
WHERE e.device_channel_id=$1 AND e.normalised_id=$1 AND e.user_channel_id IS NULL AND e.enrolment_type='device'
AND e.enabled AND NOT e.checked_out AND e.token_update_tally=1`, channel).Scan(&enrolment, &generation, &rights); err != nil || generation == uuid.Nil || !schema.AllowsAccessRight(rights, "AllowInstallationRemoval") || !schema.AllowsAccessRight(rights, "AllowInspection") {
		t.Fatalf("first signed TokenUpdate did not establish the required current authority: %v", err)
	}
	target, err := validationtarget.Read(f.ctx, mdmdb.New(pool), enrolment)
	if err != nil || schema.ValidateTarget(target) != nil || target.Platform != "macos" || target.Channel != "device" {
		t.Fatalf("first eligible tick requires known device-channel target facts: %v", err)
	}
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_generation_entries WHERE enrolment_id=$1)`, enrolment).Scan(&exists); err != nil || exists {
		t.Fatalf("fixture already had a selected layer entry before first eligible tick: %v", err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	var winner, install bool
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_device_state h
JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=h.enrolment_id AND entry.generation=h.accepted_generation
WHERE h.enrolment_id=$1 AND entry.canonical_key=$4 AND entry.desired='present' AND entry.selector_kind='all-devices'
AND entry.selector_id=$2::uuid::text AND entry.source_assignment_id=$2 AND entry.source_revision=$3),
EXISTS(SELECT 1 FROM mdm_profile_assignments a JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation
JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id
WHERE a.enrolment_id=$1 AND a.owner='layer' AND q.state='queued' AND c.request_type='InstallProfile')`, enrolment, source.AssignmentID, source.Revision, "opaque/profile/"+identifier).Scan(&winner, &install); err != nil || !winner || !install {
		t.Fatalf("first eligible tick: exact standing winner=%t owned install=%t; want both true: %v", winner, install, err)
	}
	queued := func() string {
		t.Helper()
		var count int
		var command, profileUUID string
		var payload []byte
		if err := pool.QueryRow(f.ctx, `SELECT c.command_uuid,p.profile_uuid::text,c.raw_payload,count(*) OVER()
FROM mdm_profile_assignments a JOIN mdm_profiles p ON p.id=a.desired_profile_id
JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation
JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id
WHERE a.enrolment_id=$1 AND q.state='queued' AND c.request_type='InstallProfile'`, enrolment).Scan(&command, &profileUUID, &payload, &count); err != nil || count != 1 || profileUUID != expected.PayloadUUID {
			t.Fatalf("expected one owned install for the exact profile UUID: %v", err)
		}
		var wire struct {
			CommandUUID string
			Command     struct{ Payload []byte }
		}
		if err := plist.Unmarshal(payload, &wire); err != nil || wire.CommandUUID != command || !bytes.Equal(wire.Command.Payload, raw) {
			t.Fatalf("queued command did not carry the exact saved bytes: %v", err)
		}
		return command
	}
	original := queued()
	requireSignedStatus(f.ctx, t, transport, raceToken(t, channel, "standing"), 200)
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if queued() != original {
		t.Fatal("duplicate TokenUpdate replaced the owned install")
	}
	queue := mdmcommand.NewPostgresQueue(pool, profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)
	if served := checkoutInstall(t, f, queue, enrolment, identifier, "Acknowledged"); served != original {
		t.Fatal("guarded poll did not return the exact command")
	}
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments a JOIN mdm_profiles p ON p.id=a.effective_profile_id
WHERE a.enrolment_id=$1 AND a.owner='layer' AND a.transition_state='effective' AND p.profile_identifier=$2 AND p.profile_uuid=$3::uuid)`, enrolment, identifier, expected.PayloadUUID).Scan(&exists); err != nil || !exists {
		t.Fatalf("scoped ProfileList did not establish the exact observed profile: %v", err)
	}
}

func TestStandingMobileProfilePreviewAndSelection(t *testing.T) {
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	_, _, authoring, worker := checkoutReplayServices(t, f)
	owner := reenrolmentOwner(t, f)
	seed := func(channel, platform, os, family string) uuid.UUID {
		t.Helper()
		transport, _ := issuedSignerTransport(t, f.h, f.server)
		requireSignedStatus(f.ctx, t, transport, raceAuthenticate(channel), 200)
		requireSignedStatus(f.ctx, t, transport, raceToken(t, channel, "standing-mobile"), 200)
		if _, err := pool.Exec(f.ctx, `UPDATE mdm_devices SET platform=$2,operating_system=$3,
 os_version=CASE WHEN $2='macos' THEN '14.0' ELSE '17.6' END,model_family=$4 WHERE device_channel_id=$1`, channel, platform, os, family); err != nil {
			t.Fatal(err)
		}
		var id uuid.UUID
		if err := pool.QueryRow(f.ctx, `UPDATE mdm_enrolments SET supervised=true WHERE device_channel_id=$1 AND enabled AND user_channel_id IS NULL RETURNING id`, channel).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	phone := seed("fixture-standing-mobile-phone", "ios", "iOS", "iPhone")
	pad := seed("fixture-standing-mobile-pad", "ios", "iOS", "iPad")
	excluded := seed("fixture-standing-mobile-excluded", "ios", "iOS", "iPhone")
	mac := seed("fixture-standing-mobile-mac", "macos", "macOS", "Mac")
	group, profileID := uuid.New(), uuid.New()
	if _, err := pool.Exec(f.ctx, `WITH seeded AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Fixture exceptions',1,$2,now(),now()) RETURNING id,name
 ) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,name,decode(repeat('ab',32),'hex'),$2,now() FROM seeded`, group, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, excluded); err != nil {
		t.Fatal(err)
	}
	const identifier = "com.example.standing-mobile-wifi"
	raw := checkoutReplayProfile(t, identifier)
	var envelope struct{ PayloadUUID string }
	if err := plist.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,$2,$3,'Fixture mobile Wi-Fi',$4,$5,ARRAY['com.apple.wifi.managed'],'raw_upload')`, profileID, identifier, envelope.PayloadUUID, raw, digest[:]); err != nil {
		t.Fatal(err)
	}
	preview, err := authoring.PreviewStandingMobile(f.ctx, owner, profileID, []uuid.UUID{group})
	if err != nil || preview.Eligible != 2 || preview.Excluded != 1 {
		t.Fatalf("mobile preview: %+v, %v; want two eligible and one excluded", preview, err)
	}
	platform := "ios"
	standing, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{SelectorKind: "all-devices", Platform: &platform,
		LibraryProfileID: &profileID, DisplayName: "Mobile Wi-Fi", ExcludeGroupIDs: []uuid.UUID{group}}, "standing-mobile-saved-profile")
	if err != nil {
		t.Fatal(err)
	}
	detail, err := authoring.Read(f.ctx, owner, standing.AssignmentID)
	if err != nil || len(detail.ExcludeGroupIDs) != 1 || detail.ExcludeGroupIDs[0] != group {
		t.Fatalf("saved mobile exclusions: %v, %v; want %v", detail.ExcludeGroupIDs, err, group)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	reader, err := layerread.NewService(pool, 8)
	if err != nil {
		t.Fatal(err)
	}
	winner := func(enrolment uuid.UUID, assignment uuid.UUID, sourceKind string) {
		t.Helper()
		view, err := reader.Configuration(f.ctx, owner, enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range view.Entries {
			if e.Key != "opaque/profile/"+identifier || e.Desired != "present" {
				continue
			}
			if e.Source.AssignmentID != assignment.String() || e.SourceKind != sourceKind {
				t.Fatalf("mobile Wi-Fi on %s: got %+v, want source %s of kind %s", enrolment, e.Source, assignment, sourceKind)
			}
			return
		}
		if assignment != uuid.Nil {
			t.Fatalf("no mobile Wi-Fi winner on %s, want %s", enrolment, assignment)
		}
	}
	winner(phone, standing.AssignmentID, layerread.SourceStanding)
	winner(pad, standing.AssignmentID, layerread.SourceStanding)
	winner(excluded, uuid.Nil, "")
	winner(mac, uuid.Nil, "")

	override, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: phone,
		DisplayName: "Device exception", ProfileRaw: checkoutReplayProfile(t, identifier)}, "standing-mobile-device-exception")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `WITH revision AS (
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
 VALUES($1,2,'Fixture exceptions',decode(repeat('cd',32),'hex'),$2,now(),1) RETURNING group_id
 ) UPDATE device_groups SET current_revision=2 FROM revision WHERE id=group_id`, group, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, group); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	winner(phone, override.AssignmentID, layerread.SourceLayer)
	winner(excluded, standing.AssignmentID, layerread.SourceStanding)
}

func TestStandingProfileUsesDeclarativeRouteAndAllowsWithdrawalDuringHostOutage(t *testing.T) {
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	_, _, authoring, _ := checkoutReplayServices(t, f)
	owner := reenrolmentOwner(t, f)
	const channel = "fixture-standing-declarative"
	const identifier = "com.example.standing-ddm-wifi"
	_, _, enrolment := f.device(t, channel)
	for _, query := range []string{
		`UPDATE mdm_devices SET platform='macos',operating_system='macOS',os_version='15.0',model_family='Mac' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`,
		`UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}' WHERE id=$1`,
		`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`,
		`WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256('standing capability fixture'),d.authentication_generation
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at)
 SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,report.id,clock_timestamp()
 FROM report JOIN mdm_enrolments e ON e.id=report.enrolment_id`,
	} {
		if _, err := pool.Exec(f.ctx, query, enrolment); err != nil {
			t.Fatal(err)
		}
	}
	fleet, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{
		SelectorKind: "all-devices", DisplayName: "Fleet Wi-Fi", ProfileRaw: checkoutReplayProfile(t, identifier),
	}, "standing-ddm-profile")
	if err != nil {
		t.Fatal(err)
	}
	evaluate := func(host bool) {
		t.Helper()
		profileStore := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profiles.RoutingConfig{
			DeclarativeEnabled: true, ProfileHostReady: host, ProfileOrigin: "https://profiles.example.test",
		})
		worker := layercompose.NewWorker(pool, profileStore, nil)
		t.Cleanup(func() { _ = worker.Close() })
		if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('route',$1)`, enrolment); err != nil {
			t.Fatal(err)
		}
		if err := worker.Expand(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err := worker.EvaluateEnrolment(f.ctx, enrolment); err != nil {
			t.Fatal(err)
		}
	}
	evaluate(false)
	var refused bool
	if err := pool.QueryRow(f.ctx, `SELECT h.status='rejected-invalid-route' AND NOT EXISTS(SELECT 1 FROM mdm_profile_assignments WHERE enrolment_id=$1)
FROM mdm_layer_device_state h WHERE h.enrolment_id=$1`, enrolment).Scan(&refused); err != nil || !refused {
		t.Fatalf("unavailable host did not withhold standing presence without fallback: %v", err)
	}
	evaluate(true)
	var routed bool
	if err := pool.QueryRow(f.ctx, `SELECT a.desired_present AND a.desired_route='declarative' AND a.transition_state='declarative_apply_pending'
AND (SELECT count(*) FROM mdm_declaration_assignments x JOIN mdm_declarations d ON d.id=x.declaration_id
 WHERE x.enrolment_id=$1 AND d.origin='profile_route' AND d.declaration_type IN ('com.apple.configuration.legacy','com.apple.activation.simple'))=2
FROM mdm_profile_assignments a WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND a.owner='layer'`, enrolment, identifier).Scan(&routed); err != nil || !routed {
		t.Fatalf("standing profile did not publish a legacy configuration and activation: %v", err)
	}
	if _, err := authoring.Revise(f.ctx, owner, fleet.AssignmentID, layercompose.RevisionInput{State: "retracted"}, "standing-ddm-retract"); err != nil {
		t.Fatal(err)
	}
	evaluate(false)
	var withdrawing bool
	if err := pool.QueryRow(f.ctx, `SELECT NOT a.desired_present AND a.transition_state='declarative_withdrawal_observation_pending'
FROM mdm_profile_assignments a WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND a.owner='layer'`, enrolment, identifier).Scan(&withdrawing); err != nil || !withdrawing {
		t.Fatalf("unavailable host blocked withdrawal of the standing profile: %v", err)
	}
}

func TestStandingProfileOverlapAfterUnchangedEvaluation(t *testing.T) {
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	_, _, authoring, worker := checkoutReplayServices(t, f)
	owner := reenrolmentOwner(t, f)
	const channel = "fixture-standing-overlap"
	const identifier = "com.example.overlapping-wifi"
	const key = "opaque/profile/" + identifier
	transport, _ := issuedSignerTransport(t, f.h, f.server)
	requireSignedStatus(f.ctx, t, transport, raceAuthenticate(channel), 200)
	requireSignedStatus(f.ctx, t, transport, raceToken(t, channel, "standing-overlap"), 200)
	var enrolment uuid.UUID
	if err := pool.QueryRow(f.ctx, `UPDATE mdm_devices SET platform='macos',operating_system='macOS',os_version='14.0',model_family='Mac'
WHERE device_channel_id=$1 RETURNING (SELECT e.id FROM mdm_enrolments e WHERE e.device_channel_id=$1 AND e.enabled)`, channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	group := uuid.New()
	if _, err := pool.Exec(f.ctx, `WITH seeded AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Fixture group',1,$2,now(),now()) RETURNING id,name
 ) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,name,decode(repeat('ab',32),'hex'),$2,now() FROM seeded`, group, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := authoring.SetGroupPriority(f.ctx, owner, group, 1, "standing-overlap-priority"); err != nil {
		t.Fatal(err)
	}
	groupClaim, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{
		SelectorKind: "group", GroupID: group, DisplayName: "Group Wi-Fi", ProfileRaw: checkoutReplayProfile(t, identifier),
	}, "standing-overlap-group")
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	readHead := func(wantStatus string) int64 {
		t.Helper()
		var generation int64
		var winner uuid.UUID
		var status string
		if err := pool.QueryRow(f.ctx, `SELECT h.accepted_generation,h.status,e.source_assignment_id
FROM mdm_layer_device_state h JOIN mdm_layer_generation_entries e ON e.enrolment_id=h.enrolment_id AND e.generation=h.accepted_generation
WHERE h.enrolment_id=$1 AND e.canonical_key=$2`, enrolment, key).Scan(&generation, &status, &winner); err != nil || winner != groupClaim.AssignmentID || status != wantStatus {
			t.Fatalf("group should retain the winner: evaluation=%q generation=%d: %v", status, generation, err)
		}
		return generation
	}
	accepted := readHead("selected")
	fleet, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{
		SelectorKind: "all-devices", DisplayName: "Fleet Wi-Fi", ProfileRaw: checkoutReplayProfile(t, identifier),
	}, "standing-overlap-fleet")
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := readHead("unchanged"); got != accepted {
		t.Fatalf("suppressed fleet claim changed delivery generation: %d -> %d", accepted, got)
	}
	reader, err := layerread.NewService(pool, 8)
	if err != nil {
		t.Fatal(err)
	}
	read := func(id uuid.UUID) []layerread.LayerIdentityOverlap {
		t.Helper()
		view, err := reader.GroupOverlaps(f.ctx, owner, layerread.GroupOverlapQuery{LayerAssignmentID: id.String()})
		if err != nil {
			t.Fatal(err)
		}
		return view.LayerIdentityOverlaps
	}
	for _, want := range []layerread.LayerIdentityOverlap{
		{EnrolmentID: enrolment, Key: key, AssignmentID: fleet.AssignmentID, AssignmentRevision: fleet.Revision,
			OtherAssignmentID: groupClaim.AssignmentID, OtherRevision: groupClaim.Revision, OtherSelector: "group", Outcome: "suppressed"},
		{EnrolmentID: enrolment, Key: key, AssignmentID: groupClaim.AssignmentID, AssignmentRevision: groupClaim.Revision,
			OtherAssignmentID: fleet.AssignmentID, OtherRevision: fleet.Revision, OtherSelector: "all-devices", Outcome: "selected"},
	} {
		if got := read(want.AssignmentID); len(got) != 1 || got[0] != want {
			t.Fatalf("latest overlap got %+v, want %+v", got, want)
		}
	}
	if _, err := authoring.Revise(f.ctx, owner, fleet.AssignmentID, layercompose.RevisionInput{State: "retracted"}, "standing-overlap-retract"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if readHead("unchanged") != accepted || len(read(groupClaim.AssignmentID)) != 0 {
		t.Fatal("retraction retained a stale overlap or changed the group delivery generation")
	}
}

func TestStandingProfileCoversExistingHeadsAndFencesRetraction(t *testing.T) {
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	_, profiles, authoring, worker := checkoutReplayServices(t, f)
	owner := reenrolmentOwner(t, f)
	cases := []struct {
		channel, platform, os, model string
		issuedRights                 int64
		enrolment                    uuid.UUID
	}{
		{channel: "fixture-standing-existing", platform: "macos", os: "macOS", model: "Mac", issuedRights: 8191},
		{channel: "fixture-standing-ios-control", platform: "ios", os: "iOS", model: "iPhone", issuedRights: 8191},
		{channel: "fixture-standing-rights-control", platform: "macos", os: "macOS", model: "Mac", issuedRights: 1},
		{channel: "fixture-standing-direct-control", platform: "macos", os: "macOS", model: "Mac", issuedRights: 8191},
		{channel: "fixture-standing-disabled-control", platform: "macos", os: "macOS", model: "Mac", issuedRights: 8191},
	}
	for i := range cases {
		c := &cases[i]
		signer, _ := issuedLineageSignerWithRights(t, f.h, f.server, nil, c.issuedRights)
		requireSignedStatus(f.ctx, t, signer, raceAuthenticate(c.channel), 200)
		requireSignedStatus(f.ctx, t, signer, raceToken(t, c.channel, "standing-control"), 200)
		if err := pool.QueryRow(f.ctx, `UPDATE mdm_devices SET platform=$2,operating_system=$3,os_version='14.0',model_family=$4
WHERE device_channel_id=$1 RETURNING (SELECT e.id FROM mdm_enrolments e WHERE e.device_channel_id=$1 AND e.token_update_tally=1 AND e.enabled)`, c.channel, c.platform, c.os, c.model).Scan(&c.enrolment); err != nil {
			t.Fatal(err)
		}
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		var settled bool
		if err := pool.QueryRow(f.ctx, `SELECT dirty_seq=evaluated_seq AND latest_evaluation_id IS NOT NULL FROM mdm_layer_device_state WHERE enrolment_id=$1`, c.enrolment).Scan(&settled); err != nil || !settled {
			t.Fatalf("fixture target not already evaluated: %v", err)
		}
	}
	const independent, standing = "com.example.independent-wifi", "com.example.standing-existing-wifi"
	direct := uuid.New()
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES($1,$2,$3,false,'imperative','imperative_below_product_floor',$4,1,'absent')`, direct, cases[3].enrolment, standing, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, cases[4].enrolment); err != nil {
		t.Fatal(err)
	}
	_, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: cases[0].enrolment, DisplayName: "Independent profile", ProfileRaw: checkoutReplayProfile(t, independent)}, "standing-independent-profile")
	if err != nil {
		t.Fatal(err)
	}
	// Settle the independent assignment before creating the standing intent;
	// its trigger must not be what wakes the already evaluated target.
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	macOS := "macos"
	saved, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{SelectorKind: "all-devices", Platform: &macOS, DisplayName: "Standing profile", ProfileRaw: checkoutReplayProfile(t, standing)}, "standing-existing-profile")
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		var queued bool
		if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments a
JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation
JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands cmd ON cmd.id=q.command_id
WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND cmd.request_type='InstallProfile' AND q.state='queued')`, c.enrolment, standing).Scan(&queued); err != nil || queued != (i == 0) {
			t.Fatalf("standing presence for target %d: %t: %v", i, queued, err)
		}
	}
	var directUnchanged bool
	if err := pool.QueryRow(f.ctx, `SELECT a.owner='direct' AND a.generation=1 AND NOT a.desired_present AND a.transition_state='absent'
AND evaluation.unit_rejections @> '[{"reason":"adoption-refused"}]'
FROM mdm_profile_assignments a JOIN mdm_layer_device_state h ON h.enrolment_id=a.enrolment_id
JOIN mdm_layer_evaluations evaluation ON evaluation.id=h.latest_evaluation_id WHERE a.id=$1`, direct).Scan(&directUnchanged); err != nil || !directUnchanged {
		t.Fatalf("standing claim did not explicitly leave the inert direct owner alone: %v", err)
	}
	if _, err := authoring.Revise(f.ctx, owner, saved.AssignmentID, layercompose.RevisionInput{State: "retracted"}, "standing-retract-profile"); err != nil {
		t.Fatal(err)
	}
	// No tick between retraction and poll. Poll may return the separate device
	// assignment, but must fence the stale standing install on the spot.
	queue := mdmcommand.NewPostgresQueue(pool, profiles.ObserveCommandResult).WithProfilePollGuard(profiles.GuardQueuedCommands)
	checkoutInstall(t, f, queue, cases[0].enrolment, independent, "Acknowledged")
	var runnable bool
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments a
JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id JOIN mdm_enrolment_queue q ON q.id=o.queue_id
JOIN mdm_commands c ON c.id=q.command_id WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND c.request_type='InstallProfile'
AND (q.state IN ('queued','in_flight') OR q.sent_at IS NOT NULL))`, cases[0].enrolment, standing).Scan(&runnable); err != nil || runnable {
		t.Fatalf("retracted unserved install was not fenced: %v", err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	var retained bool
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments a WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND a.desired_present AND a.transition_state='effective')`, cases[0].enrolment, independent).Scan(&retained); err != nil || !retained {
		t.Fatalf("retraction changed the independent assignment: %v", err)
	}
}
