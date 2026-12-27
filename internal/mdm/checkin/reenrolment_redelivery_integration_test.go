package checkin

import (
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const reenrolmentProfile = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.profile</string><key>PayloadUUID</key><string>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</string>
<key>PayloadDisplayName</key><string>Example profile</string><key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>com.example.payload</string><key>PayloadUUID</key><string>bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb</string>
<key>Services</key><dict><key>AddressBook</key><array><dict><key>Identifier</key><string>com.example.app</string><key>IdentifierType</key><string>bundleID</string><key>CodeRequirement</key><string>identifier com.example.app</string><key>Authorization</key><string>Allow</string></dict></array></dict>
</dict></array></dict></plist>`

func reenrolmentOwner(t *testing.T, f *policyFixture) auth.Session {
	t.Helper()
	user, session := uuid.New(), uuid.New()
	token := sha256.Sum256([]byte("token:" + session.String()))
	csrf := sha256.Sum256([]byte("csrf:" + session.String()))
	for _, s := range []struct {
		q    string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{user}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, []any{session, user, token[:], csrf[:]}},
	} {
		if _, err := f.h.ApplicationPool().Exec(f.ctx, s.q, s.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(f.ctx, t, f.h.ApplicationPool(), session)
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

func requireReenrolmentInventory(t *testing.T, f *policyFixture, enrolment uuid.UUID) {
	t.Helper()
	var inventory int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeviceInformation'`, enrolment).Scan(&inventory); err != nil || inventory == 0 {
		t.Fatalf("new-generation DeviceInformation queue control=%d err=%v", inventory, err)
	}
}

// An effective imperative assignment is not automatically redelivered after re-enrolment.
func TestReenrolmentImperativeProfileRedelivery(t *testing.T) {
	f := newPolicyFixture(t)
	_, cert, enrolment := f.device(t, "reenrol-direct")
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='14.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, "reenrol-direct"); err != nil {
		t.Fatal(err)
	}
	owner := reenrolmentOwner(t, f)
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	store := profiles.NewPostgresStore(f.h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := profiles.NewService(store, validator)
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(f.ctx, owner, enrolment.String(), []byte(reenrolmentProfile), "reenrol-direct-upload")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	reply, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	for attempts := 0; attempts < 16 && reply.Command != nil && reply.Command.UUID != delivery.CommandUUID; attempts++ {
		reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: reply.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
		if err != nil {
			t.Fatal(err)
		}
	}
	if reply.Command == nil || reply.Command.RequestType != "InstallProfile" {
		t.Fatalf("old install not delivered: %#v", reply)
	}
	reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: delivery.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "ProfileList" {
		t.Fatalf("old profile probe: %#v %v", reply, err)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": delivery.ProfileIdentifier, "PayloadUUID": delivery.ProfileUUID}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	var effective bool
	var before uuid.UUID
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT a.effective_profile_id=a.desired_profile_id AND a.effective_route='imperative' AND a.transition_state='effective',d.authentication_generation FROM mdm_profile_assignments a JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN mdm_devices d USING(device_channel_id) WHERE a.id=$1`, delivery.AssignmentID).Scan(&effective, &before); err != nil || !effective {
		t.Fatalf("old effective=%v err=%v", effective, err)
	}
	var oldQueue int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&oldQueue); err != nil || oldQueue == 0 {
		t.Fatalf("old queue control=%d err=%v", oldQueue, err)
	}
	successor, _ := issuedSuccessorTransport(t, f.h, f.server, cert)
	requireSignedStatus(f.ctx, t, successor, raceAuthenticate("reenrol-direct"), 200)
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&oldQueue); err != nil || oldQueue != 0 {
		t.Fatalf("Authenticate did not clear old queue: %d err=%v", oldQueue, err)
	}
	requireSignedStatus(f.ctx, t, successor, raceToken(t, "reenrol-direct", "successor"), 200)
	requireReenrolmentInventory(t, f, enrolment)
	var after, current uuid.UUID
	var active bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT e.id,d.authentication_generation,e.enabled AND NOT e.checked_out FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id=$1`, "reenrol-direct").Scan(&current, &after, &active); err != nil || current != enrolment || after == before || !active {
		t.Fatalf("new active=%v same=%v rotated=%v err=%v", active, current == enrolment, after != before, err)
	}
	if err = store.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT effective_profile_id=desired_profile_id AND effective_route='imperative' AND transition_state='effective' FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&effective); err != nil || !effective {
		t.Fatalf("direct assignment did not remain effective: %v err=%v", effective, err)
	}
	var count int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='InstallProfile'`, enrolment).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("unexpected InstallProfile redelivery count=%d", count)
	}
}

// A current PPPC layer claim is re-applied after signed re-enrolment.
func TestReenrolmentLayerProfileRedelivery(t *testing.T) {
	for _, mode := range []string{"device", "group", "left-group"} {
		t.Run(mode, func(t *testing.T) { checkReenrolmentLayerProfileRedelivery(t, mode) })
	}
}

func checkReenrolmentLayerProfileRedelivery(t *testing.T, mode string) {
	t.Helper()
	f := newPolicyFixture(t)
	_, cert, enrolment := f.device(t, "reenrol-layer")
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='14.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, "reenrol-layer"); err != nil {
		t.Fatal(err)
	}
	owner := reenrolmentOwner(t, f)
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	profileStore := profiles.NewPostgresStore(f.h.ApplicationPool(), audit.NewPostgresAppender())
	worker := layercompose.NewWorker(f.h.ApplicationPool(), profileStore, nil)
	t.Cleanup(func() { _ = worker.Close() })
	authoring := layercompose.NewAuthoring(f.h.ApplicationPool(), validator, nil)
	input := layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "privacy", ProfileRaw: []byte(reenrolmentProfile)}
	group := uuid.New()
	if mode != "device" {
		publishReenrolmentGroup(t, f, owner, group, 1, []uuid.UUID{enrolment})
		if _, err = authoring.SetGroupPriority(f.ctx, owner, group, 20, "reenrol-layer-priority"); err != nil {
			t.Fatal(err)
		}
		input.SelectorKind, input.EnrolmentID, input.GroupID = "group", uuid.Nil, group
	}
	if _, err = authoring.Create(f.ctx, owner, input, "reenrol-layer-create"); err != nil {
		t.Fatal(err)
	}
	if err = worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	var commandUUID, identifier, profileUUID string
	var assignment, profileID uuid.UUID
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT a.id,p.id,p.profile_identifier,p.profile_uuid::text,c.command_uuid FROM mdm_layer_units u JOIN mdm_profile_assignments a ON a.id=u.profile_assignment_id JOIN mdm_profiles p ON p.id=u.profile_id JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE u.enrolment_id=$1 AND c.request_type='InstallProfile' AND q.state='queued'`, enrolment).Scan(&assignment, &profileID, &identifier, &profileUUID, &commandUUID); err != nil {
		t.Fatalf("composer did not produce old install: %v", err)
	}
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool(), profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)
	reply, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	for attempts := 0; attempts < 16 && reply.Command != nil && reply.Command.UUID != commandUUID; attempts++ {
		reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: reply.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
		if err != nil {
			t.Fatal(err)
		}
	}
	if reply.Command == nil || reply.Command.RequestType != "InstallProfile" {
		t.Fatalf("old install=%#v", reply)
	}
	reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: commandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "ProfileList" {
		t.Fatalf("profile probe=%#v err=%v", reply, err)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": profileUUID}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	var effective bool
	var before uuid.UUID
	var old int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT a.effective_profile_id=a.desired_profile_id AND a.transition_state='effective' AND a.effective_route='imperative',d.authentication_generation,(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=e.id) FROM mdm_profile_assignments a JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN mdm_devices d USING(device_channel_id) WHERE a.id=$1`, assignment).Scan(&effective, &before, &old); err != nil || !effective || old == 0 {
		t.Fatalf("old effective=%v queue=%d err=%v", effective, old, err)
	}
	successor, _ := issuedSuccessorTransport(t, f.h, f.server, cert)
	requireSignedStatus(f.ctx, t, successor, raceAuthenticate("reenrol-layer"), 200)
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&old); err != nil || old != 0 {
		t.Fatalf("old queue=%d err=%v", old, err)
	}
	requireSignedStatus(f.ctx, t, successor, raceToken(t, "reenrol-layer", "successor"), 200)
	requireReenrolmentInventory(t, f, enrolment)
	var current, after uuid.UUID
	var active bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT e.id,d.authentication_generation,e.enabled AND NOT e.checked_out FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id=$1`, "reenrol-layer").Scan(&current, &after, &active); err != nil || current != enrolment || after == before || !active {
		t.Fatalf("active=%v same=%v rotated=%v err=%v", active, current == enrolment, after != before, err)
	}
	if mode == "left-group" {
		publishReenrolmentGroup(t, f, owner, group, 2, nil)
	}
	if err = worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	var clean bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT dirty_seq=evaluated_seq AND retry_after IS NULL FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&clean); err != nil || !clean {
		t.Fatalf("composer deferred or dirty: clean=%v err=%v", clean, err)
	}
	if err = profileStore.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	if mode == "left-group" {
		var desired, queued bool
		if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT a.desired_present,EXISTS(SELECT 1 FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE o.assignment_id=a.id AND c.request_type='InstallProfile' AND q.state='queued') FROM mdm_profile_assignments a WHERE a.id=$1`, assignment).Scan(&desired, &queued); err != nil || desired || queued {
			t.Fatalf("former group member kept a privacy grant: desired=%t queued=%t err=%v", desired, queued, err)
		}
		return
	}
	var nextCommand string
	var newProfileUUID string
	var sameProfile, pending bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.command_uuid,p.profile_uuid::text,p.id=$2,a.transition_state='imperative_install_pending' FROM mdm_profile_assignments a JOIN mdm_profiles p ON p.id=a.desired_profile_id JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE a.id=$1 AND q.state='queued' AND c.request_type='InstallProfile'`, assignment, profileID).Scan(&nextCommand, &newProfileUUID, &sameProfile, &pending); err != nil || nextCommand == commandUUID || newProfileUUID != profileUUID || !sameProfile || !pending {
		t.Fatalf("same authorised PPPC profile was not queued for the new generation: fresh command=%t same identity=%t pending=%t err=%v", nextCommand != commandUUID, sameProfile && newProfileUUID == profileUUID, pending, err)
	}
	if err = worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='InstallProfile'`, enrolment).Scan(&count); err != nil || count != 1 {
		t.Fatalf("new generation has %d queued PPPC installs, want one: %v", count, err)
	}
	reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	for attempts := 0; err == nil && attempts < 16 && reply.Command != nil && reply.Command.UUID != nextCommand; attempts++ {
		reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: reply.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	}
	if err != nil || reply.Command == nil || reply.Command.UUID != nextCommand || reply.Command.RequestType != "InstallProfile" {
		t.Fatalf("new PPPC install was not served after re-enrolment: %v", err)
	}
}

func publishReenrolmentGroup(t *testing.T, f *policyFixture, owner auth.Session, group uuid.UUID, revision int64, members []uuid.UUID) {
	t.Helper()
	digest := groups.MembershipDigest(nil, members)
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if revision == 1 {
			if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'PPPC fixture',0,$2,statement_timestamp(),statement_timestamp())`, group, owner.UserID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,$2,'PPPC fixture',$3,$4,clock_timestamp(),NULLIF($2::bigint-1,0))`, group, revision, digest[:], owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `SELECT end_device_group_memberships($1,$2,NULL,NULL)`, group, revision); err != nil {
			return err
		}
		for _, member := range members {
			if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,$2,$3)`, group, revision, member); err != nil {
				return err
			}
		}
		_, err := tx.Exec(f.ctx, `UPDATE device_groups SET current_revision=$2 WHERE id=$1`, group, revision)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// Persisted DDM enablement is not automatically reactivated by the observed workers.
func TestReenrolmentDeclarativeManagementRedelivery(t *testing.T) {
	f := newPolicyFixture(t)
	_, cert, enrolment := f.device(t, "reenrol-ddm")
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='26.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, "reenrol-ddm"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	owner := reenrolmentOwner(t, f)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false)
	declaration, err := engine.Save(f.ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.reenrol-activation", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	operator := declarative.NewOperatorService(f.h.ApplicationPool(), audit.NewPostgresAppender(), false)
	result, err := operator.Enable(f.ctx, owner, enrolment.String(), "reenrol-ddm-enable")
	if err != nil || result.Status != 202 {
		t.Fatalf("enable status=%d err=%v", result.Status, err)
	}
	var before uuid.UUID
	var old int
	var assigned, enabled bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT d.authentication_generation,EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE enrolment_id=e.id AND declaration_id=$2),EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=e.id),(SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=e.id AND q.state='queued' AND c.request_type='DeclarativeManagement') FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, enrolment, declaration).Scan(&before, &assigned, &enabled, &old); err != nil || !assigned || !enabled || old == 0 {
		t.Fatalf("old assigned=%v enabled=%v command=%d err=%v", assigned, enabled, old, err)
	}
	successor, successorCert := issuedSuccessorTransport(t, f.h, f.server, cert)
	requireSignedStatus(f.ctx, t, successor, raceAuthenticate("reenrol-ddm"), 200)
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&old); err != nil || old != 0 {
		t.Fatalf("old queue=%d err=%v", old, err)
	}
	requireSignedStatus(f.ctx, t, successor, raceToken(t, "reenrol-ddm", "successor"), 200)
	requireReenrolmentInventory(t, f, enrolment)
	var current, after uuid.UUID
	var active bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT e.id,d.authentication_generation,e.enabled AND NOT e.checked_out,EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE enrolment_id=e.id AND declaration_id=$2),EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=e.id) FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id=$1`, "reenrol-ddm", declaration).Scan(&current, &after, &active, &assigned, &enabled); err != nil || current != enrolment || after == before || !active || !assigned || !enabled {
		t.Fatalf("active=%v same=%v rotated=%v assigned=%v enabled=%v err=%v", active, current == enrolment, after != before, assigned, enabled, err)
	}
	// Seed a real current-generation capabilities report through the declarative engine.
	// The subscription worker must create its pair, proving it did not silently defer.
	status := []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version"]}}},"Errors":[]}`)
	if _, err = engine.Serve(f.ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: "reenrol-ddm", DeviceChannelID: "reenrol-ddm", Type: "device"}, Endpoint: "status", Data: status, SignerCertificateDER: successorCert.Raw}); err != nil {
		t.Fatalf("current capability report: %v", err)
	}
	counted, err := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true).ReconcileStatusSubscriptionsCount(f.ctx)
	if err != nil || counted != 1 {
		t.Fatalf("subscription tick selected=%d err=%v", counted, err)
	}
	var pair int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1 AND d.origin='status_subscription'`, enrolment).Scan(&pair); err != nil || pair != 2 {
		t.Fatalf("subscription worker did not create its pair: %d err=%v", pair, err)
	}
	store := profiles.NewPostgresStore(f.h.ApplicationPool(), audit.NewPostgresAppender())
	if err = layercompose.NewWorker(f.h.ApplicationPool(), store, nil).Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = store.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeclarativeManagement'`, enrolment).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("unexpected DeclarativeManagement redelivery count=%d", count)
	}
}
