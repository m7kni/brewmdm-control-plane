package appinstall_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/plist"
)

func deliveryCounts(t *testing.T, f agentFixture) (deliveries, commands, audits, receipts int) {
	t.Helper()
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM mdm_enterprise_application_deliveries),
 (SELECT count(*) FROM mdm_commands WHERE request_type='InstallEnterpriseApplication'),
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.application.delivery-requested'),
 (SELECT count(*) FROM mdm_remote_operation_receipts)`).Scan(&deliveries, &commands, &audits, &receipts); err != nil {
		t.Fatal(err)
	}
	return
}

func TestDeliveryIdempotencyKeyReplaysTheOriginalReceipt(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	input := f.input
	input.IdempotencyKey = "console-submission-0001"
	first, err := f.service.Create(f.ctx, f.session, input)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.service.Create(f.ctx, f.session, input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("replay receipt = %+v; want the original %+v", second, first)
	}
	if d, c, a, r := deliveryCounts(t, f); d != 1 || c != 1 || a != 1 || r != 1 {
		t.Fatalf("after replay deliveries=%d commands=%d audits=%d receipts=%d; want one of each", d, c, a, r)
	}

	changed := input
	changed.ExpectedVersion = "2.1"
	if _, err := f.service.Create(f.ctx, f.session, changed); !errors.Is(err, appinstall.ErrIdempotencyConflict) {
		t.Fatalf("same key, different request = %v; want ErrIdempotencyConflict", err)
	}
	// The same key on the agent route is a different request too.
	if _, err := f.service.CreateAgent(f.ctx, f.session, input); !errors.Is(err, appinstall.ErrIdempotencyConflict) {
		t.Fatalf("same key on the agent route = %v; want ErrIdempotencyConflict", err)
	}
	if d, c, a, _ := deliveryCounts(t, f); d != 1 || c != 1 || a != 1 {
		t.Fatalf("a conflict queued: deliveries=%d commands=%d audits=%d", d, c, a)
	}

	// Without a key every request queues, as existing API callers expect.
	plain := f.input
	one, err := f.service.Create(f.ctx, f.session, plain)
	if err != nil {
		t.Fatal(err)
	}
	two, err := f.service.Create(f.ctx, f.session, plain)
	if err != nil {
		t.Fatal(err)
	}
	if one.ID == two.ID || one.CommandUUID == two.CommandUUID {
		t.Fatalf("keyless requests shared a delivery: %s %s", one.ID, two.ID)
	}
	if d, c, a, r := deliveryCounts(t, f); d != 3 || c != 3 || a != 3 || r != 1 {
		t.Fatalf("keyless deliveries=%d commands=%d audits=%d receipts=%d; want 3 3 3 1", d, c, a, r)
	}

	bad := f.input
	bad.IdempotencyKey = "too-short"
	if _, err := f.service.Create(f.ctx, f.session, bad); !errors.Is(err, appinstall.ErrInvalidDelivery) {
		t.Fatalf("short key = %v; want ErrInvalidDelivery", err)
	}

	// The same session remains signed in but has lost software.manage. Its
	// response must not tell the caller whether this key has a receipt.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, f.session.UserID); err != nil {
		t.Fatal(err)
	}
	unused := changed
	unused.IdempotencyKey = "console-submission-0002"
	for _, replay := range []struct {
		name  string
		input appinstall.Input
	}{{"matching request", input}, {"changed request", changed}, {"unused key", unused}} {
		got, err := f.service.Create(f.ctx, f.session, replay.input)
		if !errors.Is(err, appinstall.ErrForbidden) || got != (appinstall.Delivery{}) {
			t.Errorf("%s after capability loss: error = %v, receipt present = %t; want the same refusal and no receipt", replay.name, err, got != (appinstall.Delivery{}))
		}
	}
	if d, c, a, r := deliveryCounts(t, f); d != 3 || c != 3 || a != 3 || r != 1 {
		t.Fatalf("refused retries changed effects: deliveries=%d commands=%d audits=%d receipts=%d", d, c, a, r)
	}
}

func TestAcceptedDeliveryRecordsRequesterAndOneAuditFact(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	delivery, err := f.service.Create(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	var user, session uuid.UUID
	var use *uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT requested_by_user_id,requested_by_session_id,requested_by_agent_use_id FROM mdm_enterprise_application_deliveries WHERE id=$1`, delivery.ID).Scan(&user, &session, &use); err != nil {
		t.Fatal(err)
	}
	if user.String() != f.session.UserID || session.String() != f.session.ID || use != nil {
		t.Fatalf("requester user=%s session=%s use=%v; want the browser session", user, session, use)
	}
	var actor, subject uuid.UUID
	var data []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT actor_user_id,subject_id,data FROM audit_events WHERE event_type='mdm.application.delivery-requested'`).Scan(&actor, &subject, &data); err != nil {
		t.Fatal(err)
	}
	var fact map[string]any
	if err := json.Unmarshal(data, &fact); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"schemaVersion": float64(1), "deliveryId": delivery.ID, "purpose": "application", "route": "command", "commandUuid": delivery.CommandUUID,
		"bundleIdentifier": f.input.BundleIdentifier, "expectedVersion": f.input.ExpectedVersion, "packageSha256": hex.EncodeToString(f.input.Package.SHA256[:]), "sessionId": f.session.ID}
	if actor.String() != f.session.UserID || subject.String() != f.input.EnrolmentID || !reflect.DeepEqual(fact, want) {
		t.Fatalf("audit actor=%s subject=%s data=%v; want %v", actor, subject, fact, want)
	}
	if _, ok := fact["packageUrl"]; ok {
		t.Fatal("the audit fact carries the operator package URL")
	}
}

// answer drives the real check-in queue: an Idle poll returns the next command,
// then the Mac's answer to it is reported.
func answer(t *testing.T, f agentFixture, respond func(commandUUID string) map[string]any) string {
	t.Helper()
	queue := command.NewPostgresQueue(f.h.ApplicationPool())
	e := uuid.MustParse(f.input.EnrolmentID)
	reply, err := queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil || reply.Command == nil {
		t.Fatalf("next command = %+v %v", reply, err)
	}
	body := respond(reply.Command.UUID)
	raw, err := plist.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(f.ctx, e, command.Result{Status: body["Status"].(string), CommandUUID: reply.Command.UUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	return reply.Command.UUID
}

func readOne(t *testing.T, f agentFixture, id string) appinstall.DeliveryStatus {
	t.Helper()
	read, err := f.service.ReadDeliveries(f.ctx, f.session, uuid.MustParse(f.input.EnrolmentID))
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range read.Items {
		if item.ID == id {
			return item
		}
	}
	t.Fatalf("delivery %s not in read %+v", id, read)
	return appinstall.DeliveryStatus{}
}

func TestDeliveryReadKeepsQueuedAcknowledgedAndVerifiedApart(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, f.input.EnrolmentID).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	delivery, err := f.service.Create(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	item := readOne(t, f, delivery.ID)
	if item.Queued.Command != "queued" || item.Acknowledgement.State != "awaiting" || item.Verification.State != "not-started" || item.Purpose != "application" || item.RequestedByUserID == nil || *item.RequestedByUserID != f.session.UserID {
		t.Fatalf("queued delivery read = %+v", item)
	}

	answered := answer(t, f, func(uuid string) map[string]any {
		return map[string]any{"CommandUUID": uuid, "Status": "Acknowledged", "UDID": channel}
	})
	if answered != delivery.CommandUUID {
		t.Fatalf("answered %s; want the install command %s", answered, delivery.CommandUUID)
	}
	item = readOne(t, f, delivery.ID)
	// Acknowledged is acceptance for validation, never installation.
	if item.Acknowledgement.State != "acknowledged" || item.Acknowledgement.At == nil || item.Queued.Command != "answered" || item.Verification.State != "checking" || item.Verification.ObservedVersion != nil {
		t.Fatalf("acknowledged delivery read = %+v", item)
	}

	// The fresh verification answer lists the bundle at another version.
	answer(t, f, func(uuid string) map[string]any {
		return map[string]any{"CommandUUID": uuid, "Status": "Acknowledged", "UDID": channel, "InstalledApplicationList": []any{
			map[string]any{"Identifier": f.input.BundleIdentifier, "ShortVersion": "1.9", "Version": "190", "Installing": false},
		}}
	})
	item = readOne(t, f, delivery.ID)
	if item.Verification.State != "checking" || item.Verification.ObservedVersion == nil || *item.Verification.ObservedVersion != "1.9" || item.Verification.ObservedAt == nil {
		t.Fatalf("mismatched answer read = %+v", item.Verification)
	}
	// The window ends without the expected version: not verified, observed kept.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enterprise_application_deliveries SET verification_deadline=clock_timestamp()-interval '1 second' WHERE id=$1`, delivery.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := appinstall.SweepVerificationDeadlines(f.ctx, f.h.ApplicationPool()); err != nil {
		t.Fatal(err)
	}
	item = readOne(t, f, delivery.ID)
	if item.Verification.State != "not-verified" || item.Verification.At == nil || item.Verification.ObservedVersion == nil || *item.Verification.ObservedVersion != "1.9" || item.Acknowledgement.State != "acknowledged" {
		t.Fatalf("version mismatch read = %+v", item)
	}

	// A second delivery whose fresh answer lists the expected version.
	installed, err := f.service.Create(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	answer(t, f, func(uuid string) map[string]any {
		return map[string]any{"CommandUUID": uuid, "Status": "Acknowledged", "UDID": channel}
	})
	answer(t, f, func(uuid string) map[string]any {
		return map[string]any{"CommandUUID": uuid, "Status": "Acknowledged", "UDID": channel, "InstalledApplicationList": []any{
			map[string]any{"Identifier": "com.example.unrelated", "ShortVersion": "9.9"},
			map[string]any{"Identifier": f.input.BundleIdentifier, "ShortVersion": f.input.ExpectedVersion, "Version": "200"},
		}}
	})
	item = readOne(t, f, installed.ID)
	if item.Verification.State != "installed" || item.Verification.ObservedVersion == nil || *item.Verification.ObservedVersion != f.input.ExpectedVersion {
		t.Fatalf("verified delivery read = %+v", item.Verification)
	}
	read, err := f.service.ReadDeliveries(f.ctx, f.session, uuid.MustParse(f.input.EnrolmentID))
	if err != nil || len(read.Items) != 2 || read.Items[0].ID != installed.ID || read.Truncated {
		t.Fatalf("read order = %+v %v; want newest first", read, err)
	}
	if _, err := f.service.ReadDeliveries(f.ctx, f.session, uuid.New()); !errors.Is(err, appinstall.ErrNotFound) {
		t.Fatalf("unknown enrolment = %v; want ErrNotFound", err)
	}
}

func TestDeviceRefusalIsNotAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, f.input.EnrolmentID).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	delivery, err := f.service.Create(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	answer(t, f, func(uuid string) map[string]any {
		return map[string]any{"CommandUUID": uuid, "Status": "Error", "UDID": channel, "ErrorChain": []any{map[string]any{"ErrorCode": 12, "ErrorDomain": "MCInstallationErrorDomain"}}}
	})
	item := readOne(t, f, delivery.ID)
	if item.Acknowledgement.State != "refused" || item.Acknowledgement.At != nil || item.Acknowledgement.DeviceStatus == nil || *item.Acknowledgement.DeviceStatus != "Error" || item.Verification.State != "not-started" {
		t.Fatalf("refused delivery read = %+v", item)
	}
}

// The audit fact is closed in the constructor and again in the database: no
// package URL, exactly one of session and agent credential, and a command
// UUID exactly on the command route.
func TestApplicationDeliveryAuditIsClosed(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	base := audit.MDMApplicationDelivery{Actor: uuid.MustParse(f.session.UserID), Session: uuid.MustParse(f.session.ID), Enrolment: uuid.MustParse(f.input.EnrolmentID), Delivery: uuid.New(), CommandUUID: uuid.New(), BundleIdentifier: "com.example.app", ExpectedVersion: "1.0", PackageSHA256: f.input.Package.SHA256, At: time.Now().UTC()}
	if _, err := audit.NewMDMApplicationDeliveryRequested(base); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*audit.MDMApplicationDelivery){
		"session and credential": func(d *audit.MDMApplicationDelivery) { d.AgentCredential = uuid.New() },
		"no requester":           func(d *audit.MDMApplicationDelivery) { d.Session = uuid.Nil },
		"declaration with command": func(d *audit.MDMApplicationDelivery) {
			d.Agent, d.Declaration = true, true
		},
		"generic declaration": func(d *audit.MDMApplicationDelivery) { d.Declaration, d.CommandUUID = true, uuid.Nil },
		"no digest":           func(d *audit.MDMApplicationDelivery) { d.PackageSHA256 = [32]byte{} },
	} {
		fact := base
		mutate(&fact)
		if _, err := audit.NewMDMApplicationDeliveryRequested(fact); err == nil {
			t.Fatalf("%s: constructor accepted an open fact", name)
		}
	}
	valid := `{"schemaVersion":1,"deliveryId":"11111111-1111-4111-8111-111111111111","purpose":"application","route":"command","commandUuid":"22222222-2222-4222-8222-222222222222","bundleIdentifier":"com.example.app","expectedVersion":"1.0","packageSha256":"` + hex.EncodeToString(base.PackageSHA256[:]) + `","sessionId":"` + f.session.ID + `"}`
	insert := func(data string) error {
		_, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES('mdm.application.delivery-requested',$1,$2,$3::jsonb,clock_timestamp())`, f.session.UserID, f.input.EnrolmentID, data)
		return err
	}
	if err := insert(valid); err != nil {
		t.Fatalf("closed fact refused: %v", err)
	}
	for name, data := range map[string]string{
		"package URL":                   valid[:len(valid)-1] + `,"packageUrl":"https://packages.example.test/a.pkg"}`,
		"session and credential":        valid[:len(valid)-1] + `,"agentCredentialId":"33333333-3333-4333-8333-333333333333"}`,
		"command route without command": `{"schemaVersion":1,"deliveryId":"11111111-1111-4111-8111-111111111111","purpose":"application","route":"command","bundleIdentifier":"com.example.app","expectedVersion":"1.0","packageSha256":"00","sessionId":"` + f.session.ID + `"}`,
	} {
		var refused *pgconn.PgError
		if err := insert(data); !errors.As(err, &refused) || refused.ConstraintName != "audit_events_mdm_application_delivery_actor_check" {
			t.Fatalf("%s: insert = %v; want the delivery audit CHECK", name, err)
		}
	}
}

// An agent credential's keys are scoped to that credential: two admitted uses
// of it replay one receipt, while the issuing user's browser session using the
// same key value is a separate requester and queues its own delivery.
func TestDelegatedDeliveryKeyIsScopedToTheCredential(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.observeSupervision(t, false)
	tokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(f.ctx, f.session, apitoken.MintInput{Name: "package fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	in := f.input
	in.IdempotencyKey = "agent-retry-key-0001"
	var receipts []appinstall.Delivery
	var uses []uuid.UUID
	var tokenID string
	for range 2 {
		actor, err := tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/applications")
		if err != nil {
			t.Fatal(err)
		}
		session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.SoftwareManage}}
		ctx := auth.WithAdmittedAgent(f.ctx, session)
		got, err := f.service.Create(ctx, session, in)
		if err != nil {
			t.Fatal(err)
		}
		if len(receipts) == 0 {
			// A different key cannot turn the same admitted grant use into a
			// second command, despite the package still matching its pin.
			other := in
			other.IdempotencyKey = "agent-retry-key-0002"
			if _, err := f.service.Create(ctx, session, other); err == nil {
				t.Fatal("a single agent grant use created another delivery under a different key")
			}
		}
		receipts, uses, tokenID = append(receipts, got), append(uses, actor.UseID), actor.TokenID
	}
	if !reflect.DeepEqual(receipts[0], receipts[1]) || uses[0] == uses[1] {
		t.Fatalf("agent replay = %+v / %+v (uses %s %s); want one receipt across two uses", receipts[0], receipts[1], uses[0], uses[1])
	}
	var user uuid.UUID
	var use *uuid.UUID
	var session *uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT requested_by_user_id,requested_by_session_id,requested_by_agent_use_id FROM mdm_enterprise_application_deliveries WHERE id=$1`, receipts[0].ID).Scan(&user, &session, &use); err != nil {
		t.Fatal(err)
	}
	if user.String() != f.session.UserID || session != nil || use == nil || *use != uses[0] {
		t.Fatalf("agent requester user=%s session=%v use=%v; want the issuer and the first use", user, session, use)
	}
	var credential string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT data->>'agentCredentialId' FROM audit_events WHERE event_type='mdm.application.delivery-requested'`).Scan(&credential); err != nil || credential != tokenID {
		t.Fatalf("agent audit credential = %q %v; want %s", credential, err, tokenID)
	}
	browser, err := f.service.Create(f.ctx, f.session, in)
	if err != nil {
		t.Fatal(err)
	}
	if browser.ID == receipts[0].ID {
		t.Fatal("the issuing user's browser session replayed the agent credential's key")
	}
	if d, c, a, r := deliveryCounts(t, f); d != 2 || c != 2 || a != 2 || r != 2 {
		t.Fatalf("deliveries=%d commands=%d audits=%d receipts=%d; want 2 of each", d, c, a, r)
	}
}

func TestInstallDeliveryFollowsRequesterAccess(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	delivery, err := f.service.Create(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	setRole := func(role string) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, f.session.UserID, role); err != nil {
			t.Fatal(err)
		}
	}
	queue := command.NewPostgresQueue(f.h.ApplicationPool())
	for _, role := range []string{"auditor", "owner"} {
		setRole(role)
		reply, err := queue.ReportAndNext(f.ctx, uuid.MustParse(f.input.EnrolmentID), command.Result{Status: "Idle"})
		if err != nil || reply.Command != nil {
			t.Fatalf("install for %s returned a command or error: %v", role, err)
		}
	}
	if got := readOne(t, f, delivery.ID).Queued.Command; got != "requester-ended" {
		t.Fatalf("queue state = %q", got)
	}
}
