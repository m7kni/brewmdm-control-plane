package deviceread

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func declarativeReadCommandPayload(token string) []byte {
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"SyncTokens":{"DeclarationsToken":"` + token + `"}}`))
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist><dict><key>CommandUUID</key><string>11111111-1111-4111-8111-111111111111</string><key>Command</key><dict><key>RequestType</key><string>DeclarativeManagement</string><key>Data</key><data>` + encoded + `</data></dict></dict></plist>`)
}

func TestTypedOwnerReadUsesAcceptedPerEnrolmentProjection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	endpoint, enrolment := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES ($1,'typed endpoint','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ('typed-owner-channel','macOS','27.0','macos','Mac',gen_random_uuid())`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,'typed-owner-channel','typed-owner-channel','device',true,true,'topic','magic','aa',1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,'typed-owner-channel',$2,'high','high',$3::jsonb,$4,clock_timestamp())`, uuid.New(), endpoint, string(evidence), digest[:]); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	before, err := service.Device(ctx, browser, endpoint.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range before.MDM.Declarative.Channels[0].DeviceFacts.Items {
		if field.State != "unreported" || field.ObservedAt != nil || field.ReportID != nil {
			t.Fatal("legacy raw data fabricated typed freshness")
		}
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "typed-owner-test"); err != nil {
		t.Fatal(err)
	}
	// Locally constructed signer for the real status mutation boundary.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(243), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(der)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('typed-owner-channel',$1)`, signer[:]); err != nil {
		t.Fatal(err)
	}
	// Source-constructed from pinned Apple scalar/package YAML; no live proof.
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdm.EnrolmentChannel{NormalisedID: "typed-owner-channel", DeviceChannelID: "typed-owner-channel", Type: "device"}, Endpoint: "status", SignerCertificateDER: der, Data: []byte(`{"StatusItems":{"device.operating-system.version":"27.0","package.list":[],"migration-assistant.state":"completed","migration-assistant.report":{"completed-file-count":12,"source-user":"private-source-user","target-user":"private-target-user","errors":["private-diagnostic"]}},"Errors":[],"FullReport":true}`)}); err != nil {
		t.Fatal(err)
	}
	view, err := service.Device(ctx, browser, endpoint.String())
	if err != nil {
		t.Fatal(err)
	}
	channel := view.MDM.Declarative.Channels[0]
	var reportID uuid.UUID
	var observedAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT report_id,observed_at FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='device.operating-system.version'`, enrolment).Scan(&reportID, &observedAt); err != nil {
		t.Fatal(err)
	}
	// A macOS channel is presented as the registered view of the items a Mac
	// subscribes to (version 6), without the iOS-only items.
	if channel.DeviceFacts.SchemaVersion != statusfacts.SchemaVersionV6 || channel.LastReportAt == nil {
		t.Fatal("typed owner transport missing accepted report")
	}
	for _, field := range channel.DeviceFacts.Items {
		if strings.HasPrefix(field.StatusItem, "passcode.") || field.StatusItem == "mdm.is-shared-ipad" || field.StatusItem == "mdm.is-return-to-service" {
			t.Fatalf("a macOS channel read carries the iOS-only item %s", field.StatusItem)
		}
	}
	for _, field := range channel.DeviceFacts.Items {
		if field.StatusItem == "device.operating-system.version" {
			if string(field.Value) != `"27.0"` || field.State != "reported" || field.ObservedAt == nil || field.ReportID == nil || !field.ObservedAt.Equal(observedAt) || *field.ReportID != reportID.String() {
				t.Fatalf("typed OS owner fact=%+v", field)
			}
		}
	}
	encoded, err := json.Marshal(view)
	if strings.Contains(string(encoded), "private-") || strings.Contains(string(encoded), "source-user") || strings.Contains(string(encoded), "target-user") {
		t.Fatal("sensitive Migration Assistant raw report escaped owner read")
	}
	foundProgress := false
	for _, fact := range channel.StatusFacts {
		if fact.Path == declarative.MigrationReportPath {
			var progress declarative.MigrationProgress
			if json.Unmarshal(fact.Value, &progress) != nil || progress.Status != "observed" || progress.CompletedFileCount == nil || *progress.CompletedFileCount != "12" || progress.ErrorCount == nil || *progress.ErrorCount != 1 {
				t.Fatalf("owner progress projection invalid: %s", fact.Value)
			}
			foundProgress = true
		}
	}
	if !foundProgress {
		t.Fatal("owner read omitted migration progress")
	}
	if err != nil || !strings.Contains(string(encoded), `"deviceFacts":{"schemaVersion":6`) {
		t.Fatalf("typed owner JSON missing: %v", err)
	}
}

func TestDriftQueryReportsSentVersusReportedPerChannel(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	deviceID := "declarative-read-device"
	device, user := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users (user_channel_id,device_channel_id) VALUES ('declarative-read-user',$1)`, deviceID); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		id                       uuid.UUID
		normalised, userID, kind string
	}{{device, deviceID, "", "device"}, {user, deviceID + ":declarative-read-user", "declarative-read-user", "user"}} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$3,NULLIF($4,''),$5,'topic','magic','aa',true,1,true)`, row.id, row.normalised, deviceID, row.userID, row.kind); err != nil {
			t.Fatal(err)
		}
	}
	manifest := `{"Declarations":{"Activations":[],"Configurations":[{"Identifier":"com.example.sent","ServerToken":"one"}],"Assets":[],"Management":[]},"DeclarationsToken":"token"}`
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation) VALUES ($1,'token',$2::jsonb,1)`, device, manifest); err != nil {
		t.Fatal(err)
	}
	reportID := uuid.New()
	reported := `{"configurations":[{"identifier":"com.example.sent","server-token":"one","active":true,"valid":"valid"}]}`
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(repeat('00',32),'hex'),(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2))`, reportID, device); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations',$2::jsonb,clock_timestamp(),$3)`, device, reported, reportID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_declaration_status_reports SET enrolment_id=$1 WHERE id=$2`, user, reportID); err == nil {
		t.Fatal("status report must not move across enrolments")
	}
	result := MDMDeclarative{}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = readMDMDeclarative(ctx, tx, deviceID, 10)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if result.Status != "observed" || len(result.Channels) != 2 {
		t.Fatalf("result=%#v", result)
	}
	if result.Channels[0].Drift != "converged" || len(result.Channels[0].Declarations) != 1 || result.Channels[0].Declarations[0].State != "matched" {
		t.Fatalf("device=%#v", result.Channels[0])
	}
	if result.Channels[1].Drift != "unreported" {
		t.Fatalf("user=%#v", result.Channels[1])
	}
}

func TestWithheldManifestReportsUnexpectedNotPending(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	deviceID, enrolmentID := "withheld-manifest-device", uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolmentID, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state (enrolment_id,enabled_by) VALUES ($1,'test')`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	declarationID, revisionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier) VALUES ($1,'configuration','com.apple.configuration.management.test','com.example.assigned')`, declarationID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_revisions (id,declaration_id,payload,payload_digest,server_token) VALUES ($1,$2,'{}'::jsonb,decode(repeat('00',32),'hex'),'')`, revisionID, declarationID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, revisionID, declarationID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments (id,declaration_id,enrolment_id) VALUES ($1,$2,$3)`, uuid.New(), declarationID, enrolmentID); err != nil {
		t.Fatal(err)
	}
	reportID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(repeat('11',32),'hex'),(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2))`, reportID, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations','{"configurations":[{"identifier":"com.example.reported","server-token":"one","active":true,"valid":"valid"}]}'::jsonb,clock_timestamp(),$2)`, enrolmentID, reportID); err != nil {
		t.Fatal(err)
	}
	var result MDMDeclarative
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = readMDMDeclarative(ctx, tx, deviceID, 10)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(result.Channels) != 1 || !result.Channels[0].ManifestWithheld || result.Channels[0].Drift != "drifting" || len(result.Channels[0].Declarations) != 1 || result.Channels[0].Declarations[0].State != "unexpected" {
		t.Fatalf("withheld result=%#v", result)
	}
}

func TestDeclarativeReadProjectsReceiptsFactsAndPreSyncState(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	deviceID, enrolmentID := "declarative-read-receipt-device", uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolmentID, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state (enrolment_id,enabled_by) VALUES ($1,'owner')`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	queuedToken := strings.Repeat("a", 64)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation) VALUES ($1,$2,$3::jsonb,1)`, enrolmentID, queuedToken, `{"Declarations":{"Activations":[],"Configurations":[{"Identifier":"com.example.sent","ServerToken":"sent-token"}],"Assets":[],"Management":[]},"DeclarationsToken":"`+queuedToken+`"}`); err != nil {
		t.Fatal(err)
	}
	commandID, queueID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,'11111111-1111-4111-8111-111111111111','DeclarativeManagement',$2,clock_timestamp()+interval '1 hour')`, commandID, declarativeReadCommandPayload(queuedToken)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue (id,enrolment_id,command_id,queue_position,state) VALUES ($1,$2,$3,1,'failed')`, queueID, enrolmentID, commandID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_command_results (queue_id,enrolment_id,command_id,status,raw_payload) VALUES ($1,$2,$3,'Error','result')`, queueID, enrolmentID, commandID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_command_queue_alarms (queue_id,alarm_kind) VALUES ($1,'routing')`, queueID); err != nil {
		t.Fatal(err)
	}
	noAlarmCommandID, noAlarmQueueID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,'22222222-2222-4222-8222-222222222222','DeclarativeManagement',$2,clock_timestamp()+interval '1 hour')`, noAlarmCommandID, declarativeReadCommandPayload(queuedToken)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue (id,enrolment_id,command_id,queue_position,state) VALUES ($1,$2,$3,2,'queued')`, noAlarmQueueID, enrolmentID, noAlarmCommandID); err != nil {
		t.Fatal(err)
	}
	reportID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(repeat('22',32),'hex'),(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2))`, reportID, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations','{"configurations":[{"identifier":"com.example.sent","server-token":"reported-token","active":true,"valid":"valid"}]}'::jsonb,clock_timestamp(),$2),($1,'management.client-capabilities','management.client-capabilities','{"supported":true}'::jsonb,clock_timestamp(),$2)`, enrolmentID, reportID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_inventory_facts (enrolment_id,command_id,request_type,path,value,observed_at) VALUES ($1,$2,'ProfileList','ProfileList/ProfileList/0/PayloadUUID','"profile-id"'::jsonb,clock_timestamp())`, enrolmentID, commandID); err != nil {
		t.Fatal(err)
	}
	var result MDMDeclarative
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = readMDMDeclarative(ctx, tx, deviceID, 10)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	channel := result.Channels[0]
	if !channel.Enabled || channel.EnabledAt == nil || channel.EnabledBy == nil || *channel.EnabledBy != "owner" || !channel.SupervisionKnown || channel.Supervised == nil || !*channel.Supervised || channel.PreSyncRefusal.Refused {
		t.Fatalf("channel state=%#v", channel)
	}
	if len(channel.Receipts) != 2 {
		t.Fatalf("receipts=%#v", channel.Receipts)
	}
	var failed, noAlarm *MDMDeclarativeReceipt
	for index := range channel.Receipts {
		receipt := &channel.Receipts[index]
		switch receipt.CommandUUID {
		case "11111111-1111-4111-8111-111111111111":
			failed = receipt
		case "22222222-2222-4222-8222-222222222222":
			noAlarm = receipt
		}
	}
	if failed == nil || failed.QueueID != queueID.String() || failed.QueueStage != "failed" || failed.ResultStage == nil || *failed.ResultStage != "Error" || failed.ReceivedAt == nil || failed.FailureStage == nil || *failed.FailureStage != "routing" || noAlarm == nil || noAlarm.QueueID != noAlarmQueueID.String() || noAlarm.FailureStage != nil || noAlarm.ResultStage != nil || noAlarm.ReceivedAt != nil {
		t.Fatalf("receipts=%#v", channel.Receipts)
	}
	if len(channel.StatusFacts) != 2 || channel.StatusFacts[0].Path != "management.client-capabilities" || channel.StatusFacts[0].Source != "management.client-capabilities" || len(channel.InventoryFacts) != 1 || channel.InventoryFacts[0].Source != "ProfileList" || channel.InventoryFacts[0].ObservedAt.IsZero() {
		t.Fatalf("status=%#v inventory=%#v", channel.StatusFacts, channel.InventoryFacts)
	}
	if len(channel.Declarations) != 1 || channel.Declarations[0].Identifier != "com.example.sent" || channel.Declarations[0].State != "stale-token" {
		t.Fatalf("declarations=%#v", channel.Declarations)
	}
	// The device-reported management.declarations fact keeps its other fields but
	// never its server token, and no server token reaches the marshalled channel.
	encoded, err := json.Marshal(channel)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sent-token", "reported-token", "server-token", queuedToken, "declarationsToken", "queuedToken"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("marshalled channel exposes %q: %s", secret, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"identifier":"com.example.sent"`) {
		t.Fatalf("redaction removed the rest of the reported fact: %s", encoded)
	}
}

func TestDeclarativeReadDerivesDisabledAndCheckedOutPreSyncRefusal(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name    string
		prepare string
		want    string
	}{
		{name: "disabled", prepare: `UPDATE mdm_enrolments SET enabled=false, token_update_tally=0, topic=NULL, push_magic=NULL, token_hex=NULL WHERE id=$1`, want: "not-enabled"},
		{name: "checked out", prepare: `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, want: "checked-out"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			t.Parallel()
			harness := startDeviceReadHarness(t)
			ctx := context.Background()
			deviceID, enrolmentID := "declarative-read-refusal-"+strings.ReplaceAll(candidate.name, " ", "-"), uuid.New()
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, deviceID); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolmentID, deviceID); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state (enrolment_id,enabled_by) VALUES ($1,'owner')`, enrolmentID); err != nil {
				t.Fatal(err)
			}
			token := strings.Repeat("a", 64)
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation) VALUES ($1,$2,$3::jsonb,1)`, enrolmentID, token, `{"Declarations":{"Activations":[],"Configurations":[],"Assets":[],"Management":[]},"DeclarationsToken":"`+token+`"}`); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, candidate.prepare, enrolmentID); err != nil {
				t.Fatal(err)
			}
			var result MDMDeclarative
			if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				var err error
				result, err = readMDMDeclarative(ctx, tx, deviceID, 10)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if len(result.Channels) != 1 || !result.Channels[0].Enabled || !result.Channels[0].PreSyncRefusal.Refused || result.Channels[0].PreSyncRefusal.Reason == nil || *result.Channels[0].PreSyncRefusal.Reason != candidate.want {
				t.Fatalf("result=%#v", result)
			}
		})
	}
}

func TestDeclarativeReadRefusesAccumulatedDisjointStatusFactsBeyondBudget(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	deviceID, enrolmentID := "declarative-read-budget-device", uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolmentID, deviceID); err != nil {
		t.Fatal(err)
	}
	reportID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(repeat('33',32),'hex'),(SELECT device.authentication_generation FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$2))`, reportID, enrolmentID); err != nil {
		t.Fatal(err)
	}
	value := `{"identifier":"` + strings.Repeat("x", 32000) + `"}`
	rows := maximumDeclarativeReadBytes/len(value) + 1
	for index := range rows {
		path := fmt.Sprintf("package.list[fact-%03d]", index)
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'package.list',$2,$3::jsonb,clock_timestamp(),$4)`, enrolmentID, path, value, reportID); err != nil {
			t.Fatal(err)
		}
	}
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := readMDMDeclarative(ctx, tx, deviceID, 1_000)
		return err
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("read error=%v, want ErrUnavailable", err)
	}
}

// A wipe and re-enrolment rotates the device channel's authentication
// generation while the enrolment UUID and its retained status facts survive.
// A declaration report from the earlier generation must read as pending, never
// matched, until the device reports again in the current generation.
func TestDeclarativeReadTreatsEarlierGenerationReportAsPending(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	deviceID, enrolmentID := "declarative-read-reenrol-device", uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, deviceID)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolmentID, deviceID)
	exec(`INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation) VALUES ($1,'token',$2::jsonb,1)`, enrolmentID, `{"Declarations":{"Activations":[],"Configurations":[{"Identifier":"com.example.sent","ServerToken":"one"}],"Assets":[],"Management":[]},"DeclarationsToken":"token"}`)
	reported := `{"configurations":[{"identifier":"com.example.sent","server-token":"one","active":true,"valid":"valid"}]}`
	report := func(digest string, legacy bool) {
		t.Helper()
		reportID := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(repeat($3,32),'hex'),(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$4 AND NOT $5))`, reportID, enrolmentID, digest, deviceID, legacy)
		exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrolmentID)
		exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'management.declarations','management.declarations',$2::jsonb,clock_timestamp(),$3)`, enrolmentID, reported, reportID)
	}
	read := func() MDMDeclarativeChannel {
		t.Helper()
		var result MDMDeclarative
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			result, err = readMDMDeclarative(ctx, tx, deviceID, 10)
			return err
		}); err != nil || len(result.Channels) != 1 {
			t.Fatalf("read: %v %#v", err, result)
		}
		return result.Channels[0]
	}
	expect := func(label, drift, state string) {
		t.Helper()
		channel := read()
		if channel.Drift != drift || len(channel.Declarations) != 1 || channel.Declarations[0].State != state {
			t.Fatalf("%s: drift=%q declarations=%#v", label, channel.Drift, channel.Declarations)
		}
	}

	report("aa", false)
	expect("current generation", "converged", "matched")

	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, deviceID)
	expect("after wipe and re-enrolment", "unreported", "pending")

	report("bb", false)
	expect("after a report in the new generation", "converged", "matched")

	exec(`UPDATE mdm_devices SET authentication_generation=NULL WHERE device_channel_id=$1`, deviceID)
	expect("device generation unproven", "unreported", "pending")

	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, deviceID)
	report("cc", true)
	expect("legacy NULL report attribution", "unreported", "pending")
}

// The device tab's raw status list and its report timestamps come from the same
// retained rows as the drift classification, so a report from before a wipe and
// re-enrolment must not appear next to a pending classification. The last full
// report timestamp is retained across partial reports, so only a full report
// written in the current generation may supply it.
func TestDeclarativeReadHidesEarlierGenerationStatusFactsAndReportTimestamps(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	deviceID, enrolmentID := "declarative-read-timestamps-device", uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, deviceID)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolmentID, deviceID)
	// report writes one report in the device's current generation, replaces the
	// retained facts the way a full report does or upserts one the way a partial
	// report does, and advances the ingest cursor.
	report := func(digest string, full bool, path string) {
		t.Helper()
		reportID := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,jsonb_build_object('Errors','[]'::jsonb,'StatusItems','{}'::jsonb,'FullReport',$5::boolean),decode(repeat($3,32),'hex'),(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$4))`, reportID, enrolmentID, digest, deviceID, full)
		if full {
			exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1`, enrolmentID)
		} else {
			exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path=$2`, enrolmentID, path)
		}
		exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,$2,$2,'"fact"'::jsonb,clock_timestamp(),$3)`, enrolmentID, path, reportID)
		exec(`INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at,last_full_report_at) VALUES ($1,$2,clock_timestamp(),CASE WHEN $3::boolean THEN clock_timestamp() END)
ON CONFLICT (enrolment_id) DO UPDATE SET last_report_id=EXCLUDED.last_report_id,last_report_at=EXCLUDED.last_report_at,last_full_report_at=COALESCE(EXCLUDED.last_full_report_at,mdm_declaration_status_ingest.last_full_report_at)`, enrolmentID, reportID, full)
		exec(`UPDATE mdm_declaration_status_ingest SET authentication_generation=(SELECT authentication_generation FROM mdm_declaration_status_reports WHERE id=$2),manifest_recompute_failed_at=CASE WHEN $3='aa' THEN clock_timestamp() END WHERE enrolment_id=$1`, enrolmentID, reportID, digest)
	}
	read := func() MDMDeclarativeChannel {
		t.Helper()
		var result MDMDeclarative
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			result, err = readMDMDeclarative(ctx, tx, deviceID, 10)
			return err
		}); err != nil || len(result.Channels) != 1 {
			t.Fatalf("read: %v %#v", err, result)
		}
		return result.Channels[0]
	}
	expect := func(label string, facts int, lastReport, lastFull bool) {
		t.Helper()
		channel := read()
		if (channel.ManifestRecomputeFailed != nil) != (label == "current generation full report") {
			t.Fatalf("%s: failure timestamp=%v", label, channel.ManifestRecomputeFailed)
		}
		if len(channel.StatusFacts) != facts || (channel.LastReportAt != nil) != lastReport || (channel.LastFullReportAt != nil) != lastFull {
			t.Fatalf("%s: facts=%d lastReportAt=%v lastFullReportAt=%v, want facts=%d lastReport=%v lastFull=%v", label, len(channel.StatusFacts), channel.LastReportAt, channel.LastFullReportAt, facts, lastReport, lastFull)
		}
	}

	report("aa", true, "device.model.family")
	expect("current generation full report", 1, true, true)
	if got := read().ManifestEvaluationKind; got != nil {
		t.Fatalf("legacy marker was assigned an outcome: %v", got)
	}
	for _, kind := range []string{"stale-answer", "evaluation-failed"} {
		exec(`INSERT INTO mdm_declarative_manifest_diagnostics(enrolment_id,authentication_generation,marked_at,kind)
SELECT enrolment_id, authentication_generation, manifest_recompute_failed_at, $2 FROM mdm_declaration_status_ingest WHERE enrolment_id=$1
ON CONFLICT (enrolment_id) DO UPDATE SET kind=EXCLUDED.kind`, enrolmentID, kind)
		if got := read().ManifestEvaluationKind; got == nil || *got != kind {
			t.Fatalf("read did not distinguish manifest outcome %s: %v", kind, got)
		}
	}

	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, deviceID)
	expect("after wipe and re-enrolment", 0, false, false)
	if got := read().ManifestEvaluationKind; got != nil {
		t.Fatalf("previous generation outcome leaked through: %v", got)
	}

	report("bb", false, "device.model.identifier")
	expect("partial report in the new generation", 1, true, false)

	report("cc", true, "device.operating-system.version")
	expect("full report in the new generation", 1, true, true)

	exec(`UPDATE mdm_devices SET authentication_generation=NULL WHERE device_channel_id=$1`, deviceID)
	expect("device generation unproven", 0, false, false)
}
