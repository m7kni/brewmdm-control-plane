//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/micromdm/plist"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type commandTestEmailOpener map[string]string

func (opener commandTestEmailOpener) OpenEmailIdentity(_ context.Context, id string, _ brewcrypto.SealedEmailIdentity) ([]byte, error) {
	email, ok := opener[id]
	if !ok {
		return nil, errors.New("contact unavailable")
	}
	return []byte(email), nil
}

func TestProfileAndAppConfigTemplateDelivery(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var logs bytes.Buffer
	ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))

	const (
		channel    = "template-delivery-mac"
		serial     = `SN & <"Fixture">`
		udid       = "UDID-CMD-01"
		deviceName = "Fixture Mac & Studio"
		userName   = "Fixture Assigned User"
		department = "Core Infra & Ops"
		location   = "Bristol"
		assetTag   = "AST-990"
		attrValue  = "custom-tier-1"
		issuer     = "https://issuer.example.test"
	)

	enrolment := seedQueueEnrolment(ctx, t, h, channel)
	admin := h.AdminPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed command template fixture: %v", err)
		}
	}

	ownerID, endpointID, personID, identityID, attrID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID)
	exec(`UPDATE mdm_devices SET serial_number=$2,hardware_udid=$3,authentication_generation=$4 WHERE device_channel_id=$1`, channel, serial, udid, uuid.New())

	// Seed acknowledged DeviceName inventory fact.
	infoCmdID, infoQueueID := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',$3,clock_timestamp()+interval '1 hour')`, infoCmdID, uuid.NewString(), []byte("<plist/>"))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'acknowledged')`, infoQueueID, enrolment, infoCmdID)
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload,received_at) VALUES($1,$2,$3,'Acknowledged',$4,clock_timestamp())`, infoQueueID, enrolment, infoCmdID, []byte("ack"))
	exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation',$3,to_jsonb($4::text),clock_timestamp())`, enrolment, infoCmdID, inventory.DeviceNamePath, deviceName)

	// Seed verified endpoint, details, directory user, and custom attribute.
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,'Fixture Mac','test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, endpointID, ownerID)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpointID, make([]byte, 32))
	exec(`INSERT INTO device_details(device_id,department,location,asset_tag,updated_by_user_id,updated_at) VALUES($1,$2,$3,$4,$5,clock_timestamp())`, endpointID, department, location, assetTag, ownerID)
	exec(`INSERT INTO users(id,state,display_name,display_name_source,display_name_updated_at) VALUES($1,'active',$2,'scim',clock_timestamp())`, personID, userName)
	exec(`INSERT INTO oidc_connections (singleton,id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,state,created_at,updated_at) VALUES (true,$1,$2,'fixture-client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',$3,'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',false,1,$3,'active',clock_timestamp(),clock_timestamp())`, uuid.New(), issuer, make([]byte, 32))
	exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,'fixture-cmd-subject',$2 FROM oidc_connections`, identityID, personID)
	exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES($1,'fixture-cmd-subject','fixture-cmd-user',$2,$3,$4,'fixture-cmd-subject',true,clock_timestamp(),clock_timestamp())`, uuid.New(), personID, identityID, issuer)
	exec(`INSERT INTO device_directory_assignments(id,device_id,kind,provider,subject_id,source,verified,assigned_by_user_id,started_at) VALUES($1,$2,'user',$3,'fixture-cmd-subject','manual',true,$4,clock_timestamp())`, uuid.New(), endpointID, issuer, ownerID)

	publishedAt := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	defDoc, err := json.Marshal(protocol.CustomAttributeDefinitionsV1{
		HashRevision: "brewmdm.custom-attribute-definitions/v1",
		Revision:     1,
		IssuedAt:     publishedAt.Format(time.RFC3339),
		Definitions:  []protocol.CustomAttributeDefinitionV1{{DefinitionID: attrID.String(), Name: "Tier", ValueType: "string"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO custom_attribute_definition_sets(id,revision,canonical_document,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4)`, uuid.New(), defDoc, ownerID, publishedAt)
	exec(`UPDATE custom_attribute_state SET current_revision=1 WHERE singleton`)
	collectedAt := publishedAt.Add(time.Hour)
	exec(`INSERT INTO custom_attribute_reports(device_id,collected_at,accepted_at) VALUES($1,$2,$2)`, endpointID, collectedAt)
	exec(`INSERT INTO custom_attribute_values(device_id,definition_id,value_type,value,collected_at,accepted_at) VALUES($1,$2,'string',to_jsonb($3::text),$4,$4)`, endpointID, attrID, attrValue, collectedAt)

	queue := NewPostgresQueue(h.ApplicationPool())

	enqueueWithUUID := func(t *testing.T, target uuid.UUID, requestType, cmdUUID string, raw []byte) string {
		t.Helper()
		cmdID := uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 day')`, cmdID, cmdUUID, requestType, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'queued')`, uuid.New(), target, cmdID); err != nil {
			t.Fatal(err)
		}
		return cmdUUID
	}
	enqueueRaw := func(t *testing.T, target uuid.UUID, requestType string, raw []byte) string {
		t.Helper()
		return enqueueWithUUID(t, target, requestType, uuid.NewString(), raw)
	}

	t.Run("InstallProfile expands variables with XML escaping and preserves stored template", func(t *testing.T) {
		profileTemplate := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadIdentifier</key><string>com.example.template</string>
<key>PayloadUUID</key><string>11111111-1111-4111-8111-111111111111</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadDisplayName</key><string>Profile for {{device_name}}</string>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.example.managedapp</string>
<key>PayloadIdentifier</key><string>com.example.managedapp.prefs</string>
<key>PayloadUUID</key><string>22222222-2222-4222-8222-222222222222</string>
<key>PayloadVersion</key><integer>1</integer>
<key>Serial</key><string>{{serial_number}}</string>
<key>UDID</key><string>{{hardware_udid}}</string>
<key>AssignedUser</key><string>{{user_name}}</string>
<key>Department</key><string>{{department}}</string>
<key>Location</key><string>{{location}}</string>
<key>AssetTag</key><string>{{asset_tag}}</string>
<key>Tier</key><string>{{custom_attribute:` + attrID.String() + `}}</string>
</dict></array>
</dict></plist>`)
		cmdUUID := uuid.NewString()
		rawCmd, err := plist.Marshal(map[string]any{
			"CommandUUID": cmdUUID,
			"Command":     map[string]any{"RequestType": "InstallProfile", "Payload": profileTemplate},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '1 day')`, uuid.New(), cmdUUID, rawCmd); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,id,(SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'queued' FROM mdm_commands WHERE command_uuid=$3`, uuid.New(), enrolment, cmdUUID); err != nil {
			t.Fatal(err)
		}
		logs.Reset()
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmdUUID {
			t.Fatalf("ReportAndNext InstallProfile = %+v, %v", reply, err)
		}
		var wire struct {
			CommandUUID string
			Command     struct {
				RequestType string
				Payload     []byte
			}
		}
		if err := plist.Unmarshal(reply.Body, &wire); err != nil {
			t.Fatalf("unmarshal delivered InstallProfile: %v", err)
		}
		var parsed struct {
			PayloadDisplayName string           `plist:"PayloadDisplayName"`
			PayloadContent     []map[string]any `plist:"PayloadContent"`
		}
		if err := plist.Unmarshal(wire.Command.Payload, &parsed); err != nil {
			t.Fatalf("unmarshal expanded profile XML: %v", err)
		}
		if parsed.PayloadDisplayName != "Profile for "+deviceName {
			t.Fatalf("PayloadDisplayName = %q, want %q", parsed.PayloadDisplayName, "Profile for "+deviceName)
		}
		inner := parsed.PayloadContent[0]
		for key, want := range map[string]string{
			"Serial":       serial,
			"UDID":         udid,
			"AssignedUser": userName,
			"Department":   department,
			"Location":     location,
			"AssetTag":     assetTag,
			"Tier":         attrValue,
		} {
			if got, _ := inner[key].(string); got != want {
				t.Fatalf("profile field %s = %q, want %q", key, got, want)
			}
		}
		// Stored command and Reply.Command.Raw keep the template, never expanded values.
		if !bytes.Equal(reply.Command.Raw, rawCmd) {
			t.Fatal("Reply.Command.Raw did not retain the stored template")
		}
		var stored []byte
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1`, cmdUUID).Scan(&stored); err != nil || !bytes.Equal(stored, rawCmd) {
			t.Fatalf("mdm_commands.raw_payload changed: err=%v", err)
		}
		if strings.Contains(logs.String(), department) || strings.Contains(logs.String(), assetTag) {
			t.Fatal("profile delivery logged expanded values")
		}
		// Acknowledge to clear in-flight state for subsequent subtests.
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: cmdUUID, Status: "Acknowledged", Raw: []byte(`<plist version="1.0"><dict><key>Status</key><string>Acknowledged</string></dict></plist>`)}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("unresolved InstallProfile parks with named reason and sends no placeholder", func(t *testing.T) {
		badProfile := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string><key>PayloadIdentifier</key><string>com.example.bad</string><key>PayloadUUID</key><string>33333333-3333-4333-8333-333333333333</string><key>PayloadVersion</key><integer>1</integer><key>PayloadDisplayName</key><string>{{unknown_var}}</string><key>PayloadContent</key><array/></dict></plist>`)
		cmdUUID := uuid.NewString()
		rawCmd, err := plist.Marshal(map[string]any{
			"CommandUUID": cmdUUID,
			"Command":     map[string]any{"RequestType": "InstallProfile", "Payload": badProfile},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '1 day')`, uuid.New(), cmdUUID, rawCmd); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,id,(SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'queued' FROM mdm_commands WHERE command_uuid=$3`, uuid.New(), enrolment, cmdUUID); err != nil {
			t.Fatal(err)
		}
		logs.Reset()
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command != nil || len(reply.Body) != 0 {
			t.Fatalf("unresolved InstallProfile was delivered: reply=%+v err=%v", reply, err)
		}
		var state, reason string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state,COALESCE(q.park_reason,'') FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, cmdUUID).Scan(&state, &reason); err != nil || state != "parked" || reason != "profile-variable-unresolved" {
			t.Fatalf("unresolved profile queue row = state:%q reason:%q err:%v", state, reason, err)
		}
		if !strings.Contains(logs.String(), "profile-variable-unresolved") || strings.Contains(logs.String(), "{{") {
			t.Fatalf("park diagnostic missing reason or leaked template: %s", logs.String())
		}
	})

	t.Run("Settings ApplicationConfiguration expands Configuration and parks when unresolved", func(t *testing.T) {
		settingsCmd := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CommandUUID</key><string>00000000-0000-4000-8000-000000000001</string>
<key>Command</key><dict>
<key>RequestType</key><string>Settings</string>
<key>Settings</key><array><dict>
<key>Item</key><string>ApplicationConfiguration</string>
<key>Identifier</key><string>com.example.app</string>
<key>Configuration</key><dict>
<key>Serial</key><string>{{serial_number}}</string>
<key>Department</key><string>{{department}}</string>
<key>Nested</key><dict><key>Asset</key><string>{{asset_tag}}</string></dict>
</dict>
</dict></array>
</dict>
</dict></plist>`)
		cmdUUID := enqueueRaw(t, enrolment, "Settings", settingsCmd)
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmdUUID {
			t.Fatalf("Settings ApplicationConfiguration reply = %+v, %v", reply, err)
		}
		var wire struct {
			Command struct {
				Settings []struct {
					Item          string         `plist:"Item"`
					Identifier    string         `plist:"Identifier"`
					Configuration map[string]any `plist:"Configuration"`
				} `plist:"Settings"`
			} `plist:"Command"`
		}
		if err := plist.Unmarshal(reply.Body, &wire); err != nil || len(wire.Command.Settings) != 1 {
			t.Fatalf("unmarshal expanded Settings: %v", err)
		}
		cfg := wire.Command.Settings[0].Configuration
		if cfg["Serial"] != serial || cfg["Department"] != department || cfg["Nested"].(map[string]any)["Asset"] != assetTag {
			t.Fatalf("expanded ApplicationConfiguration = %#v", cfg)
		}
		if !bytes.Equal(reply.Command.Raw, settingsCmd) {
			t.Fatal("Settings stored template was modified")
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: cmdUUID, Status: "Acknowledged", Raw: []byte(`<plist version="1.0"><dict><key>Status</key><string>Acknowledged</string></dict></plist>`)}); err != nil {
			t.Fatal(err)
		}

		// Unresolved variable in InstallApplication Configuration parks cleanly.
		badInstallApp := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>00000000-0000-4000-8000-000000000002</string><key>Command</key><dict><key>RequestType</key><string>InstallApplication</string><key>iTunesStoreID</key><integer>123456</integer><key>Configuration</key><dict><key>Email</key><string>{{user_email}}</string></dict></dict></dict></plist>`)
		badUUID := enqueueRaw(t, enrolment, "InstallApplication", badInstallApp)
		reply, err = queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command != nil || len(reply.Body) != 0 {
			t.Fatalf("unresolved InstallApplication Configuration was sent: %+v %v", reply, err)
		}
		var state, reason string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state,COALESCE(q.park_reason,'') FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, badUUID).Scan(&state, &reason); err != nil || state != "parked" || reason != "app-config-variable-unresolved" {
			t.Fatalf("unresolved app config queue row = state:%q reason:%q err:%v", state, reason, err)
		}
	})

	t.Run("script takeover requires a current success and a schema display slot", func(t *testing.T) {
		marker := "{{custom_attribute:" + attrID.String() + "}}"
		profile := func(extra string) string {
			t.Helper()
			raw := []byte(`<plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string>
<key>PayloadIdentifier</key><string>com.example.display</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadUUID</key><string>` + uuid.NewString() + `</string>
<key>PayloadDisplayName</key><string>Tier: ` + marker + `</string><key>PayloadContent</key><array>` + extra + `</array></dict></plist>`)
			cmdUUID := uuid.NewString()
			cmd, err := plist.Marshal(map[string]any{"CommandUUID": cmdUUID, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": raw}})
			if err != nil {
				t.Fatal(err)
			}
			return enqueueWithUUID(t, enrolment, "InstallProfile", cmdUUID, cmd)
		}
		park := func(id, want string) {
			t.Helper()
			reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
			if err != nil || reply.Command != nil || len(reply.Body) != 0 {
				t.Fatalf("expected no command, got %d bytes: %v", len(reply.Body), err)
			}
			var reason string
			if err := admin.QueryRow(ctx, `SELECT q.park_reason FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1 AND q.state='parked'`, id).Scan(&reason); err != nil || reason != want {
				t.Fatalf("park reason = %q, %v; want %q", reason, err, want)
			}
		}
		// Stop the real send after the old ordinary value has been expanded and
		// the in-flight update staged. Publication wins before the final fence.
		previous := enqueueRaw(t, enrolment, "Settings", []byte(`<plist version="1.0"><dict><key>Command</key><dict><key>RequestType</key><string>Settings</string><key>Settings</key><array/></dict></dict></plist>`))
		first, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || first.Command == nil || first.Command.UUID != previous {
			t.Fatalf("preceding command not delivered: %v", err)
		}
		racingID := profile("")
		if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION pause_profile_send() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN PERFORM pg_advisory_xact_lock(hashtextextended('fixture.profile.send',0)); RETURN NEW; END $$;
		CREATE TRIGGER pause_profile_send AFTER UPDATE ON mdm_enrolment_queue FOR EACH ROW
		WHEN (NEW.state='in_flight') EXECUTE FUNCTION pause_profile_send()`); err != nil {
			t.Fatal(err)
		}
		publisher, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = publisher.Rollback(ctx) }()
		if _, err := publisher.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('fixture.profile.send',0))`); err != nil {
			t.Fatal(err)
		}
		var prior Reply
		done := make(chan error, 1)
		go func() {
			var pollErr error
			prior, pollErr = queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: previous, Status: "Acknowledged", Raw: []byte(`<plist version="1.0"><dict><key>Status</key><string>Acknowledged</string></dict></plist>`)})
			done <- pollErr
		}()
		awaitVerificationWaiter(ctx, t, admin, publisher.Conn().PgConn().PID(), done, "profile send")
		if _, err := publisher.Exec(ctx, `UPDATE custom_attribute_state SET current_revision=current_revision+1 WHERE singleton`); err != nil {
			t.Fatal(err)
		}
		takeover := collectedAt.Add(time.Minute)
		revised, err := protocol.DecodeCustomAttributeDefinitionsV1(defDoc)
		if err != nil {
			t.Fatal(err)
		}
		revised.Revision, revised.IssuedAt = 2, takeover.Format(time.RFC3339)
		document, err := json.Marshal(revised)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := publisher.Exec(ctx, `INSERT INTO custom_attribute_definition_sets(id,revision,canonical_document,created_by_user_id,created_at) VALUES($1,2,$2,$3,$4)`, uuid.New(), document, ownerID, takeover); err != nil {
			t.Fatal(err)
		}
		if _, err := publisher.Exec(ctx, `INSERT INTO custom_attribute_scripts(definition_id,revision,script_id,set_id,interpreter,body,interval_seconds,timeout_milliseconds,output_bytes_per_stream,created_at,run_as)
			SELECT $1,1,$2,id,'bash','fixture',900,30000,4096,$3,'root' FROM custom_attribute_definition_sets WHERE revision=2`, attrID, uuid.New(), takeover); err != nil {
			t.Fatal(err)
		}
		if err := publisher.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil || prior.Command != nil || len(prior.Body) != 0 {
			t.Fatalf("superseded send returned %d bytes: %v", len(prior.Body), err)
		}
		var history int
		var raw []byte
		if err := admin.QueryRow(ctx, `SELECT count(*) OVER (),r.raw_payload FROM mdm_command_result_history r JOIN mdm_enrolment_queue q ON q.id=r.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, previous).Scan(&history, &raw); err != nil || history != 1 || !bytes.Contains(raw, []byte("Acknowledged")) {
			t.Fatalf("incoming result not reconsidered intact exactly once: rows=%d err=%v", history, err)
		}
		var parked bool
		if err := admin.QueryRow(ctx, `SELECT q.state='parked' AND q.park_reason='profile-variable-unresolved' AND q.attempts=0 AND q.sent_at IS NULL FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, racingID).Scan(&parked); err != nil || !parked {
			t.Fatalf("send was not rolled back and reconsidered: %v", err)
		}
		park(profile(""), "profile-variable-unresolved")
		const reading = "Studio & Lab"
		attributes := customattribute.NewService(h.ApplicationPool())
		if err := attributes.ApplyScriptResult(ctx, endpointID.String(), customattribute.ScriptResult{DefinitionID: attrID.String(), ScriptRevision: 1, ValueType: "string", Value: reading, StartedAt: collectedAt.Add(2 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		id := profile("")
		// A writer still in flight must not stall the poll or consume its send.
		busy, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = busy.Rollback(ctx) }()
		if _, err := busy.Exec(ctx, `SELECT current_revision FROM custom_attribute_state WHERE singleton FOR UPDATE`); err != nil {
			t.Fatal(err)
		}
		logs.Reset()
		bounded, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		refused, err := queue.ReportAndNext(bounded, enrolment, Result{Status: "Idle"})
		if !errors.Is(err, customattribute.ErrUnavailable) || refused.Command != nil || len(refused.Body) != 0 || !strings.Contains(logs.String(), "custom attribute publication still busy") {
			t.Fatalf("busy publication did not refuse visibly: %v", err)
		}
		if err := busy.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var queued bool
		if err := admin.QueryRow(ctx, `SELECT q.state='queued' AND q.attempts=0 AND q.sent_at IS NULL FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, id).Scan(&queued); err != nil || !queued {
			t.Fatalf("busy publication consumed the send: %v", err)
		}
		// Reverse the race: a deferred trigger pauses COMMIT after the final
		// check. A publisher must not take the singleton until the send commits.
		if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER pause_profile_send ON mdm_enrolment_queue;
		CREATE CONSTRAINT TRIGGER pause_profile_commit AFTER UPDATE ON mdm_enrolment_queue
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.state='in_flight') EXECUTE FUNCTION pause_profile_send()`); err != nil {
			t.Fatal(err)
		}
		commitBarrier, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = commitBarrier.Rollback(ctx) }()
		if _, err := commitBarrier.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('fixture.profile.send',0))`); err != nil {
			t.Fatal(err)
		}
		var reply Reply
		go func() {
			var pollErr error
			reply, pollErr = queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
			done <- pollErr
		}()
		awaitVerificationWaiter(ctx, t, admin, commitBarrier.Conn().PgConn().PID(), done, "profile commit")
		_, err = admin.Exec(ctx, `SELECT current_revision FROM custom_attribute_state WHERE singleton FOR NO KEY UPDATE NOWAIT`)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("publisher could interleave with send commit: %v", err)
		}
		if err := commitBarrier.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil || reply.Command == nil || reply.Command.UUID != id {
			t.Fatalf("display not delivered: %v", err)
		}
		var wire installProfileCommandEnvelope
		if err := plist.Unmarshal(reply.Body, &wire); err != nil {
			t.Fatal(err)
		}
		var delivered struct{ PayloadDisplayName string }
		if err := plist.Unmarshal(wire.Command.Payload, &delivered); err != nil || delivered.PayloadDisplayName != "Tier: "+reading {
			t.Fatalf("display = %q, %v", delivered.PayloadDisplayName, err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: id, Status: "Acknowledged", Raw: []byte(`<plist version="1.0"><dict><key>Status</key><string>Acknowledged</string></dict></plist>`)}); err != nil {
			t.Fatal(err)
		}
		// The same variable already appeared in the permitted display slot.
		park(profile(`<dict><key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string>
<key>Services</key><dict><key>Accessibility</key><array><dict><key>IdentifierType</key><string>path</string>
<key>Identifier</key><string>/Applications/`+marker+`</string></dict></array></dict></dict>`), "profile-variable-unresolved")
		for _, key := range []string{"Command", "Unknown", "PayloadDisplayName"} {
			park(profile(`<dict><key>PayloadType</key><string>com.example.preferences</string><key>`+key+`</key><string>`+marker+`</string></dict>`), "profile-variable-unresolved")
		}
		app := []byte(`<plist version="1.0"><dict><key>Command</key><dict><key>RequestType</key><string>InstallApplication</string><key>Configuration</key><dict><key>PayloadDisplayName</key><string>` + marker + `</string></dict></dict></dict></plist>`)
		park(enqueueRaw(t, enrolment, "InstallApplication", app), "app-config-variable-unresolved")
	})

	t.Run("user_email resolves in InstallProfile and InstallApplication when directory email is linked", func(t *testing.T) {
		const email = "fixture-cmd-user@example.test"
		contactID := uuid.New()
		blindIndex := sha256.Sum256([]byte("fixture-cmd-contact"))
		exec(`INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id) VALUES($1,$2,1,$3,$4,$5,$6,'verified','oidc',$7)`, contactID, personID, blindIndex[:], bytes.Repeat([]byte{3}, 12), []byte("sealed-cmd-email"), bytes.Repeat([]byte{4}, 16), identityID)

		emailQueue := NewPostgresQueue(h.ApplicationPool()).WithVariableEmailOpener(commandTestEmailOpener{contactID.String(): email})
		installApp := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>00000000-0000-4000-8000-000000000003</string><key>Command</key><dict><key>RequestType</key><string>InstallApplication</string><key>iTunesStoreID</key><integer>123456</integer><key>Configuration</key><dict><key>UserEmail</key><string>{{user_email}}</string><key>UserName</key><string>{{user_name}}</string></dict></dict></dict></plist>`)
		cmdUUID := enqueueRaw(t, enrolment, "InstallApplication", installApp)
		logs.Reset()
		reply, err := emailQueue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmdUUID {
			t.Fatalf("InstallApplication with user_email = %+v, %v", reply, err)
		}
		var wire struct {
			Command struct {
				Configuration map[string]any `plist:"Configuration"`
			} `plist:"Command"`
		}
		if err := plist.Unmarshal(reply.Body, &wire); err != nil {
			t.Fatalf("unmarshal InstallApplication: %v", err)
		}
		if wire.Command.Configuration["UserEmail"] != email || wire.Command.Configuration["UserName"] != userName {
			t.Fatalf("InstallApplication Configuration = %#v", wire.Command.Configuration)
		}
		if bytes.Contains(reply.Command.Raw, []byte(email)) || strings.Contains(logs.String(), email) {
			t.Fatal("expanded email leaked into Reply.Command.Raw or logs")
		}
	})
}
