package declarative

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
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type declarationTestEmailOpener map[string]string

func (opener declarationTestEmailOpener) OpenEmailIdentity(_ context.Context, id string, _ brewcrypto.SealedEmailIdentity) ([]byte, error) {
	email, ok := opener[id]
	if !ok {
		return nil, errors.New("contact unavailable")
	}
	return []byte(email), nil
}

func TestDeclarationVariablesExpandAcrossDeclarationTypesAndFailClosed(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx := t.Context()
	var logs bytes.Buffer
	ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))

	const (
		assetOrigin = "https://assets.example.test"
		issuer      = "https://issuer.testdb.invalid"
		emailA      = "fixture-user-a@example.test"
		nameA       = "Fixture User A"
		deviceNameA = "Fixture Mac A"
		departmentA = "Platform Engineering"
		locationA   = "London Lab"
		assetTagA   = "TAG-A-42"
		serialA     = "SN-FIXTURE-A"
		udidA       = "UDID-FIXTURE-A"
		reportValA  = "reported-tier-silver"
		scriptValA  = "script-tier-gold"
		adminValA   = "admin-cohort-alpha"
		adminValB   = "admin-ios-beta"
	)

	pool := f.harness.AdminPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed declaration variable fixture: %v", err)
		}
	}

	const capabilities = `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.useridentity","com.apple.asset.data"],"configurations":["com.apple.configuration.safari.bookmarks"],"management":["com.apple.management.organization-info"]}}}`

	var genA, genB pgtype.UUID
	if err := pool.QueryRow(ctx, `UPDATE mdm_devices
SET operating_system='iOS', os_version='27.2', platform='ios', model_family='iPhone', serial_number=$2, hardware_udid=$3
WHERE device_channel_id=$1 RETURNING authentication_generation`, "operator-device-a", serialA, udidA).Scan(&genA); err != nil || !genA.Valid {
		t.Fatalf("seed target A device: %v", err)
	}
	if err := pool.QueryRow(ctx, `UPDATE mdm_devices
SET operating_system='iOS', os_version='27.2', platform='ios', model_family='iPhone', serial_number='SN-FIXTURE-B', hardware_udid='UDID-FIXTURE-B'
WHERE device_channel_id=$1 RETURNING authentication_generation`, "operator-device-b").Scan(&genB); err != nil || !genB.Valid {
		t.Fatalf("seed target B device: %v", err)
	}
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities=$2::jsonb WHERE id IN ($1,$3)`, f.enrolmentA, capabilities, f.enrolmentB)
	seedCapabilityReport(ctx, t, f.harness, f.enrolmentA)
	seedCapabilityReport(ctx, t, f.harness, f.enrolmentB)

	// Seed acknowledged DeviceInformation DeviceName for target A.
	infoCommandID, infoQueueID := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',$3,clock_timestamp()+interval '1 hour')`, infoCommandID, uuid.NewString(), []byte("<plist/>"))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'acknowledged')`, infoQueueID, f.enrolmentA, infoCommandID)
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload,received_at) VALUES($1,$2,$3,'Acknowledged',$4,clock_timestamp())`, infoQueueID, f.enrolmentA, infoCommandID, []byte("ack"))
	exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation',$3,to_jsonb($4::text),clock_timestamp())`, f.enrolmentA, infoCommandID, inventory.DeviceNamePath, deviceNameA)

	// Seed verified endpoint, device details, and linked directory user + verified contact email for target A.
	endpointA, personA, identityA, contactA := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,'Fixture Mac A','test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, endpointA, f.session.UserID)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'operator-device-a',$2,'verified','verified','{}',$3,clock_timestamp())`, uuid.New(), endpointA, make([]byte, 32))
	exec(`INSERT INTO device_details(device_id,department,location,asset_tag,updated_by_user_id,updated_at) VALUES($1,$2,$3,$4,$5,clock_timestamp())`, endpointA, departmentA, locationA, assetTagA, f.session.UserID)
	exec(`INSERT INTO users(id,state,display_name,display_name_source,display_name_updated_at) VALUES($1,'active',$2,'scim',clock_timestamp())`, personA, nameA)
	// The fixture's sign-in made the connection that issues this identity.
	exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,'fixture-subject-a',$2 FROM oidc_connections`, identityA, personA)
	exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES($1,'fixture-subject-a','fixture-user-a',$2,$3,$4,'fixture-subject-a',true,clock_timestamp(),clock_timestamp())`, uuid.New(), personA, identityA, issuer)
	blindIndex := sha256.Sum256([]byte("fixture-decl-contact-a"))
	exec(`INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id) VALUES($1,$2,1,$3,$4,$5,$6,'verified','oidc',$7)`, contactA, personA, blindIndex[:], bytes.Repeat([]byte{1}, 12), []byte("sealed-email-a"), bytes.Repeat([]byte{2}, 16), identityA)
	exec(`INSERT INTO device_directory_assignments(id,device_id,kind,provider,subject_id,source,verified,assigned_by_user_id,started_at) VALUES($1,$2,'user',$3,'fixture-subject-a','manual',true,$4,clock_timestamp())`, uuid.New(), endpointA, issuer, f.session.UserID)

	// Seed distinct ordinary, scripted and admin-set custom attributes.
	reportAttrID, scriptAttrID, adminAttrID, setID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	publishedAt := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	defDoc, err := json.Marshal(protocol.CustomAttributeDefinitionsV1{
		HashRevision: "brewmdm.custom-attribute-definitions/v1",
		Revision:     1,
		IssuedAt:     publishedAt.Format(time.RFC3339),
		Definitions: []protocol.CustomAttributeDefinitionV1{
			{DefinitionID: reportAttrID.String(), Name: "Reported Tier", ValueType: "string"},
			{DefinitionID: scriptAttrID.String(), Name: "Script Tier", ValueType: "string"},
			{DefinitionID: adminAttrID.String(), Name: "Admin Cohort", ValueType: "string"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO custom_attribute_definition_sets(id,revision,canonical_document,created_by_user_id,created_at,admin_definition_ids) VALUES($1,1,$2,$3,$4,ARRAY[$5::uuid])`, setID, defDoc, f.session.UserID, publishedAt, adminAttrID)
	exec(`UPDATE custom_attribute_state SET current_revision=1 WHERE singleton`)
	exec(`INSERT INTO custom_attribute_scripts(definition_id,revision,script_id,set_id,interpreter,body,interval_seconds,timeout_milliseconds,output_bytes_per_stream,created_at,run_as)
VALUES($1,1,$2,$3,'bash','echo script-tier-gold',900,30000,4096,$4,'root')`, scriptAttrID, uuid.New(), setID, publishedAt)
	collectedAt := publishedAt.Add(time.Hour)
	attributes := customattribute.NewService(f.harness.ApplicationPool())
	report, err := json.Marshal(protocol.CustomAttributeValuesV1{
		HashRevision: "brewmdm.custom-attribute-values/v1", CollectedAt: collectedAt.Format(time.RFC3339),
		Values: []protocol.CustomAttributeValueV1{{DefinitionID: reportAttrID.String(), ValueType: "string", Value: reportValA}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := attributes.Report(ctx, endpointA.String(), report); err != nil {
		t.Fatalf("record ordinary attribute report: %v", err)
	}
	if err := attributes.ApplyScriptResult(ctx, endpointA.String(), customattribute.ScriptResult{
		DefinitionID: scriptAttrID.String(), ScriptRevision: 1, ValueType: "string", Value: scriptValA, StartedAt: collectedAt,
	}); err != nil {
		t.Fatalf("record current typed script result: %v", err)
	}
	exec(`INSERT INTO custom_attribute_admin_values(subject_kind,subject_id,definition_id,endpoint_id,value_type,value,updated_at) VALUES('endpoint',$1,$2,$1,'string',to_jsonb($3::text),$4)`, endpointA, adminAttrID, adminValA, collectedAt)
	exec(`INSERT INTO custom_attribute_admin_values(subject_kind,subject_id,definition_id,enrolment_id,value_type,value,updated_at) VALUES('enrolment',$1,$2,$1,'string',to_jsonb($3::text),$4)`, f.enrolmentB, adminAttrID, adminValB, collectedAt)

	opener := declarationTestEmailOpener{contactA.String(): emailA}
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false, assetOrigin).WithVariableEmailOpener(opener)
	operator := NewOperatorService(f.harness.ApplicationPool(), audit.NewPostgresAppender(), false, assetOrigin).WithHostedAssetCipher(fixtureHostedAssetCipher(t, f.harness))
	if err := engine.Enable(ctx, f.enrolmentA, "test"); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, f.enrolmentB, "test"); err != nil {
		t.Fatal(err)
	}

	reqA := Request{EnrolmentID: f.enrolmentA, Channel: mdmboundary.EnrolmentChannel{NormalisedID: "operator-device-a", DeviceChannelID: "operator-device-a", Type: "device"}, AuthenticationGeneration: uuid.UUID(genA.Bytes)}
	reqB := Request{EnrolmentID: f.enrolmentB, Channel: mdmboundary.EnrolmentChannel{NormalisedID: "operator-device-b", DeviceChannelID: "operator-device-b", Type: "device"}, AuthenticationGeneration: uuid.UUID(genB.Bytes)}

	save := func(t *testing.T, class, kind, id, payload string, target uuid.UUID, asset *OperatorAssetInput) (string, string) {
		t.Helper()
		res, err := operator.Save(ctx, f.session, OperatorSaveRequest{
			DeclarationClass: class, DeclarationType: kind, Identifier: id,
			Payload: []byte(payload), EnrolmentIDs: []string{target.String()}, Asset: asset,
		}, "decl-var-"+id)
		var receipt struct{ DeclarationID string }
		if err != nil || json.Unmarshal(res.Body, &receipt) != nil || receipt.DeclarationID == "" {
			t.Fatalf("save %s (%s): %v", id, kind, err)
		}
		return receipt.DeclarationID, "declaration/" + class + "/" + id
	}

	t.Run("useridentity expands user_name and user_email", func(t *testing.T) {
		const tmpl = `{"FullName":"{{user_name}}","EmailAddress":"{{user_email}}"}`
		const want = `{"FullName":"Fixture User A","EmailAddress":"fixture-user-a@example.test"}`
		declID, ep := save(t, "asset", "com.apple.asset.useridentity", "com.example.identity.vars", tmpl, f.enrolmentA, nil)
		before := operatorEffects(t, f)
		logs.Reset()

		req := reqA
		req.Endpoint = ep
		response, err := engine.Serve(ctx, req)
		var wire struct{ Payload json.RawMessage }
		if err != nil || json.Unmarshal(response.Body, &wire) != nil || !sameDocumentPayload(wire.Payload, want) {
			t.Fatalf("useridentity serve err=%v body=%s", err, string(response.Body))
		}
		// Stored revision keeps the template, no expanded value in DB/audit/logs.
		var stored []byte
		if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT r.payload FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id::text=$1`, declID).Scan(&stored); err != nil || !sameDocumentPayload(stored, tmpl) {
			t.Fatalf("stored useridentity did not retain template: err=%v payload=%s", err, string(stored))
		}
		after := operatorEffects(t, f)
		for _, table := range []string{"mdm_declaration_revisions", "audit_events", "mdm_declaration_operator_receipts"} {
			if before[table] != after[table] {
				t.Errorf("serving useridentity mutated %s", table)
			}
		}
		if strings.Contains(logs.String(), emailA) || strings.Contains(logs.String(), nameA) {
			t.Fatal("serving useridentity logged an expanded value")
		}
	})

	t.Run("organization-info expands device_name, department, location and custom attributes", func(t *testing.T) {
		tmpl := `{"Name":"{{device_name}} - {{department}} ({{location}}) [{{custom_attribute:` + reportAttrID.String() + `}}|{{custom_attribute:` + adminAttrID.String() + `}}]","Email":"{{user_email}}"}`
		want := `{"Name":"` + deviceNameA + ` - ` + departmentA + ` (` + locationA + `) [` + reportValA + `|` + adminValA + `]","Email":"` + emailA + `"}`
		declID, ep := save(t, "management", "com.apple.management.organization-info", "com.example.org.vars", tmpl, f.enrolmentA, nil)
		logs.Reset()

		req := reqA
		req.Endpoint = ep
		response, err := engine.Serve(ctx, req)
		var wire struct{ Payload json.RawMessage }
		if err != nil || json.Unmarshal(response.Body, &wire) != nil || !sameDocumentPayload(wire.Payload, want) {
			t.Fatalf("organization-info serve err=%v body=%s", err, string(response.Body))
		}
		doc, err := operator.ReadProductivityDocument(ctx, f.session, declID)
		if err != nil || !sameDocumentPayload(doc.Payload, tmpl) {
			t.Fatalf("operator readback did not retain template: err=%v", err)
		}
		if strings.Contains(logs.String(), departmentA) || strings.Contains(logs.String(), reportValA) || strings.Contains(logs.String(), adminValA) {
			t.Fatal("serving organization-info logged an expanded value")
		}
	})

	t.Run("organization-info refuses a current script attribute", func(t *testing.T) {
		tmpl := `{"Name":"{{custom_attribute:` + scriptAttrID.String() + `}}"}`
		_, ep := save(t, "management", "com.apple.management.organization-info", "com.example.org.current-script", tmpl, f.enrolmentA, nil)
		logs.Reset()
		req := reqA
		req.Endpoint = ep
		response, err := engine.Serve(ctx, req)
		if !errors.Is(err, errDeclarationVariableUnresolved) || len(response.Body) != 0 {
			t.Fatalf("current script attribute was not refused: err=%v body=%q", err, string(response.Body))
		}
		if strings.Contains(logs.String(), scriptValA) || strings.Contains(logs.String(), "{{") {
			t.Fatal("current script refusal leaked value or template")
		}
	})

	t.Run("agentless enrolment resolves enrolment-scoped admin custom attribute", func(t *testing.T) {
		tmpl := `{"Name":"Cohort {{custom_attribute:` + adminAttrID.String() + `}} ({{serial_number}})"}`
		want := `{"Name":"Cohort ` + adminValB + ` (SN-FIXTURE-B)"}`
		_, ep := save(t, "management", "com.apple.management.organization-info", "com.example.org.ios-admin-attr", tmpl, f.enrolmentB, nil)
		req := reqB
		req.Endpoint = ep
		response, err := engine.Serve(ctx, req)
		var wire struct{ Payload json.RawMessage }
		if err != nil || json.Unmarshal(response.Body, &wire) != nil || !sameDocumentPayload(wire.Payload, want) {
			t.Fatalf("agentless enrolment admin attribute serve err=%v body=%s", err, string(response.Body))
		}
	})

	t.Run("nested fields in configuration declarations expand", func(t *testing.T) {
		const tmpl = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Folder {{asset_tag}}","Bookmarks":[{"Title":"Device {{serial_number}} / {{hardware_udid}}","URL":"https://example.test"}]}]}`
		const want = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Folder TAG-A-42","Bookmarks":[{"Title":"Device SN-FIXTURE-A / UDID-FIXTURE-A","URL":"https://example.test"}]}]}`
		_, ep := save(t, "configuration", "com.apple.configuration.safari.bookmarks", "com.example.bookmarks.nested", tmpl, f.enrolmentA, nil)
		req := reqA
		req.Endpoint = ep
		response, err := engine.Serve(ctx, req)
		var wire struct{ Payload json.RawMessage }
		if err != nil || json.Unmarshal(response.Body, &wire) != nil || !sameDocumentPayload(wire.Payload, want) {
			t.Fatalf("nested bookmark serve err=%v body=%s", err, string(response.Body))
		}
	})

	t.Run("stale script attribute and missing directory link refuse with named reason", func(t *testing.T) {
		exec(`UPDATE custom_attribute_values SET stale=true WHERE device_id=$1 AND definition_id=$2`, endpointA, scriptAttrID)
		t.Cleanup(func() {
			exec(`UPDATE custom_attribute_values SET stale=false WHERE device_id=$1 AND definition_id=$2`, endpointA, scriptAttrID)
		})
		tmpl := `{"Name":"{{custom_attribute:` + scriptAttrID.String() + `}}"}`
		_, ep := save(t, "management", "com.apple.management.organization-info", "com.example.org.stale-script", tmpl, f.enrolmentA, nil)
		logs.Reset()
		req := reqA
		req.Endpoint = ep
		response, err := engine.Serve(ctx, req)
		if err == nil || err.Error() != "declaration-variable-unresolved" || len(response.Body) != 0 {
			t.Fatalf("stale script attribute was not refused: err=%v body=%q", err, string(response.Body))
		}
		if strings.Contains(logs.String(), scriptValA) || strings.Contains(logs.String(), "{{") {
			t.Fatal("stale script refusal leaked value or template")
		}

		// Target B has no linked directory user, so {{user_email}} must refuse.
		_, epEmail := save(t, "asset", "com.apple.asset.useridentity", "com.example.identity.missing-email", `{"FullName":"{{serial_number}}","EmailAddress":"{{user_email}}"}`, f.enrolmentB, nil)
		reqEmail := reqB
		reqEmail.Endpoint = epEmail
		response, err = engine.Serve(ctx, reqEmail)
		if err == nil || err.Error() != "declaration-variable-unresolved" || len(response.Body) != 0 {
			t.Fatalf("missing user_email was not refused: err=%v body=%q", err, string(response.Body))
		}
	})

	t.Run("templated hosted data asset fails closed", func(t *testing.T) {
		const plistTemplate = `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Serial</key><string>{{serial_number}}</string></dict></plist>`
		_, ep := save(t, "asset", "com.apple.asset.data", "com.example.app.config.templated", `{}`, f.enrolmentA, &OperatorAssetInput{
			ContentType: "application/plist",
			Content:     []byte(plistTemplate),
		})
		req := reqA
		req.Endpoint = ep
		response, err := engine.Serve(ctx, req)
		if err == nil || err.Error() != "declaration-variable-unresolved" || len(response.Body) != 0 {
			t.Fatalf("templated data asset was not refused fail-closed: err=%v body=%q", err, string(response.Body))
		}
	})
}
