package declarative

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestSafariBookmarkTitleVariables(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx := t.Context()
	var logs bytes.Buffer
	ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)
	operator := newOperatorFixtureService(f)

	const (
		kind         = "com.apple.configuration.safari.bookmarks"
		serialA      = `Fixture "Amber" & Birch`
		serialB      = "Fixture Blue"
		template     = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Links for {{serial_number}} / {{hardware_udid}} / {{asset_tag}}","Bookmarks":[{"Title":"Reference","URL":"https://example.test"}]}]}`
		wantPayloadA = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Links for Fixture \"Amber\" & Birch / Fixture operator-device-a / Fixture Tag A","Bookmarks":[{"Title":"Reference","URL":"https://example.test"}]}]}`
		wantPayloadB = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Links for Fixture Blue / Fixture operator-device-b / Fixture Tag B","Bookmarks":[{"Title":"Reference","URL":"https://example.test"}]}]}`
	)
	seed := func(id uuid.UUID, channel, serial, assetTag string) Request {
		t.Helper()
		var generation pgtype.UUID
		if err := f.harness.AdminPool().QueryRow(ctx, `UPDATE mdm_devices
SET operating_system='iOS', os_version='27.2', platform='ios', model_family='iPhone', serial_number=$2, hardware_udid='Fixture ' || $1
WHERE device_channel_id=$1 RETURNING authentication_generation`, channel, serial).Scan(&generation); err != nil || !generation.Valid {
			t.Fatalf("set up synthetic device facts: %v", err)
		}
		if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments
SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.safari.bookmarks"]}}}'
WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		endpoint := uuid.New()
		exec := func(sql string, args ...any) {
			t.Helper()
			if _, err := f.harness.AdminPool().Exec(ctx, sql, args...); err != nil {
				t.Fatalf("set up linked endpoint metadata: %v", err)
			}
		}
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,'Fixture endpoint ' || $3::text,'test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, endpoint, f.session.UserID, channel)
		exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, make([]byte, 32))
		exec(`INSERT INTO device_details(device_id,asset_tag,updated_by_user_id,updated_at) VALUES($1,$2,$3,clock_timestamp())`, endpoint, assetTag, f.session.UserID)
		seedCapabilityReport(ctx, t, f.harness, id)
		if err := engine.Enable(ctx, id, "test"); err != nil {
			t.Fatalf("enable synthetic enrolment: %v", err)
		}
		// Start at the engine's admitted request boundary, without a signer,
		// device, or network call. The generation is a server-side input.
		return Request{EnrolmentID: id, Channel: mdmboundary.EnrolmentChannel{
			NormalisedID: channel, DeviceChannelID: channel, Type: "device",
		}, AuthenticationGeneration: uuid.UUID(generation.Bytes)}
	}
	a, b := seed(f.enrolmentA, "operator-device-a", serialA, "Fixture Tag A"), seed(f.enrolmentB, "operator-device-b", serialB, "Fixture Tag B")
	save := func(t *testing.T, name, payload string, id uuid.UUID) (string, string) {
		t.Helper()
		request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: kind, Identifier: "com.example." + name,
			Payload: []byte(payload), EnrolmentIDs: []string{id.String()}}
		result, err := operator.Save(ctx, f.session, request, "bookmark-fixture-"+name)
		var receipt struct{ DeclarationID string }
		if err != nil || json.Unmarshal(result.Body, &receipt) != nil || receipt.DeclarationID == "" {
			t.Fatalf("save synthetic declaration: %v", err)
		}
		return receipt.DeclarationID, "declaration/configuration/" + request.Identifier
	}
	declaration, endpoint := save(t, "title-template", template, a.EnrolmentID)
	a.Endpoint, b.Endpoint = endpoint, endpoint
	t.Run("unassigned", func(t *testing.T) {
		if response, err := engine.Serve(ctx, b); !errors.Is(err, ErrDeclarationNotFound) || len(response.Body) != 0 {
			t.Fatal("an unassigned enrolment received a declaration or the wrong refusal")
		}
	})
	if _, err := operator.Assign(ctx, f.session, declaration, b.EnrolmentID.String(), "bookmark-fixture-assign"); err != nil {
		t.Fatalf("assign the same template to the second synthetic target: %v", err)
	}
	before := operatorEffects(t, f)
	for _, test := range []struct {
		name    string
		request Request
		payload string
	}{
		{"first target", a, wantPayloadA},
		{"second target", b, wantPayloadB},
	} {
		t.Run(test.name, func(t *testing.T) {
			var manifest Manifest
			index := test.request
			index.Endpoint = endpointDeclarationItems
			list, err := engine.Serve(ctx, index)
			if err != nil || json.Unmarshal(list.Body, &manifest) != nil || len(manifest.Declarations.Configurations) != 1 {
				t.Fatalf("synthetic declaration not listed: %v", err)
			}
			item := manifest.Declarations.Configurations[0]
			response, err := engine.Serve(ctx, test.request)
			var wire struct {
				Type, Identifier, ServerToken string
				Payload                       json.RawMessage
			}
			if err != nil || json.Unmarshal(response.Body, &wire) != nil || wire.Type != kind ||
				wire.Identifier != item.Identifier || wire.ServerToken != item.ServerToken || item.ServerToken == "" ||
				!sameDocumentPayload(wire.Payload, test.payload) {
				t.Fatal("fetch did not render just the title for the admitted target, with the listed identity and token")
			}
		})
	}
	t.Run("different authentication generation", func(t *testing.T) {
		stale := a
		stale.AuthenticationGeneration = b.AuthenticationGeneration
		if response, err := engine.Serve(ctx, stale); !errors.Is(err, ErrDeclarationNotFound) || len(response.Body) != 0 {
			t.Fatal("a request with a different authentication generation was not refused")
		}
	})
	document, err := operator.ReadProductivityDocument(ctx, f.session, declaration)
	if err != nil || !sameDocumentPayload(document.Payload, template) {
		t.Fatalf("admin readback did not retain the template: %v", err)
	}
	// The declaration-items requests can record manifest contact. No rendered
	// value may appear in the operator, audit, or stored declaration rows.
	after := operatorEffects(t, f)
	for _, table := range []string{"mdm_declaration_revisions", "audit_events", "mdm_declaration_operator_receipts"} {
		if before[table] != after[table] {
			t.Errorf("fetch changed %s", table)
		}
	}

	if strings.Contains(logs.String(), "Fixture ") {
		t.Fatal("fetch logged the synthetic expansion")
	}

	t.Run("custom attribute removed then republished", func(t *testing.T) {
		pool := f.harness.AdminPool()
		exec := func(sql string, args ...any) {
			t.Helper()
			if _, err := pool.Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		var endpointID uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, a.Channel.DeviceChannelID).Scan(&endpointID); err != nil {
			t.Fatal(err)
		}
		attribute := uuid.New()
		base := time.Now().UTC().Add(-6 * time.Hour).Truncate(time.Second)
		publish := func(revision uint64, at time.Time, defined bool) {
			t.Helper()
			set := protocol.CustomAttributeDefinitionsV1{HashRevision: "brewmdm.custom-attribute-definitions/v1", Revision: revision, IssuedAt: at.Format(time.RFC3339)}
			if defined {
				set.Definitions = []protocol.CustomAttributeDefinitionV1{{DefinitionID: attribute.String(), Name: "Fixture label", ValueType: "string"}}
			}
			document, err := json.Marshal(set)
			if err != nil {
				t.Fatal(err)
			}
			exec(`WITH published AS (
	INSERT INTO custom_attribute_definition_sets(id,revision,canonical_document,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5)
	RETURNING revision
)
UPDATE custom_attribute_state SET current_revision=published.revision FROM published WHERE singleton`, uuid.New(), revision, document, f.session.UserID, at)
		}
		report := func(value string, at time.Time) {
			t.Helper()
			exec(`INSERT INTO custom_attribute_reports(device_id,collected_at,accepted_at) VALUES($1,$2,$2)
ON CONFLICT (device_id) DO UPDATE SET collected_at=EXCLUDED.collected_at,accepted_at=EXCLUDED.accepted_at`, endpointID, at)
			exec(`INSERT INTO custom_attribute_values(device_id,definition_id,value_type,value,collected_at,accepted_at) VALUES($1,$2,'string',to_jsonb($3::text),$4,$4)
ON CONFLICT (device_id,definition_id) DO UPDATE SET value=EXCLUDED.value,collected_at=EXCLUDED.collected_at,accepted_at=EXCLUDED.accepted_at`, endpointID, attribute, value, at)
		}
		const titleTemplate = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Label {{custom_attribute:%s}}","Bookmarks":[{"Title":"Reference","URL":"https://example.test"}]}]}`
		const titleWant = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Label %s","Bookmarks":[{"Title":"Reference","URL":"https://example.test"}]}]}`
		_, endpoint := save(t, "republished-attribute", strings.Replace(titleTemplate, "%s", attribute.String(), 1), a.EnrolmentID)
		request := a
		request.Endpoint = endpoint
		serve := func(want string) {
			t.Helper()
			logs.Reset()
			response, err := engine.Serve(ctx, request)
			if want == "" {
				if err == nil || err.Error() != "declaration-variable-unresolved" || len(response.Body) != 0 {
					t.Fatal("a stale or missing attribute value did not return the named refusal and an empty response")
				}
			} else {
				var wire struct{ Payload json.RawMessage }
				if err != nil || json.Unmarshal(response.Body, &wire) != nil || !sameDocumentPayload(wire.Payload, strings.Replace(titleWant, "%s", want, 1)) {
					t.Fatalf("attribute value was not expanded to %q: %v", want, err)
				}
			}
			if strings.Contains(logs.String(), "Blue") || strings.Contains(logs.String(), "Green") {
				t.Fatal("serving logged an expanded attribute value")
			}
		}

		publish(1, base, true)
		report("Blue", base.Add(time.Hour))
		serve("Blue")
		// Removed: no definition, so no value.
		publish(2, base.Add(2*time.Hour), false)
		serve("")
		// Republished under the same id: the report accepted before this
		// publication must not come back as a value.
		publish(3, base.Add(3*time.Hour), true)
		serve("")
		report("Green", base.Add(4*time.Hour))
		serve("Green")
	})
	for _, test := range []struct{ name, payload string }{
		{"unknown", strings.Replace(template, "serial_number", "unlisted_fixture", 1)},
		{"unclosed", strings.Replace(template, "{{serial_number}}", "{{serial_number", 1)},
		{"unverified-link", template},
		{"missing-fact", template},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "missing-fact" {
				if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET serial_number=NULL WHERE device_channel_id=$1`, a.Channel.DeviceChannelID); err != nil {
					t.Fatal(err)
				}
			}
			if test.name == "unverified-link" {
				if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='high',confidence='high' WHERE device_channel_id=$1`, a.Channel.DeviceChannelID); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE device_channel_id=$1`, a.Channel.DeviceChannelID); err != nil {
						t.Error(err)
					}
				})
			}
			_, endpoint := save(t, test.name, test.payload, a.EnrolmentID)
			request := a
			request.Endpoint = endpoint
			logs.Reset()
			response, err := engine.Serve(ctx, request)
			const reason = "declaration-variable-unresolved"
			if err == nil || err.Error() != reason || len(response.Body) != 0 || response.ContentType != "" {
				t.Fatal("unresolved template did not return a named refusal and an empty response")
			}
			if !strings.Contains(logs.String(), reason) || strings.Contains(logs.String(), "Fixture ") || strings.Contains(logs.String(), "{{") {
				t.Fatal("diagnostic omitted the reason or included an input value")
			}
		})
	}
}
