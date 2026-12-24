package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestProductivityAuthoringAllFamiliesPersistAndQualify(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, true)
	ctx := context.Background()
	s := newOperatorFixtureService(f)
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	userA, userB := uuid.New(), uuid.New()
	for i, id := range []uuid.UUID{userA, userB} {
		device := "operator-device-a"
		if i == 1 {
			device = "operator-device-b"
		}
		userChannel := device + "-privacy-user"
		if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, userChannel, device); err != nil {
			t.Fatal(err)
		}
		if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$3,$4,'user','topic','magic','aa',true,1,true)`, id, device+":"+userChannel, device, userChannel); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name, payload string
		user          bool
	}{
		{"intelligence.settings", `{"AllowWritingTools":false}`, false},
		{"external-intelligence.settings", `{"Enabled":false,"AllowedWorkspaceIDs":["workspace"]}`, false},
		{"siri.settings", `{}`, false}, {"keyboard.settings", `{"AllowDictation":false}`, false},
		{"safari.settings", `{"Privacy":{"PermissionDefaults":{"https://example.test":{"OrganizationJustification":"Fixture camera restriction","Camera":"None"}}}}`, true},
		{"safari.bookmarks", `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.bookmarks","Title":"Managed links","Bookmarks":[{"Title":"Example","URL":"https://example.test"}]}]}`, true},
		{"safari.extensions.settings", `{}`, true},
		{"screensharing.connection", `{"ConnectionUUID":"66666666-6666-4666-8666-666666666666","DisplayName":"Fixture screen","HostName":"screen.example.test","DisplayConfiguration":{"DisplayType":"Virtual1"},"AuthenticationCredentialsAssetReference":"com.example.credential-reference-only"}`, false},
		{"screensharing.connection.group", `{"ConnectionGroupUUID":"77777777-7777-4777-8777-777777777777","GroupName":"Fixture screens","Members":["66666666-6666-4666-8666-666666666666"]}`, false},
		{"screensharing.host.settings", `{"MaximumVirtualDisplays":1}`, false},
		{"content-cache.settings", `{}`, false},
		{"migration-assistant.settings", `{"ShouldDoManagedMigration":false,"ShouldMigrateSecurityPrivacySettings":false}`, false},
		{"math.settings", `{"SystemBehavior":{"KeyboardSuggestions":false,"MathNotes":false}}`, true},
		{"accessibility.settings", `{"Vision":{"AllowLiveRecognition":false}}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			target, extra := f.enrolmentA, f.enrolmentB
			if c.user {
				target, extra = userA, userB
			}
			request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration." + c.name, Identifier: "com.example." + c.name, Payload: []byte(c.payload), EnrolmentIDs: []string{target.String()}}
			result, err := s.Save(ctx, f.session, request, "privacy-save-"+c.name)
			if err != nil {
				t.Fatal(err)
			}
			var receipt struct {
				DeclarationID string `json:"declarationId"`
			}
			if err := json.Unmarshal(result.Body, &receipt); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Assign(ctx, f.session, receipt.DeclarationID, extra.String(), "privacy-assign-"+c.name); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewProductivityDocumentReader(f.harness.ApplicationPool()).ReadProductivityDocument(ctx, f.session, receipt.DeclarationID)
			if err != nil || reopened.Type != request.DeclarationType || !sameDocumentPayload(reopened.Payload, c.payload) {
				t.Fatalf("persisted reopen failed: %v", err)
			}
		})
	}
	t.Run("required migration booleans and nested legality stay server owned", func(t *testing.T) {
		before := operatorEffects(t, f)
		request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.migration-assistant.settings", Identifier: "com.example.invalid-migration", Payload: []byte(`{}`), EnrolmentIDs: []string{f.enrolmentA.String()}}
		if _, err := s.Save(ctx, f.session, request, "privacy-missing-booleans"); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("missing required booleans error=%v", err)
		}
		requireOperatorEffectsUnchanged(t, f, before)
		request.DeclarationType = "com.apple.configuration.safari.settings"
		request.Payload = []byte(cases[4].payload)
		request.EnrolmentIDs = []string{userA.String()}
		if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='26.4'`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Save(ctx, f.session, request, "privacy-under-floor"); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("Privacy before OS27 error=%v", err)
		}
		request.Payload = []byte(`{}`)
		request.EnrolmentIDs = []string{f.enrolmentA.String()}
		if _, err := s.Save(ctx, f.session, request, "privacy-wrong-channel"); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("Safari system channel error=%v", err)
		}
		request.DeclarationType = "com.apple.configuration.intelligence.settings"
		if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, f.enrolmentA); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Save(ctx, f.session, request, "privacy-unknown-supervision"); !errors.Is(err, ErrOperatorInvalidRequest) {
			t.Fatalf("unknown supervision error=%v", err)
		}
	})
}
