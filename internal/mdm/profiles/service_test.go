package profiles

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestServiceQueuesInstallProfileWithExactAcceptedBytes(t *testing.T) {
	t.Parallel()
	store := &profileStoreStub{target: fixtureTarget()}
	validator := fixtureValidator(t)
	service, err := NewService(store, validator)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(validProfileXML())
	delivery, err := service.Upload(context.Background(), profileSession(), "11111111-1111-4111-8111-111111111111", raw, "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if delivery.Source != "raw_upload" || !strings.Contains(string(store.payload), "<string>InstallProfile</string>") {
		t.Fatalf("delivery=%#v payload=%s", delivery, store.payload)
	}
	start := strings.Index(string(store.payload), "<data>") + len("<data>")
	end := strings.Index(string(store.payload[start:]), "</data>") + start
	decoded, err := base64.StdEncoding.DecodeString(string(store.payload[start:end]))
	if err != nil || string(decoded) != string(raw) {
		t.Fatalf("queued bytes=%q err=%v", decoded, err)
	}
}

func TestServiceRefusesRawFileVaultPayloadBeforeStore(t *testing.T) {
	for _, payloadType := range []string{"com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect", "com.apple.MCX.FileVault2"} {
		t.Run(payloadType, func(t *testing.T) {
			store := &profileStoreStub{target: fixtureTarget()}
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			raw := []byte(strings.Replace(validProfileXML(), "com.apple.TCC.configuration-profile-policy", payloadType, 1))
			_, err = service.Upload(context.Background(), profileSession(), "11111111-1111-4111-8111-111111111111", raw, "0123456789abcdef")
			var refused *ErrRefusedPayloadType
			if !errors.As(err, &refused) || refused.PayloadType != payloadType || store.calls != 0 {
				t.Fatalf("err=%v calls=%d", err, store.calls)
			}
			// A replay with the same key must still be refused before the store
			// can inspect any receipt from an upload accepted before this rule.
			_, err = service.Upload(context.Background(), profileSession(), "11111111-1111-4111-8111-111111111111", raw, "0123456789abcdef")
			if !errors.As(err, &refused) || store.calls != 0 {
				t.Fatalf("replay err=%v calls=%d", err, store.calls)
			}
		})
	}
}

func TestServiceQueuesRemoveProfileWithoutPayload(t *testing.T) {
	t.Parallel()
	store := &profileStoreStub{target: fixtureTarget()}
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	removal, err := service.Remove(context.Background(), profileSession(), "11111111-1111-4111-8111-111111111111", "com.example.enrolment", "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	var command map[string]any
	if err := plist.Unmarshal(store.payload, &command); err != nil {
		t.Fatalf("decode RemoveProfile command: %v", err)
	}
	if len(command) != 2 || command["CommandUUID"] != removal.CommandUUID {
		t.Fatalf("top-level command=%#v removal=%#v", command, removal)
	}
	body, ok := command["Command"].(map[string]any)
	if !ok || len(body) != 2 || body["RequestType"] != "RemoveProfile" || body["Identifier"] != "com.example.enrolment" {
		t.Fatalf("RemoveProfile body=%#v", command["Command"])
	}
	if _, ok := body["Payload"]; ok {
		t.Fatalf("RemoveProfile unexpectedly has a Payload: %#v", body)
	}
}

func TestProfileListCommandIncludesUnmanagedProfiles(t *testing.T) {
	t.Parallel()
	raw, err := profileListCommand("11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	var command struct {
		Command struct {
			RequestType string
			ManagedOnly bool
		}
	}
	if err := plist.Unmarshal(raw, &command); err != nil {
		t.Fatal(err)
	}
	if command.Command.RequestType != "ProfileList" || command.Command.ManagedOnly {
		t.Fatalf("ownership witness must include unmanaged profiles: %#v", command.Command)
	}
}

func TestServiceRefusesRemoveProfileIdentifierWithNUL(t *testing.T) {
	t.Parallel()
	store := &profileStoreStub{target: fixtureTarget()}
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Remove(context.Background(), profileSession(), "11111111-1111-4111-8111-111111111111", "com.example\x00enrolment", "0123456789abcdef")
	if !errors.Is(err, ErrInvalidDelivery) || store.stored {
		t.Fatalf("error=%v stored=%t", err, store.stored)
	}
}

func TestServiceDoesNotStoreSignedProfile(t *testing.T) {
	t.Parallel()
	store := &profileStoreStub{target: fixtureTarget()}
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Upload(context.Background(), profileSession(), "11111111-1111-4111-8111-111111111111", signedFixture(t, []byte(validProfileXML()), false), "0123456789abcdef")
	if !errors.Is(err, ErrSignedProfile) || store.stored {
		t.Fatalf("error=%v stored=%t", err, store.stored)
	}
}

type profileStoreStub struct {
	target  schema.Target
	payload []byte
	stored  bool
	calls   int
}

func (store *profileStoreStub) Target(context.Context, auth.Session, string) (schema.Target, error) {
	return store.target, nil
}
func (store *profileStoreStub) StoreAndEnqueue(_ context.Context, _ auth.Session, validator *Validator, raw []byte, _ string, commandUUID string, payload []byte, _ string) (Delivery, error) {
	store.calls++
	profile, err := validator.Validate(raw, store.target)
	if err != nil {
		return Delivery{}, err
	}
	store.stored, store.payload = true, append([]byte(nil), payload...)
	return Delivery{ID: "22222222-2222-4222-8222-222222222222", ProfileID: "33333333-3333-4333-8333-333333333333", ProfileIdentifier: profile.ProfileIdentifier, ProfileUUID: profile.ProfileUUID, CommandUUID: commandUUID, Source: "raw_upload"}, nil
}
func (store *profileStoreStub) RemoveAndEnqueue(_ context.Context, _ auth.Session, enrolmentID, payloadIdentifier, commandUUID string, payload []byte, _ string) (Removal, error) {
	store.stored, store.payload = true, append([]byte(nil), payload...)
	return Removal{EnrolmentID: enrolmentID, PayloadIdentifier: payloadIdentifier, CommandUUID: commandUUID, State: "queued"}, nil
}
func (store *profileStoreStub) ListForEnrolment(context.Context, auth.Session, string) ([]Delivery, error) {
	return nil, nil
}
func profileSession() auth.Session {
	return auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}
}
