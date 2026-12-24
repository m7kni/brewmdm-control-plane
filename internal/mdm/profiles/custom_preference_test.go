package profiles

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
)

const customPreferenceEnrolment = "11111111-1111-4111-8111-111111111111"

func installedProfile(t *testing.T, payload []byte) []byte {
	t.Helper()
	start := strings.Index(string(payload), "<data>") + len("<data>")
	end := strings.Index(string(payload[start:]), "</data>") + start
	decoded, err := base64.StdEncoding.DecodeString(string(payload[start:end]))
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func customPreferenceRequest(values string) CustomPreferenceSaveRequest {
	return CustomPreferenceSaveRequest{EnrolmentID: customPreferenceEnrolment, DisplayName: "Vendor 1", ProfileIdentifier: "com.example.custom.vendor1", Domain: "com.example.vendor1", Values: json.RawMessage(values)}
}

func TestSaveCustomPreferenceQueuesGeneratedProfileThroughRawIntentPath(t *testing.T) {
	store := &profileStoreStub{target: fixtureTarget()}
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	request := customPreferenceRequest(`{"Enabled":true,"Days":7,"Ratio":0.5,"Name":"n","Nested":{"List":["a",1]}}`)
	response, err := service.SaveCustomPreference(context.Background(), profileSession(), request, "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if response.Domain != "com.example.vendor1" || response.Assignment.Source != "raw_upload" || response.Assignment.ProfileIdentifier != "com.example.custom.vendor1" {
		t.Fatalf("response=%#v", response)
	}
	queued := installedProfile(t, store.payload)
	profile, err := fixtureValidator(t).Validate(queued, fixtureTarget())
	if err != nil || len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != "com.example.vendor1" {
		t.Fatalf("queued profile did not validate: profile=%#v err=%v", profile, err)
	}
	// Replay with the same key and request queues the very same bytes.
	again := &profileStoreStub{target: fixtureTarget()}
	replayService, _ := NewService(again, fixtureValidator(t))
	if _, err := replayService.SaveCustomPreference(context.Background(), profileSession(), request, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(queued, installedProfile(t, again.payload)) {
		t.Fatal("equal requests produced different profile bytes")
	}
}

func TestD11SaveCustomPreferenceQueuesTypedValuesThroughRawIntent(t *testing.T) {
	store := &profileStoreStub{target: fixtureTarget()}
	validator := fixtureValidator(t)
	service, err := NewService(store, validator)
	if err != nil {
		t.Fatal(err)
	}
	request := customPreferenceRequest(`{"Nested":[{"Date":"2030-01-02T03:04:05Z","Data":"AAEC/w=="},0.0]}`)
	request.ValueTypes = json.RawMessage(`{"/Nested/0/Date":"date","/Nested/0/Data":"data"}`)
	response, err := service.SaveCustomPreference(context.Background(), profileSession(), request, "0123456789abcdef")
	if err != nil || !store.stored || response.Domain != request.Domain || response.Assignment.Source != "raw_upload" {
		t.Fatalf("typed save: stored=%t response=%#v err=%v", store.stored, response, err)
	}
	queued := installedProfile(t, store.payload)
	profile, err := validator.Validate(queued, fixtureTarget())
	if err != nil || len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != request.Domain {
		t.Fatalf("queued typed profile: profile=%#v err=%v", profile, err)
	}
	container, err := parseProfilePlist(queued)
	if err != nil {
		t.Fatal(err)
	}
	dict, ok := customPreferenceDictionary(container.payloads[0].value)
	list := dict["Nested"].Array
	if !ok || len(list) != 2 || list[1].Kind != custompref.KindReal || list[1].Real != 0 {
		t.Fatalf("typed list readback=%#v", list)
	}
	date, data := list[0].Dict["Date"], list[0].Dict["Data"]
	if date.Kind != custompref.KindDate || date.Date.Format(time.RFC3339) != "2030-01-02T03:04:05Z" || data.Kind != custompref.KindData || !bytes.Equal(data.Data, []byte{0, 1, 2, 255}) {
		t.Fatalf("native types drifted: date=%#v data=%#v", date, data)
	}
}

func TestSaveCustomPreferenceRefusesBeforeTheStore(t *testing.T) {
	custom, err := custompref.New()
	if err != nil {
		t.Fatal(err)
	}
	limits := custom.Limits()
	for _, tc := range []struct {
		name    string
		mutate  func(*CustomPreferenceSaveRequest)
		key     string
		want    error
		wantApp bool
	}{
		{"bad domain", func(r *CustomPreferenceSaveRequest) { r.Domain = "vendor1" }, "0123456789abcdef", custompref.ErrDomainSyntax, false},
		{"Apple collision with generated type", func(r *CustomPreferenceSaveRequest) { r.Domain = "com.apple.finder" }, "0123456789abcdef", custompref.ErrAppleDomain, true},
		{"Apple collision without generated type", func(r *CustomPreferenceSaveRequest) { r.Domain = "com.apple.notAGeneratedType" }, "0123456789abcdef", custompref.ErrAppleDomain, true},
		{"null value", func(r *CustomPreferenceSaveRequest) { r.Values = json.RawMessage(`{"a":null}`) }, "0123456789abcdef", custompref.ErrValueType, false},
		{"duplicate key", func(r *CustomPreferenceSaveRequest) { r.Values = json.RawMessage(`{"a":1,"a":2}`) }, "0123456789abcdef", custompref.ErrDuplicateKey, false},
		{"unresolved typed leaf", func(r *CustomPreferenceSaveRequest) {
			r.ValueTypes = json.RawMessage(`{"/not-configured":"data"}`)
		}, "0123456789abcdef", custompref.ErrValueType, false},
		{"oversize string", func(r *CustomPreferenceSaveRequest) {
			r.Values = json.RawMessage(`{"a":"` + strings.Repeat("x", limits.StringBytes+1) + `"}`)
		}, "0123456789abcdef", custompref.ErrInvalid, false},
		{"too deep", func(r *CustomPreferenceSaveRequest) {
			r.Values = json.RawMessage(strings.Repeat(`{"a":`, limits.NestingDepth+1) + `1` + strings.Repeat(`}`, limits.NestingDepth+1))
		}, "0123456789abcdef", custompref.ErrLimit, false},
		{"envelope key", func(r *CustomPreferenceSaveRequest) { r.Values = json.RawMessage(`{"PayloadUUID":"x"}`) }, "0123456789abcdef", custompref.ErrEnvelopeKey, false},
		{"reserved identifier", func(r *CustomPreferenceSaveRequest) { r.ProfileIdentifier = "app.brewmdm.x" }, "0123456789abcdef", custompref.ErrInvalid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &profileStoreStub{target: fixtureTarget()}
			service, _ := NewService(store, fixtureValidator(t))
			request := customPreferenceRequest(`{"a":true}`)
			tc.mutate(&request)
			_, err := service.SaveCustomPreference(context.Background(), profileSession(), request, tc.key)
			if !errors.Is(err, ErrInvalidProfile) || !errors.Is(err, tc.want) || store.calls != 0 {
				t.Fatalf("err=%v calls=%d", err, store.calls)
			}
			var apple *custompref.AppleDomainError
			if errors.As(err, &apple) != tc.wantApp {
				t.Fatalf("apple error mismatch: %v", err)
			}
		})
	}
	store := &profileStoreStub{target: fixtureTarget()}
	service, _ := NewService(store, fixtureValidator(t))
	for name, request := range map[string]CustomPreferenceSaveRequest{
		"bad enrolment": func() CustomPreferenceSaveRequest {
			r := customPreferenceRequest(`{"a":true}`)
			r.EnrolmentID = "not-a-uuid"
			return r
		}(),
	} {
		if _, err := service.SaveCustomPreference(context.Background(), profileSession(), request, "0123456789abcdef"); !errors.Is(err, ErrInvalidDelivery) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := service.SaveCustomPreference(context.Background(), profileSession(), customPreferenceRequest(`{"a":true}`), "short"); !errors.Is(err, ErrInvalidDelivery) {
		t.Errorf("short key: %v", err)
	}
	if store.calls != 0 {
		t.Fatalf("store reached %d times", store.calls)
	}
}

func TestSaveCustomPreferenceRefusesIOSTargetAtTheStore(t *testing.T) {
	target := fixtureTarget()
	target.OS, target.Platform, target.ModelFamily = "iOS", "ios", "iPhone"
	store := &profileStoreStub{target: target}
	service, _ := NewService(store, fixtureValidator(t))
	_, err := service.SaveCustomPreference(context.Background(), profileSession(), customPreferenceRequest(`{"a":true}`), "0123456789abcdef")
	if !errors.Is(err, ErrInvalidProfile) || store.stored {
		t.Fatalf("err=%v stored=%v", err, store.stored)
	}
}

// The validator's own plist parser reads the authored bytes back; rebuilding
// from what it parsed must reproduce the golden file exactly.
func TestPlaceholderFixturesRoundTripThroughProfileValidator(t *testing.T) {
	files, err := filepath.Glob("../custompref/testdata/*.plist")
	if err != nil || len(files) < 4 {
		t.Fatalf("fixtures=%v err=%v", files, err)
	}
	validator := fixtureValidator(t)
	custom, err := custompref.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			golden, err := os.ReadFile(filepath.Clean(file))
			if err != nil {
				t.Fatal(err)
			}
			profile, err := validator.Validate(golden, fixtureTarget())
			if err != nil || len(profile.PayloadTypes) != 1 {
				t.Fatalf("profile=%#v err=%v", profile, err)
			}
			container, err := parseProfilePlist(golden)
			if err != nil {
				t.Fatal(err)
			}
			dict, ok := customPreferenceDictionary(container.payloads[0].value)
			if !ok {
				t.Fatal("payload did not convert")
			}
			values := make(map[string]custompref.Value)
			for key, value := range dict {
				switch key {
				case "PayloadType", "PayloadVersion", "PayloadIdentifier", "PayloadUUID":
				default:
					values[key] = value
				}
			}
			rebuilt, err := custom.Build(custompref.Request{ProfileIdentifier: container.identifier, DisplayName: container.displayName, Domain: container.payloads[0].payloadType, Values: values})
			if err != nil || !bytes.Equal(rebuilt, golden) {
				t.Fatalf("round trip drifted err=%v\n got: %s\nwant: %s", err, rebuilt, golden)
			}
		})
	}
}
