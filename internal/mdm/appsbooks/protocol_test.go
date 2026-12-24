package appsbooks

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fixtureTokens struct{}

func (fixtureTokens) Token(context.Context, string) ([]byte, error) {
	return []byte("constructed-fixture-bearer"), nil
}
func fixtureUnit() Unit {
	return Unit{"abf603d3-3d1c-4902-aa11-e07852d95653", "fixture-library", MdmInfo{"fixture-service", "BrewMDM", "fixture-instance"}}
}
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name) // #nosec G304 -- Only source-controlled fixture names supplied by these tests enter this helper.
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestClientServedLimitsOwnershipAndSecretBoundary(t *testing.T) {
	unit := fixtureUnit()
	now := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	config := fixture(t, "service-config.json")
	accepted := fixture(t, "accepted.json")
	calls := 0
	mode := "ok"
	client := NewClient(roundTrip(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.URL.Path == "/mdm/v2/service/config" {
			if request.Header.Get("Authorization") != "" {
				t.Fatal("unauthenticated config carried credential")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(config)))}, nil
		}
		if request.Header.Get("Authorization") != "Bearer constructed-fixture-bearer" {
			t.Fatal("missing unit-scoped bearer")
		}
		if mode == "network" {
			return nil, errors.New("constructed-fixture-bearer https://private.invalid")
		}
		body := accepted
		code := 200
		switch mode {
		case "rival":
			body = []byte(strings.ReplaceAll(string(accepted), "fixture-service", "rival-service"))
		case "absent":
			body = []byte(`{"eventId":"unexpected","uId":"fixture-library"}`)
		case "provider-error":
			code = 429
			body = []byte(`{"errorNumber":9646,"errorMessage":"constructed-fixture-bearer"}`)
		case "gateway-error":
			code = 502
			body = []byte("upstream unavailable")
		case "error-rival":
			code = 400
			body = []byte(strings.ReplaceAll(string(accepted), "fixture-service", "rival-service"))
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	}), fixtureTokens{})
	client.now = func() time.Time { return now }
	request := ManageRequest{[]Asset{{"123456", "STDQ"}}, []string{"fixture-serial-1"}}
	if _, err := client.Associate(t.Context(), unit, request); !errors.Is(err, ErrLimits) {
		t.Fatalf("unsynced limits accepted: %v", err)
	}
	if err := client.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Associate(t.Context(), unit, request); err != nil {
		t.Fatal(err)
	}
	over := request
	over.SerialNumbers = []string{"s1", "s2", "s3"}
	before := calls
	if _, err := client.Associate(t.Context(), unit, over); !errors.Is(err, ErrLimits) || calls != before {
		t.Fatal("served batch limit not enforced before I/O")
	}
	for _, testMode := range []string{"rival", "absent", "error-rival", "provider-error", "gateway-error", "network"} {
		mode = testMode
		_, err := client.Disassociate(t.Context(), unit, request)
		if err == nil {
			t.Fatalf("accepted %s", mode)
		}
		if (mode == "rival" || mode == "absent" || mode == "error-rival") && !errors.Is(err, ErrOwnership) {
			t.Fatalf("ownership not asserted on %s: %v", mode, err)
		}
		if (mode == "provider-error" || mode == "gateway-error" || mode == "network") && !errors.Is(err, ErrUpstream) {
			t.Fatalf("provider failure misclassified: %s %v", mode, err)
		}
		if strings.Contains(fmt.Sprint(err), "constructed-fixture-bearer") || strings.Contains(fmt.Sprint(err), "private.invalid") {
			t.Fatal("upstream diagnostic leaked credential material")
		}
	}
	mode = "ok"
	now = now.Add(time.Duration(limits.ConfigRefreshSeconds) * time.Second)
	if _, err := client.Associate(t.Context(), unit, request); !errors.Is(err, ErrLimits) {
		t.Fatal("expired config accepted")
	}
	var changed ServiceConfig
	if json.Unmarshal(config, &changed) != nil {
		t.Fatal("bad fixture")
	}
	changed.Limits["maxSerialNumbers"] = 1
	changed.Limits["maxRequestPerSecond"] = 1
	config, _ = json.Marshal(changed)
	if err := client.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Associate(t.Context(), unit, request); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Status(t.Context(), unit, "fixture-event-associate"); !errors.Is(err, ErrLimits) {
		t.Fatal("served rate budget ignored")
	}
	now = now.Add(time.Second)
	request.SerialNumbers = append(request.SerialNumbers, "fixture-serial-2")
	if _, err := client.Associate(t.Context(), unit, request); !errors.Is(err, ErrLimits) {
		t.Fatal("refreshed batch limit ignored")
	}
}
func TestNotificationRegistrationRefusesTakeoverAndRedirects(t *testing.T) {
	unit := fixtureUnit()
	config := fixture(t, "service-config.json")
	accepted := fixture(t, "accepted.json")
	posts := 0
	client := NewClient(roundTrip(func(r *http.Request) (*http.Response, error) {
		body := config
		if r.URL.Path != "/mdm/v2/service/config" {
			body = []byte(strings.ReplaceAll(string(accepted), "fixture-service", "rival-service"))
		}
		if r.Method == "POST" {
			posts++
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	}), fixtureTokens{})
	if err := client.SyncConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := client.RegisterNotifications(t.Context(), unit, "https://console.example.test/hooks/apps", []byte("constructed-webhook-secret")); !errors.Is(err, ErrOwnership) || posts != 0 {
		t.Fatal("registration overwrote rival owner")
	}
	for _, bad := range []string{"http://console.example.test/hook", "https://console.example.test/hook?secret=value", "https://user:password@console.example.test/hook"} {
		if err := client.RegisterNotifications(t.Context(), unit, bad, []byte("fixture")); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid notification URL accepted")
		}
	}
	if err := client.http.CheckRedirect(&http.Request{}, nil); err == nil {
		t.Fatal("redirect allowed")
	}
}

// Exercise the production registration serializer at its provider transport
// edge. The credential comes from custody's real secret generator.
func TestNotificationRegistrationPreservesBinaryCustodySecret(t *testing.T) {
	bounds, err := readCustodyBounds(limitsJSON)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := (&Custody{bounds: bounds}).randomWebhook()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	for _, limited := range []bool{false, true} {
		name := "round-trip"
		if limited {
			name = "encoded-provider-limit"
		}
		t.Run(name, func(t *testing.T) {
			var config ServiceConfig
			if err := json.Unmarshal(fixture(t, "service-config.json"), &config); err != nil {
				t.Fatal(err)
			}
			if limited {
				config.Limits["maxNotificationLength"] = base64.RawURLEncoding.EncodedLen(len(secret)) - 1
			}
			configBody, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			requests := 0
			client := NewClient(roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/mdm/v2/service/config" {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(configBody))}, nil
				}
				requests++
				if r.Method == http.MethodPost {
					var frame struct {
						Token string `json:"notificationAuthToken"`
					}
					if err := json.NewDecoder(r.Body).Decode(&frame); err != nil {
						t.Fatal(err)
					}
					decoded, err := base64.RawURLEncoding.Strict().DecodeString(frame.Token)
					defer clear(decoded)
					if err != nil || !bytes.Equal(decoded, secret) {
						t.Fatal("provider registration did not preserve the binary custody secret as canonical text")
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(fixture(t, "accepted.json")))}, nil
			}), fixtureTokens{})
			if err := client.SyncConfig(t.Context()); err != nil {
				t.Fatal(err)
			}
			err = client.RegisterNotifications(t.Context(), fixtureUnit(), "https://x.test/h", secret)
			if limited {
				if !errors.Is(err, ErrLimits) || requests != 0 {
					t.Fatal("encoded provider limit was not enforced before registration I/O")
				}
			} else if err != nil || requests != 2 {
				t.Fatal("registration round trip failed")
			}
		})
	}
}

// Fixture provider echo, using the actual registration serializer and current
// credential bytes. No network collaborator exists beyond this RoundTripper.
type registrationFixtureTokens struct {
	unitID   string
	material []byte
}

func (f registrationFixtureTokens) Token(_ context.Context, unit string) ([]byte, error) {
	if unit != f.unitID {
		return nil, ErrOwnership
	}
	return append([]byte(nil), f.material...), nil
}
func fixtureWebhookWire(secret []byte) []byte {
	return []byte(base64.RawURLEncoding.EncodeToString(secret))
}
func fixtureRegisteredWebhookToken(ctx context.Context, t *testing.T, unit Unit, notificationURL string, token, secret []byte) []byte {
	t.Helper()
	var wire []byte
	owned, err := json.Marshal(unit)
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient(roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/mdm/v2/service/config" {
			if r.Header.Get("Authorization") != "" {
				t.Fatal("discovery carried provider credential")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(fixture(t, "service-config.json")))}, nil
		}
		if r.URL.Path != "/mdm/v2/client/config" || r.Header.Get("Authorization") != "Bearer "+string(token) {
			t.Fatal("registration escaped its owned provider boundary")
		}
		if r.Method == http.MethodPost {
			var frame struct {
				Token string `json:"notificationAuthToken"`
			}
			if err := json.NewDecoder(r.Body).Decode(&frame); err != nil {
				t.Fatal(err)
			}
			wire = []byte(frame.Token)
		} else if r.Method != http.MethodGet {
			t.Fatal("unexpected registration method")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(owned))}, nil
	}), registrationFixtureTokens{unit.ID, token})
	if err := client.SyncConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if err := client.RegisterNotifications(ctx, unit, notificationURL, secret); err != nil {
		t.Fatal(err)
	}
	if len(wire) == 0 {
		t.Fatal("provider received no registration token")
	}
	return wire
}
