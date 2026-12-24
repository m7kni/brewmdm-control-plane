package ade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Shapes follow Apple's Activation Lock a Device reference (POST
// /device/activationlock, ActivationLockRequest, ActivationLockStatusResponse);
// see testdata/SOURCE.md. All values are synthetic and no request leaves the
// fixture transport.
const activationLockSerial = "SYNTHETIC-SERIAL-1"

var activationLockKey = strings.Repeat("A1", 32)

func activationLockAnswer(status, serial string) string {
	return `{"response_status":"` + status + `","serial_number":"` + serial + `"}`
}

func activationLockBody(t *testing.T, r *http.Request) map[string]string {
	t.Helper()
	if r.Method != http.MethodPost || r.URL.Path != "/device/activationlock" || r.URL.RawQuery != "" {
		t.Fatalf("activation lock left Apple's endpoint: %s %s", r.Method, r.URL.Path)
	}
	if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" || r.Header.Get("Authorization") != "" {
		t.Fatal("activation lock header contract")
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]string{}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("activation lock body is not a JSON object of strings: %v", err)
	}
	return body
}

func assertNoActivationLockSecret(t *testing.T, values ...any) {
	t.Helper()
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			rendered := fmt.Sprintf(verb, v)
			if strings.Contains(rendered, activationLockKey) || strings.Contains(rendered, activationLockSerial) {
				t.Fatalf("activation lock value escaped through %s", verb)
			}
		}
	}
}

func TestActivationLockRequestMatchesAppleShape(t *testing.T) {
	t.Parallel()
	posts := 0
	c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/session" {
			checkOAuth(t, r)
			return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
		}
		posts++
		if r.Header.Get("X-ADM-Auth-Session") != "SESSION-A" {
			t.Fatal("activation lock did not use the ADE session")
		}
		body := activationLockBody(t, r)
		switch posts {
		case 1:
			if len(body) != 3 || body["device"] != activationLockSerial || body["escrow_key"] != activationLockKey || body["lost_message"] != "Return to the service desk" {
				t.Fatalf("request with lost message differs from ActivationLockRequest: %d keys", len(body))
			}
			return response(200, activationLockAnswer("SUCCESS", activationLockSerial), ""), nil
		default:
			if _, present := body["lost_message"]; present || len(body) != 2 || body["device"] != activationLockSerial || body["escrow_key"] != activationLockKey {
				t.Fatal("optional lost_message was sent empty")
			}
			return response(200, activationLockAnswer("DEVICE_ALREADY_LOCKED", activationLockSerial), ""), nil
		}
	})
	request := ActivationLockRequest{Serial: activationLockSerial, EscrowKey: activationLockKey, LostMessage: "Return to the service desk"}
	result, err := c.ActivationLock(t.Context(), request)
	if err != nil || !result.Locked() || result.Status != ActivationLockSucceeded {
		t.Fatalf("SUCCESS not reported as locked: %v %v", result, err)
	}
	request.LostMessage = ""
	result, err = c.ActivationLock(t.Context(), request)
	if err != nil || result.Locked() || result.Status != ActivationLockAlreadyLocked {
		t.Fatalf("DEVICE_ALREADY_LOCKED not reported as Apple's answer: %v %v", result, err)
	}
	if posts != 2 {
		t.Fatalf("activation lock posts = %d, want 2", posts)
	}
	assertNoActivationLockSecret(t, request, result)
}

func TestActivationLockStatusesAndRefusedAnswers(t *testing.T) {
	t.Parallel()
	answers := []string{}
	for _, s := range []ActivationLockStatus{ActivationLockSucceeded, ActivationLockNotAccessible, ActivationLockOrgNotSupported, ActivationLockDeviceNotSupported, ActivationLockAlreadyLocked, ActivationLockFailed} {
		answers = append(answers, activationLockAnswer(string(s), activationLockSerial))
	}
	refused := []string{
		activationLockAnswer("LOCKED", activationLockSerial),
		activationLockAnswer("success", activationLockSerial),
		activationLockAnswer("SUCCESS", "SYNTHETIC-SERIAL-2"),
		`{"response_status":"SUCCESS"}`,
		`{"serial_number":"` + activationLockSerial + `"}`,
		`{"response_status":"SUCCESS","response_status":"FAILED","serial_number":"` + activationLockSerial + `"}`,
		`[]`,
		activationLockAnswer("SUCCESS", activationLockSerial) + `{}`,
	}
	answers = append(answers, refused...)
	next := 0
	c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/session" {
			return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
		}
		activationLockBody(t, r)
		answer := answers[next]
		next++
		return response(200, answer, ""), nil
	})
	request := ActivationLockRequest{Serial: activationLockSerial, EscrowKey: activationLockKey}
	for i := 0; i < 6; i++ {
		result, err := c.ActivationLock(t.Context(), request)
		if err != nil || result.Locked() != (i == 0) || !validActivationLockStatus(result.Status) {
			t.Fatalf("documented status %d not returned as Apple's answer: %v %v", i, result, err)
		}
	}
	for range refused {
		result, err := c.ActivationLock(t.Context(), request)
		errorCode(t, err, "invalid-response")
		if result.Locked() || result.Status != "" {
			t.Fatal("refused answer still produced a status")
		}
		assertNoActivationLockSecret(t, err)
	}
	if next != len(answers) {
		t.Fatal("not every answer reached the client")
	}
}

func TestActivationLockRefusesInvalidInputBeforeExchange(t *testing.T) {
	t.Parallel()
	c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid activation lock input reached the transport")
		return nil, nil
	})
	for name, request := range map[string]ActivationLockRequest{
		"no serial":             {EscrowKey: activationLockKey},
		"control in serial":     {Serial: "SYNTHETIC\nSERIAL", EscrowKey: activationLockKey},
		"long serial":           {Serial: strings.Repeat("S", 128), EscrowKey: activationLockKey},
		"no escrow key":         {Serial: activationLockSerial},
		"short escrow key":      {Serial: activationLockSerial, EscrowKey: activationLockKey[1:]},
		"non-hex escrow key":    {Serial: activationLockSerial, EscrowKey: "G" + activationLockKey[1:]},
		"dashed code as key":    {Serial: activationLockSerial, EscrowKey: "PXH8M-QYJZA-2H1J-H9CV-HN5U-KDN7"},
		"control in message":    {Serial: activationLockSerial, EscrowKey: activationLockKey, LostMessage: "line\nbreak"},
		"padded message":        {Serial: activationLockSerial, EscrowKey: activationLockKey, LostMessage: " padded"},
		"overlong lost message": {Serial: activationLockSerial, EscrowKey: activationLockKey, LostMessage: strings.Repeat("m", 1025)},
	} {
		_, err := c.ActivationLock(t.Context(), request)
		var e *ADEError
		if !errors.As(err, &e) || e.Operation != "activation-lock" || e.Code != "invalid-response" || e.HTTPStatus != 0 {
			t.Fatalf("%s: invalid input not refused locally: %v", name, err)
		}
	}
}

func TestActivationLockKeepsSessionAndCredentialFencing(t *testing.T) {
	t.Parallel()
	request := ActivationLockRequest{Serial: activationLockSerial, EscrowKey: activationLockKey}
	t.Run("expired session refreshes once", func(t *testing.T) {
		calls := []string{}
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			calls = append(calls, r.URL.Path+" "+r.Header.Get("X-ADM-Auth-Session"))
			switch len(calls) {
			case 1:
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			case 2:
				activationLockBody(t, r)
				return response(401, `{}`, ""), nil
			case 3:
				return response(200, `{"auth_session_token":"SESSION-B"}`, ""), nil
			default:
				activationLockBody(t, r)
				return response(200, activationLockAnswer("SUCCESS", activationLockSerial), ""), nil
			}
		})
		result, err := c.ActivationLock(t.Context(), request)
		want := "/session ,/device/activationlock SESSION-A,/session ,/device/activationlock SESSION-B"
		if err != nil || !result.Locked() || strings.Join(calls, ",") != want {
			t.Fatalf("session refresh sequence %q: %v", calls, err)
		}
	})
	t.Run("forbidden is terminal", func(t *testing.T) {
		posts := 0
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/session" {
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			posts++
			return response(403, `{"error":"ACCESS_DENIED"}`, ""), nil
		})
		_, err := c.ActivationLock(t.Context(), request)
		errorCode(t, err, "ACCESS_DENIED")
		_, err = c.ActivationLock(t.Context(), request)
		errorCode(t, err, "credential-unavailable")
		if posts != 1 {
			t.Fatal("request sent after Apple refused the credential")
		}
	})
	t.Run("malformed request answer keeps its status", func(t *testing.T) {
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/session" {
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			return response(400, `{"error":"MALFORMED_REQUEST_BODY"}`, ""), nil
		})
		_, err := c.ActivationLock(t.Context(), request)
		errorCode(t, err, "upstream-rejected")
		var e *ADEError
		if !errors.As(err, &e) || e.HTTPStatus != 400 || e.Operation != "activation-lock" {
			t.Fatalf("400 classification lost: %v", err)
		}
		assertNoActivationLockSecret(t, err)
	})
	t.Run("changed credential version stops the write", func(t *testing.T) {
		source := &revocableSource{active: true}
		posts := 0
		c, err := NewClient(ClientConfig{UserAgent: "BrewMDM constructed activation lock test", Now: func() time.Time { return fixtureNow }, Transport: checkedTransport(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/session" {
				source.active = false
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			posts++
			return response(200, activationLockAnswer("SUCCESS", activationLockSerial), ""), nil
		})}, source)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.BindCredential(t.Context(), CredentialCoordinates{"constructed-custody", "generation-v1"}); err != nil {
			t.Fatal(err)
		}
		_, err = c.ActivationLock(t.Context(), request)
		errorCode(t, err, "credential-changed")
		if posts != 0 {
			t.Fatal("activation lock sent after the bound credential version changed")
		}
	})
	t.Run("operation guard denial stops the write", func(t *testing.T) {
		denied := errors.New("constructed authority revoked")
		guards, posts := 0, 0
		c, err := NewClient(ClientConfig{
			UserAgent: "BrewMDM constructed activation lock test",
			Now:       func() time.Time { return fixtureNow },
			BeforeExchange: func(context.Context) error {
				guards++
				if guards == 2 {
					return denied
				}
				return nil
			},
			Transport: checkedTransport(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/session" {
					return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
				}
				posts++
				return response(200, activationLockAnswer("SUCCESS", activationLockSerial), ""), nil
			}),
		}, &revocableSource{active: true})
		if err != nil {
			t.Fatal(err)
		}
		if err = c.BindCredential(t.Context(), CredentialCoordinates{"constructed-custody", "generation-v1"}); err != nil {
			t.Fatal(err)
		}
		if _, err = c.ActivationLock(t.Context(), request); !errors.Is(err, denied) || posts != 0 {
			t.Fatalf("guard denial did not stop the write: posts=%d err=%v", posts, err)
		}
	})
}
