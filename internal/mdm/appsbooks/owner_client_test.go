package appsbooks

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestReadLocationContextUsesEncodedBearerAndRedactsProviderFailures(t *testing.T) {
	ctx := t.Context()
	calls := 0
	transport := roundTrip(func(request *http.Request) (*http.Response, error) {
		calls++
		if request.Method != http.MethodGet || request.URL.String() != "https://vpp.itunes.apple.com/mdm/v2/client/config" || request.Header.Get("Authorization") != "Bearer dGVzdC1maXh0dXJl" {
			t.Fatal("unexpected provider request")
		}
		if calls == 2 {
			return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(`{"errorMessage":"provider private failure"}`))}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"uId":"library-fixture","locationName":"Fixture","mdmInfo":{"id":"owned","name":"Example","metadata":"opaque"},"tokenExpirationDate":"2030-11-08T22:33:22+0000","notificationUrl":"https://example.invalid/notification","notificationAuthToken":"secret-fixture"}`))}, nil
	})
	client := NewClient(transport, nil)
	info, err := client.readLocation(ctx, []byte("dGVzdC1maXh0dXJl"))
	if err != nil || info.UID != "library-fixture" || info.Name != "Fixture" || info.MdmInfo == nil || info.MdmInfo.ID != "owned" || !info.Notifications || !info.ExpiresAt.Equal(time.Date(2030, 11, 8, 22, 33, 22, 0, time.UTC)) {
		t.Fatalf("unexpected client context: %v", err)
	}
	if _, err := client.readLocation(ctx, []byte("dGVzdC1maXh0dXJl")); !errors.Is(err, ErrTokenRejected) || strings.Contains(err.Error(), "provider private failure") {
		t.Fatalf("unexpected provider failure: %v", err)
	}
}

func TestLocationClaimRefusesForeignClientOrNotifications(t *testing.T) {
	for _, existing := range []string{
		`,"mdmInfo":{"id":"foreign","name":"Other service","metadata":"opaque"}`,
		`,"notificationUrl":"https://example.invalid/provider"`,
	} {
		requests := 0
		client := NewClient(roundTrip(func(request *http.Request) (*http.Response, error) {
			requests++
			if request.Method != http.MethodGet || request.URL.String() != clientConfigURL {
				t.Fatal("foreign location generated a write")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"uId":"fixture-library","tokenExpirationDate":"2030-11-08T22:33:22+0000"` + existing + `}`))}, nil
		}), nil)
		token := []byte("dGVzdC1maXh0dXJl")
		current, err := client.readLocation(t.Context(), token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.claimLocation(t.Context(), token, fixtureUnit(), current, func(bool) error { return nil }); !errors.Is(err, ErrOwnership) || requests != 1 {
			t.Fatalf("foreign location must be refused: %v, %d requests", err, requests)
		}
	}
}
