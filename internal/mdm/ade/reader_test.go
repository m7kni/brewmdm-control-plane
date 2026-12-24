package ade

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"
)

type revocableSource struct{ active bool }

func (s *revocableSource) Load(_ context.Context, c CredentialCoordinates) (*ServerToken, error) {
	if !s.active {
		return nil, failure("credential-load", "credential-changed", 0)
	}
	return ParseServerToken(tokenJSON(`"2031-01-01T00:00:00Z"`), c, fixtureNow)
}
func TestCredentialReaderRevalidatedBeforeEveryExchange(t *testing.T) {
	t.Parallel()
	for _, revokeAfter := range []int{1, 2} {
		t.Run(strconv.Itoa(revokeAfter), func(t *testing.T) {
			source := &revocableSource{active: true}
			calls := 0
			c, err := NewClient(ClientConfig{UserAgent: "BrewMDM constructed reader test", Now: func() time.Time { return fixtureNow }, Transport: checkedTransport(t, func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == revokeAfter {
					source.active = false
				}
				if r.URL.Path == "/session" {
					return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
				}
				return response(200, pageJSON(false), ""), nil
			})}, source)
			if err != nil {
				t.Fatal(err)
			}
			defer c.ClearCredential()
			if err = c.BindCredential(context.Background(), CredentialCoordinates{"constructed-custody", "generation-v1"}); err != nil {
				t.Fatal(err)
			}
			_, err = c.FetchDevices(context.Background(), "")
			if revokeAfter == 2 {
				if err != nil {
					t.Fatal(err)
				}
				_, err = c.FetchDevices(context.Background(), cursorSentinel)
			}
			if calls != revokeAfter {
				t.Fatal("cached authority sent HTTP after custody reader revoked generation")
			}
			errorCode(t, err, "credential-changed")
			_, err = c.FetchDevices(context.Background(), "")
			errorCode(t, err, "credential-unavailable")
		})
	}
}
