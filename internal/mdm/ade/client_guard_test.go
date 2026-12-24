package ade

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// Revocation must prevent each of the initial session, account, refresh session
// and retried account exchanges, preserve its cause, and discard cached secrets.
func TestOperationGuardDenialStopsEveryAccountExchange(t *testing.T) {
	t.Parallel()
	for _, denyAt := range []int{1, 2, 3, 4} {
		t.Run(strconv.Itoa(denyAt), func(t *testing.T) {
			denied := errors.New("constructed authority revoked")
			guards, dispatched := 0, 0
			client, err := NewClient(ClientConfig{
				UserAgent: "BrewMDM constructed operation guard test",
				Now:       func() time.Time { return fixtureNow },
				BeforeExchange: func(context.Context) error {
					guards++
					if guards == denyAt {
						return denied
					}
					return nil
				},
				Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" || r.Method != "GET" || r.URL.RawQuery != "" {
						t.Fatal("outside fixed account/session fixture boundary")
					}
					dispatched++
					switch dispatched {
					case 1, 3:
						if r.URL.Path != "/session" {
							t.Fatalf("expected session exchange, got %s", r.URL.Path)
						}
						return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
					case 2:
						if r.URL.Path != "/account" {
							t.Fatal("expected account")
						}
						return response(401, `{}`, ""), nil
					default:
						return response(200, `{"server_uuid":"constructed-server","server_name":"constructed stage","admin_id":"constructed account"}`, ""), nil
					}
				}),
			}, &revocableSource{active: true})
			if err != nil {
				t.Fatal(err)
			}
			defer client.ClearCredential()
			if err = client.BindCredential(context.Background(), CredentialCoordinates{"constructed-custody", "generation-v1"}); err != nil {
				t.Fatal(err)
			}
			_, err = client.Account(context.Background())
			if !errors.Is(err, denied) {
				t.Fatalf("guard denial cause lost or guard bypassed: %v", err)
			}
			// The account request leaves with the second exchange.
			var refusal *ExchangeGuardDeniedError
			if !errors.As(err, &refusal) || refusal.Sent != (denyAt > 2) {
				t.Fatalf("denied at exchange %d: the error does not say whether the request was sent: %+v", denyAt, refusal != nil && refusal.Sent)
			}
			if guards != denyAt || dispatched != denyAt-1 {
				t.Fatalf("dispatch after denial: guards=%d dispatched=%d", guards, dispatched)
			}
			_, err = client.Account(context.Background())
			errorCode(t, err, "credential-unavailable")
			if guards != denyAt || dispatched != denyAt-1 {
				t.Fatal("cached credentials survived guard denial")
			}
		})
	}
}
