package ade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBetaProgrammeLookupSnapshots(t *testing.T) {
	t.Parallel()
	const first = `{"betaEnrollmentTokens":[{"os":"OSX","title":"Mac Pilot","token":"fixture-material-a"},{"os":"iOS","title":"Mobile Pilot","token":"fixture-material-b"}]}`
	const second = `{"betaEnrollmentTokens":[{"os":"macOS","title":"Mac Pilot","token":"fixture-material-c"}]}`
	calls := 0
	c, bound := betaProgrammeClientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 || calls == 5 {
			// Call 5 is the re-authentication that follows the 503.
			checkOAuth(t, r)
			return response(200, `{"auth_session_token":"SESSION-FIXTURE"}`, ""), nil
		}
		if r.Method != http.MethodGet || r.URL.Path != "/os-beta-enrollment/tokens" || r.Header.Get("X-ADM-Auth-Session") != "SESSION-FIXTURE" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Server-Protocol-Version") != "1" {
			t.Fatal("wrong beta lookup or authentication")
		}
		switch calls {
		case 2:
			return response(200, first, ""), nil
		case 3:
			return response(200, second, ""), nil
		case 4:
			return response(503, `{"error":"fixture-material-a"}`, ""), nil
		case 6:
			resp := response(403, "", "")
			resp.Status = "403 APPLE_SEED_FOR_IT_TURNED_OFF"
			return resp, nil
		default:
			t.Fatal("unexpected exchange")
			return nil, errors.New("unexpected exchange")
		}
	})
	ctx := context.Background()
	mismatch := bound
	mismatch.Version += "-wrong"
	if _, err := c.FetchBetaProgrammes(ctx, mismatch); err == nil || calls != 0 {
		t.Fatal("lookup used the wrong bound credential")
	}
	initial, err := c.FetchBetaProgrammes(ctx, bound)
	if err != nil || len(initial) != 2 {
		t.Fatalf("missing initial catalogue: %v", err)
	}
	defer clearBetaProgrammes(initial)
	if initial[0].Scope() != (BetaProgrammeScope{OS: "macOS", SeedingPeriod: "Mac Pilot"}) || initial[1].Scope() != (BetaProgrammeScope{OS: "iOS", SeedingPeriod: "Mobile Pilot"}) {
		t.Fatal("programme scope must preserve Apple title and normalise the platform")
	}
	rotated, err := c.FetchBetaProgrammes(ctx, bound)
	if err != nil || len(rotated) != 1 || rotated[0].Scope() != initial[0].Scope() {
		t.Fatalf("rotation changed the programme identity or retained the withdrawn mobile programme: %v", err)
	}
	defer clearBetaProgrammes(rotated)
	for i, programme := range []*BetaProgramme{&initial[0], &rotated[0]} {
		want := []string{"fixture-material-a", "fixture-material-c"}[i]
		if err := programme.WithToken(func(value []byte) error {
			if string(value) != want {
				t.Fatal("secret-writing boundary did not receive the exact current material")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(programme) //nolint:staticcheck // SA9005: the test proves ordinary serialisation exposes no programme material.
		if err != nil || strings.Contains(string(encoded)+fmt.Sprintf("%#v %+v", programme, *programme), want) {
			t.Fatal("ordinary serialisation exposed programme material")
		}
	}
	failed, err := c.FetchBetaProgrammes(ctx, bound)
	var upstream *ADEError
	if failed != nil || !errors.As(err, &upstream) || upstream.HTTPStatus != 503 || strings.Contains(err.Error(), "fixture-material") {
		t.Fatal("upstream failure looked like an authoritative empty snapshot or leaked its body")
	}
	if disabled, err := c.FetchBetaProgrammes(ctx, bound); disabled != nil {
		t.Fatal("disabled organisation was reported as a successful snapshot")
	} else if !BetaProgrammesDisabled(err) {
		t.Fatal("Apple's documented organisation opt-out was not distinguished from a generic denial")
	}
}

func TestBetaProgrammeLookupRechecksAuthorityBeforeRequest(t *testing.T) {
	t.Parallel()
	sent, checked := 0, 0
	c, bound := betaProgrammeClientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		sent++
		if r.URL.Path != "/session" {
			t.Fatal("refused lookup reached the provider")
		}
		return response(200, `{"auth_session_token":"SESSION-FIXTURE"}`, ""), nil
	})
	refused := errors.New("synthetic authority denial")
	c.beforeExchange = func(context.Context) error {
		checked++
		if checked == 2 {
			return refused
		}
		return nil
	}
	got, err := c.FetchBetaProgrammes(t.Context(), bound)
	if !errors.Is(err, refused) || sent != 1 || got != nil || BetaProgrammesDisabled(err) {
		t.Fatal("an authority denial was dispatched or misclassified as an authoritative snapshot")
	}
}

func TestBetaProgrammeLookupRejectsIncompleteSnapshot(t *testing.T) {
	t.Parallel()
	for name, payload := range map[string]string{
		"empty":        `{"betaEnrollmentTokens":[]}`,
		"absent":       `{}`,
		"null":         `{"betaEnrollmentTokens":null}`,
		"missing key":  `{"betaEnrollmentTokens":[{"os":"iOS","title":"Pilot"}]}`,
		"repeated key": `{"betaEnrollmentTokens":[{"os":"iOS","title":"Pilot","token":"first","token":"second"}]}`,
		"duplicate scope": `{"betaEnrollmentTokens":[{"os":"macOS","title":"Pilot","token":"first"},` +
			`{"os":"OSX","title":"Pilot","token":"second"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			c, bound := betaProgrammeClientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/session" {
					return response(200, `{"auth_session_token":"SESSION-FIXTURE"}`, ""), nil
				}
				return response(200, payload, ""), nil
			})
			got, err := c.FetchBetaProgrammes(context.Background(), bound)
			if name == "empty" {
				if err != nil || got == nil || len(got) != 0 {
					t.Fatalf("authoritative withdrawal rejected: %v", err)
				}
				return
			}
			if got != nil {
				t.Fatal("an incomplete document became a snapshot")
			}
			errorCode(t, err, "invalid-response")
		})
	}
}

func TestBetaProgrammeOptOutNeedsApplesExactReason(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, statusLine, body string
		disabled               bool
	}{
		{name: "reason phrase", statusLine: "403 APPLE_SEED_FOR_IT_TURNED_OFF", disabled: true},
		{name: "plain body", body: "APPLE_SEED_FOR_IT_TURNED_OFF\n", disabled: true},
		{name: "error document", body: `{"error":"APPLE_SEED_FOR_IT_TURNED_OFF"}`, disabled: true},
		{name: "generic denial", body: "ACCESS_DENIED"},
		{name: "reason inside other text", body: "not APPLE_SEED_FOR_IT_TURNED_OFF today"},
		{name: "unclassified 403", statusLine: "403 Forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, bound := betaProgrammeClientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/session" {
					return response(200, `{"auth_session_token":"SESSION-FIXTURE"}`, ""), nil
				}
				resp := response(http.StatusForbidden, tc.body, "")
				resp.Status = tc.statusLine
				return resp, nil
			})
			got, err := c.FetchBetaProgrammes(t.Context(), bound)
			if got != nil || err == nil {
				t.Fatal("a 403 became a snapshot")
			}
			if BetaProgrammesDisabled(err) != tc.disabled {
				t.Fatalf("opt-out classification = %v, want %v", BetaProgrammesDisabled(err), tc.disabled)
			}
		})
	}
}
