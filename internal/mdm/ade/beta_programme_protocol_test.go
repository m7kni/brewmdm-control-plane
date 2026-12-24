package ade

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

func betaProgrammeClientFixture(t *testing.T, now func() time.Time, exchange fixtureTransport) (*Client, CredentialCoordinates) {
	t.Helper()
	source, err := NewFileTokenSource(now)
	if err != nil {
		t.Fatal(err)
	}
	transport := fixtureTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" || r.URL.User != nil || r.URL.Fragment != "" ||
			r.URL.RawQuery != "" || r.Method != http.MethodGet || (r.URL.Path != "/session" && r.URL.Path != "/os-beta-enrollment/tokens") {
			t.Fatal("unexpected beta programme fixture request")
		}
		return exchange(r)
	})
	c, err := NewClient(ClientConfig{UserAgent: "BrewMDM beta fixture", Now: now, Transport: transport}, source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.ClearCredential)
	coords := fixtureFile(t, tokenJSON(strconv.Quote(fixtureNow.Add(time.Hour).Format(time.RFC3339Nano))))
	if err := c.BindCredential(t.Context(), coords); err != nil {
		t.Fatal(err)
	}
	return c, coords
}

// Drive the existing shared exchange so the hosted negative control can run
// on the base with just this file. Do not change the ADE session protocol.
func TestBetaProgrammeProtocolAtExchange(t *testing.T) {
	t.Parallel()
	client, _ := betaProgrammeClientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/session" {
			if r.Header.Get("X-Server-Protocol-Version") != "10" {
				t.Fatal("beta lookup changed the normal ADE session protocol")
			}
			return response(200, `{"auth_session_token":"SESSION-FIXTURE"}`, ""), nil
		}
		if r.Header.Get("X-Server-Protocol-Version") != "1" {
			t.Fatal("Apple beta lookup requires protocol version 1")
		}
		return response(200, `{"betaEnrollmentTokens":[]}`, ""), nil
	})
	body, err := client.request(t.Context(), "fetch-beta-programmes", http.MethodGet, "/os-beta-enrollment/tokens", nil)
	clear(body)
	if err != nil {
		t.Fatal(err)
	}
}
