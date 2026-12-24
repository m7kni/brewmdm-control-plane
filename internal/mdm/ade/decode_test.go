package ade

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestAssignmentPreservesDocumentedTerminalResults(t *testing.T) {
	t.Parallel()
	c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/session" {
			return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
		}
		return response(200, `{"profile_uuid":"profile","devices":{"A":"NOT_ACCESSIBLE","B":"FAILED"}}`, ""), nil
	})
	out, err := c.AssignProfile(context.Background(), "profile", []string{"A", "B"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Devices["A"] != "NOT_ACCESSIBLE" || out.Devices["B"] != "FAILED" {
		t.Fatal("documented terminal assignment results were collapsed")
	}
}
