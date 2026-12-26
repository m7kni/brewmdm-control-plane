package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The session read and refresh follow the authority every other route decides
// on. A session no provider identity proved reads as signed out, so the console
// offers sign-in instead of a shell whose every read is refused, and a refresh
// neither succeeds nor slides its idle expiry.
func TestBrowserSessionViewFollowsOIDCSessionAuthority(t *testing.T) {
	t.Parallel()
	h := startOIDCAuthority(t)
	ctx := context.Background()
	store := NewStore(h.ApplicationPool())

	unproved, session := seedUnprovedBrowserSession(ctx, t, h.Harness)
	h.admin(`UPDATE sessions SET idle_expires_at = absolute_expires_at WHERE id = $1`, session)
	idle := func() (at string) {
		t.Helper()
		if err := h.AdminPool().QueryRow(ctx, `SELECT idle_expires_at::text || last_seen_at::text FROM sessions WHERE id = $1`, session).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	before := idle()
	if view, err := store.GetBrowserSession(ctx, unproved.SessionToken, unproved.CSRFToken); err != nil || view.Authenticated || view.EndReason != "" {
		t.Errorf("unproved session view = %+v, %v; want signed out without a reason", view, err)
	}
	if _, view, err := store.RefreshBrowserSession(ctx, unproved.SessionToken, unproved.CSRFToken); !errors.Is(err, ErrSessionUnavailable) || view.Authenticated {
		t.Errorf("unproved session refresh = %+v, %v; want refused", view, err)
	}
	if after := idle(); after != before {
		t.Errorf("a refused refresh moved the session from %s to %s", before, after)
	}

	actor := h.actor(authz.Auditor)
	assignmentID := storedAssignmentID(t, h.Harness, actor.user)
	h.admin(`UPDATE access_assignments SET limited=true WHERE id=$1`, assignmentID)
	checkProjection := func(view BrowserSessionView) {
		t.Helper()
		if len(view.Assignments) != 1 || view.Assignments[0].ID != assignmentID || !view.Assignments[0].Limited || view.Assignments[0].Role != authz.Auditor || view.Role != authz.Auditor {
			t.Errorf("expected the current empty-limited Auditor assignment, got %+v", view)
		}
	}
	token, csrf := actor.minted.Credentials.SessionToken, actor.minted.Credentials.CSRFToken
	if view, err := store.GetBrowserSession(ctx, token, csrf); err != nil || !view.Authenticated || view.UserID != actor.user.String() {
		t.Errorf("OIDC session view = %+v, %v", view, err)
	} else {
		checkProjection(view)
	}
	if _, view, err := store.RefreshBrowserSession(ctx, token, csrf); err != nil || !view.Authenticated {
		t.Errorf("OIDC session refresh = %+v, %v", view, err)
	} else {
		checkProjection(view)
	}
	h.admin(`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, actor.identity)
	if view, err := store.GetBrowserSession(ctx, token, csrf); err != nil || view.Authenticated {
		t.Errorf("view of a session whose identity ended = %+v, %v; want signed out", view, err)
	}
	if _, _, err := store.RefreshBrowserSession(ctx, token, csrf); !errors.Is(err, ErrSessionUnavailable) {
		t.Errorf("refresh of a session whose identity ended = %v, want refused", err)
	}
}
