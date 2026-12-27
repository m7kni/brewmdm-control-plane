package deviceread

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A person scoped to a device group lists and searches only in-scope agentless
// enrolments under a narrowed context, while correlated enrolments follow
// their verified agent endpoint correlation into scope (and conflicts
// or out-of-scope correlations stay outside). Deleting the scope group leaves
// the person seeing nothing rather than widening to the fleet; an Owner sees
// every agentless enrolment regardless of context (#2927).
func TestScopedEnrolmentListAndCorrelatedEnrolments(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startDeviceReadHarness(t)
	now := time.Now().UTC().Truncate(time.Second)

	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	seedSession := func(role string) auth.Session {
		t.Helper()
		userID, sessionID := uuid.New(), uuid.New()
		tokenDigest := sha256.Sum256([]byte("deviceread-token:" + sessionID.String()))
		csrfDigest := sha256.Sum256([]byte("deviceread-csrf:" + sessionID.String()))
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role)
		exec(`INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
			VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
			sessionID, userID, tokenDigest[:], csrfDigest[:])
		testdb.SignIn(ctx, t, h.MigrationPool(), sessionID)
		return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
	}
	seedEnrolment := func(channel, serial string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id, serial_number) VALUES($1, $2)`, channel, serial)
		exec(`INSERT INTO mdm_enrolments(id, normalised_id, device_channel_id, enrolment_type, enabled, topic, push_magic, token_hex, token_update_tally, last_seen_at)
			VALUES($1, $2, $2, 'device', true, 'topic', 'magic', 'aa', 1, $3)`, id, channel, now)
		return id
	}

	owner := seedSession("owner")
	person := seedSession("operator")

	inEndpoint, outEndpoint := uuid.New(), uuid.New()
	exec(`INSERT INTO managed_endpoints(id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES($1, 'Scoped Mac', 'test', 'active', $3, $4, 'macos', '/opt/homebrew'),
		      ($2, 'Outside Mac', 'test', 'active', $3, $4, 'macos', '/opt/homebrew')`,
		inEndpoint, outEndpoint, owner.UserID, now)

	agentlessIn := seedEnrolment("scope-agentless-in", "SCOPE-SN-001")
	agentlessOut := seedEnrolment("scope-agentless-out", "SCOPE-SN-002")
	conflictIn := seedEnrolment("scope-conflict-in", "SCOPE-SN-003")
	conflictOut := seedEnrolment("scope-conflict-out", "SCOPE-SN-004")
	correlatedVerifiedIn := seedEnrolment("scope-verified-in", "SCOPE-SN-005")
	correlatedHighIn := seedEnrolment("scope-high-in", "SCOPE-SN-006")
	correlatedOut := seedEnrolment("scope-verified-out", "SCOPE-SN-007")

	exec(`INSERT INTO mdm_agent_device_correlations(id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at)
		VALUES($1, 'scope-verified-in', $6, 'verified', 'verified', '{}'::jsonb, $8, $9),
		      ($2, 'scope-high-in', $6, 'high', 'high', '{}'::jsonb, $8, $9),
		      ($3, 'scope-verified-out', $7, 'verified', 'verified', '{}'::jsonb, $8, $9),
		      ($4, 'scope-conflict-in', NULL, 'conflict', 'none', '{}'::jsonb, $8, $9),
		      ($5, 'scope-conflict-out', NULL, 'conflict', 'none', '{}'::jsonb, $8, $9)`,
		uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(),
		inEndpoint, outEndpoint, make([]byte, 32), now)

	scopeGroup, otherGroup := uuid.New(), uuid.New()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups(id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES($1, 'Scoped Fleet', 1, $2, $3, $3)`, []any{scopeGroup, owner.UserID, now}},
		{`INSERT INTO device_group_revisions(group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES($1, 1, 'Scoped Fleet', $2, $3, $4)`, []any{scopeGroup, make([]byte, 32), owner.UserID, now}},
		{`INSERT INTO device_group_membership_spans(group_id, added_revision, endpoint_id) VALUES($1, 1, $2)`, []any{scopeGroup, inEndpoint}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id, added_revision, enrolment_id) VALUES($1, 1, $2), ($1, 1, $3)`, []any{scopeGroup, agentlessIn, conflictIn}},
		{`INSERT INTO device_groups(id, name, current_revision, created_by_user_id, created_at, updated_at) VALUES($1, 'Other Fleet', 1, $2, $3, $3)`, []any{otherGroup, owner.UserID, now}},
		{`INSERT INTO device_group_revisions(group_id, revision, name_snapshot, membership_digest, created_by_user_id, created_at) VALUES($1, 1, 'Other Fleet', $2, $3, $4)`, []any{otherGroup, make([]byte, 32), owner.UserID, now}},
		{`INSERT INTO device_group_membership_spans(group_id, added_revision, endpoint_id) VALUES($1, 1, $2)`, []any{otherGroup, outEndpoint}},
		{`INSERT INTO device_group_enrolment_membership_spans(group_id, added_revision, enrolment_id) VALUES($1, 1, $2)`, []any{otherGroup, agentlessOut}},
		{`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=$3 WHERE user_id=$1`, []any{person.UserID, owner.UserID, now}},
		{`INSERT INTO access_assignment_groups(assignment_id,group_id) VALUES((SELECT id FROM access_assignments WHERE user_id=$1),$2)`, []any{person.UserID, scopeGroup}},
	} {
		if _, err := tx.Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatalf("%s: %v", stmt.sql, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}

	listedIDs := func(callCtx context.Context, session auth.Session, search string) []string {
		t.Helper()
		var page EnrolmentPage
		var callErr error
		if search == "" {
			page, callErr = service.Enrolments(callCtx, session, "", EnrolmentListActive, limits)
		} else {
			page, callErr = service.SearchEnrolments(callCtx, session, "", EnrolmentListActive, search, limits)
		}
		if callErr != nil {
			t.Fatalf("enrolment list (%q): %v", search, callErr)
		}
		ids := make([]string, 0, len(page.Enrolments))
		for _, item := range page.Enrolments {
			ids = append(ids, item.EnrolmentID)
		}
		slices.Sort(ids)
		return ids
	}

	narrowed := devicescope.WithNarrowed(ctx)
	wantScopedAgentless := []string{agentlessIn.String(), conflictIn.String()}
	slices.Sort(wantScopedAgentless)
	if got := listedIDs(narrowed, person, ""); !slices.Equal(got, wantScopedAgentless) {
		t.Fatalf("scoped Enrolments = %v, want %v", got, wantScopedAgentless)
	}
	if got := listedIDs(narrowed, person, "SCOPE-SN-"); !slices.Equal(got, wantScopedAgentless) {
		t.Fatalf("scoped SearchEnrolments = %v, want %v", got, wantScopedAgentless)
	}

	// An Owner sees every uncorrelated enrolment whether or not the context is narrowed.
	wantAllAgentless := []string{agentlessIn.String(), agentlessOut.String(), conflictIn.String(), conflictOut.String(), correlatedHighIn.String()}
	slices.Sort(wantAllAgentless)
	for name, callCtx := range map[string]context.Context{"unmarked": ctx, "marked": narrowed} {
		if got := listedIDs(callCtx, owner, ""); !slices.Equal(got, wantAllAgentless) {
			t.Fatalf("%s Owner Enrolments = %v, want %v", name, got, wantAllAgentless)
		}
		if got := listedIDs(callCtx, owner, "SCOPE-SN-"); !slices.Equal(got, wantAllAgentless) {
			t.Fatalf("%s Owner SearchEnrolments = %v, want %v", name, got, wantAllAgentless)
		}
	}

	// Verified enrolments inherit scope from their paired
	// agent endpoint, while out-of-scope correlations and unassigned conflicts stay out.
	for name, tc := range map[string]struct {
		id   uuid.UUID
		want bool
	}{
		"agentless in scope":     {agentlessIn, true},
		"agentless out of scope": {agentlessOut, false},
		"conflict in scope":      {conflictIn, true},
		"conflict out of scope":  {conflictOut, false},
		"verified correlated in": {correlatedVerifiedIn, true},
		"high correlated in":     {correlatedHighIn, false},
		"correlated out":         {correlatedOut, false},
	} {
		var admitted bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT public.access_enrolment($1::uuid, ARRAY(SELECT id FROM access_assignments WHERE user_id=$1), false, NULL::uuid[], $2::uuid)`, person.UserID, tc.id).Scan(&admitted); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if admitted != tc.want {
			t.Errorf("%s: access_enrolment = %t, want %t", name, admitted, tc.want)
		}
	}

	t.Run("detail checks scope in the read transaction", func(t *testing.T) {
		// The detail service gets an authenticated session, not a narrowed list context.
		detail, err := service.Enrolment(ctx, person, correlatedVerifiedIn.String())
		if err != nil || detail.Enrolment.EnrolmentID != correlatedVerifiedIn.String() || detail.Enrolment.Correlation != "verified" {
			t.Fatalf("in-scope correlated detail did not return the expected record: %v", err)
		}
		missing, missingErr := service.Enrolment(ctx, person, uuid.NewString())
		if !errors.Is(missingErr, ErrNotFound) || missing.Enrolment.EnrolmentID != "" {
			t.Fatalf("missing enrolment did not return no record and not found: %v", missingErr)
		}
		for _, target := range []struct {
			name string
			id   uuid.UUID
		}{
			{"agentless", agentlessOut},
			{"correlated", correlatedOut},
			{"suggestion", correlatedHighIn},
		} {
			t.Run(target.name, func(t *testing.T) {
				detail, err := service.Enrolment(ctx, owner, target.id.String())
				if err != nil || detail.Enrolment.EnrolmentID != target.id.String() {
					t.Fatalf("unscoped Owner did not get the existing record: %v", err)
				}
				detail, err = service.Enrolment(ctx, person, target.id.String())
				if !errors.Is(err, ErrNotFound) || detail.Enrolment.EnrolmentID != "" || detail.Enrolment.SerialNumber != nil {
					t.Errorf("cross-group detail should be hidden as not found (notFound=%t, hasRecord=%t)", errors.Is(err, ErrNotFound), detail.Enrolment.EnrolmentID != "")
				}
			})
		}
	})

	// Removing every scope group leaves the scoped person seeing nothing, never the fleet.
	exec(`DELETE FROM access_assignment_groups WHERE group_id = $1`, scopeGroup)
	if got := listedIDs(narrowed, person, ""); len(got) != 0 {
		t.Fatalf("after scope group removal, Enrolments = %v, want empty", got)
	}
	var stillAdmitted bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT public.access_enrolment($1::uuid, ARRAY(SELECT id FROM access_assignments WHERE user_id=$1), false, NULL::uuid[], $2::uuid)`, person.UserID, correlatedVerifiedIn).Scan(&stillAdmitted); err != nil {
		t.Fatal(err)
	}
	if stillAdmitted {
		t.Fatal("correlated enrolment stayed admitted after scope group was removed")
	}

	t.Run("selected token scopes both channels before pagination", func(t *testing.T) {
		tokens, err := apitoken.NewService(h.ApplicationPool())
		if err != nil {
			t.Fatal(err)
		}
		minted, err := tokens.EnableReadScopes().Mint(ctx, owner, apitoken.MintInput{
			Name: "Enrolment reader", ExpiresAt: now.Add(time.Hour), Actions: []string{"fleet:read"},
			Scope: &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{scopeGroup.String()}},
		})
		if err != nil {
			t.Fatal(err)
		}
		session, err := tokens.AdmitSelected(ctx, minted.Secret, "fleet:read", "GET /api/v1/mdm/enrolments")
		if err != nil {
			t.Fatal(err)
		}
		one := limits
		one.PageItems = 1
		page, err := service.Enrolments(ctx, session, "", EnrolmentListActive, one)
		if err != nil || len(page.Enrolments) != 1 || page.Enrolments[0].EnrolmentID != wantScopedAgentless[0] || page.NextCursor == nil {
			t.Fatalf("wrong first page: %v", err)
		}
		page, err = service.Enrolments(ctx, session, *page.NextCursor, EnrolmentListActive, one)
		if err != nil || len(page.Enrolments) != 1 || page.Enrolments[0].EnrolmentID != wantScopedAgentless[1] || page.NextCursor != nil {
			t.Fatalf("wrong final page: %v", err)
		}
		if got := listedIDs(ctx, session, agentlessIn.String()); !slices.Equal(got, []string{agentlessIn.String()}) {
			t.Fatal("search returned the wrong members")
		}
		if page.Enrolments[0].SerialNumber != nil || len(listedIDs(ctx, session, "SCOPE-SN-")) != 0 {
			t.Fatal("selected search exposed serial numbers")
		}
		id := correlatedVerifiedIn.String()
		if detail, err := service.Enrolment(ctx, session, id); err != nil || detail.Enrolment.EnrolmentID != id || detail.Enrolment.SerialNumber != nil || len(detail.Actions) != 0 {
			t.Fatalf("wrong verified detail: %v", err)
		}
		if _, err := service.EnrolmentEligibility(ctx, session, id); !errors.Is(err, ErrForbidden) {
			t.Fatalf("unexpected eligibility access: %v", err)
		}
		for _, hidden := range []uuid.UUID{agentlessOut, correlatedHighIn, correlatedOut} {
			if _, err := service.Enrolment(ctx, session, hidden.String()); !errors.Is(err, ErrNotFound) {
				t.Fatalf("outside enrolment: %v", err)
			}
		}
		exec(`SELECT fleet_config_delete_resource('group',$1)`, scopeGroup)
		if len(listedIDs(ctx, session, "")) != 0 {
			t.Fatal("last group deletion exposed enrolments")
		}
		if _, err := service.Enrolment(ctx, session, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("verified detail after group deletion: %v", err)
		}
	})
}
