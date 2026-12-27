package fleetbrewfilesuite

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

// TestAgentPreauthorizedEnrolmentGrantBoundsAuditAndIsolation proves AC1 and
// AC3 end to end over the composed HTTP router and real PostgreSQL:
//   - Owner explicitly grants, rotates and revokes agent:enrolment-preauthorizations
//     with fixed target group, update variant, placement and maximum lifetime;
//   - existing agent credentials do not gain it;
//   - the scoped credential cannot raise count or maximumUses, change group,
//     variant or placement, or exceed its lifetime or credential expiry;
//   - minted and refused calls audit both Owner and credential without storing
//     or leaking the capability or bearer in logs, audit rows, headers or DB;
//   - session, API credential administration and reusable enrolment stay closed.
func TestAgentPreauthorizedEnrolmentGrantBoundsAuditAndIsolation(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	var lookupKey [sha256.Size]byte
	if _, err := rand.Read(lookupKey[:]); err != nil {
		t.Fatal(err)
	}
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		service, err := endpoint.NewPreauthorizedEnrollmentService(kit.pool, audit.NewPostgresAppender(), 1, lookupKey[:])
		if err != nil {
			t.Fatal(err)
		}
		kit.withGroups(config)
		config.PreauthorizedEnrollment = &httpapi.PreauthorizedEnrollmentRoutesConfig{
			Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin,
		}
	})

	const (
		accessPath = "/api/v1/access/api-tokens"
		preauthURL = "/api/v1/device-enrollment/preauthorizations"
	)
	allowedGroup := kit.group("Allowed Enrolment Group")
	otherGroup := kit.group("Other Enrolment Group")
	tokenExpiry := time.Now().UTC().Truncate(time.Second).Add(45 * time.Minute)
	tokenExpiryText := tokenExpiry.Format(time.RFC3339)

	// Invalid grant shapes at the HTTP API are refused before creating any token.
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{
			name: "scope without grant bounds",
			body: `{"name":"missing-grant","scopes":["agent:operations","agent:enrolment-preauthorizations"],"expiresAt":"` + tokenExpiryText + `"}`,
			want: http.StatusBadRequest,
		},
		{
			name: "stray grant bounds without scope",
			body: `{"name":"stray-grant","scopes":["agent:operations"],"expiresAt":"` + tokenExpiryText + `","preauthorizationGrant":{"targetGroupId":"` + allowedGroup + `","endpointUpdateVariant":"test","placement":"lab-a","maximumLifetimeSeconds":1800}}`,
			want: http.StatusBadRequest,
		},
		{
			name: "non-integer lifetime",
			body: `{"name":"float-life","scopes":["agent:operations","agent:enrolment-preauthorizations"],"expiresAt":"` + tokenExpiryText + `","preauthorizationGrant":{"targetGroupId":"` + allowedGroup + `","endpointUpdateVariant":"test","placement":"lab-a","maximumLifetimeSeconds":1800.5}}`,
			want: http.StatusBadRequest,
		},
		{
			name: "nonexistent target group",
			body: `{"name":"missing-group","scopes":["agent:operations","agent:enrolment-preauthorizations"],"expiresAt":"` + tokenExpiryText + `","preauthorizationGrant":{"targetGroupId":"` + uuid.NewString() + `","endpointUpdateVariant":"test","placement":"lab-a","maximumLifetimeSeconds":1800}}`,
			want: http.StatusNotFound,
		},
	} {
		if w := kit.console(http.MethodPost, accessPath, tc.body, ""); w.Code != tc.want {
			t.Fatalf("token mint %s: status=%d body=%s, want %d", tc.name, w.Code, w.Body, tc.want)
		}
	}

	// Owner explicitly mints a bounded agent preauthorisation credential.
	mintTokenBody := `{"name":"lab-enroller","scopes":["agent:operations","agent:enrolment-preauthorizations"],"expiresAt":"` + tokenExpiryText + `","preauthorizationGrant":{"targetGroupId":"` + allowedGroup + `","endpointUpdateVariant":"test","placement":"lab-a","maximumLifetimeSeconds":1800}}`
	w := kit.console(http.MethodPost, accessPath, mintTokenBody, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("Owner mint bounded credential: status=%d body=%s", w.Code, w.Body)
	}
	var issued struct {
		Token  apitoken.Token `json:"token"`
		Secret string         `json:"secret"`
	}
	kit.decode(w, &issued)
	if issued.Secret == "" || issued.Token.PreauthorizationGrant == nil ||
		issued.Token.PreauthorizationGrant.TargetGroupID != allowedGroup ||
		issued.Token.PreauthorizationGrant.EndpointUpdateVariant != "test" ||
		issued.Token.PreauthorizationGrant.Placement == nil ||
		*issued.Token.PreauthorizationGrant.Placement != "lab-a" ||
		issued.Token.PreauthorizationGrant.MaximumLifetimeSeconds != 1800 {
		t.Fatalf("unexpected minted token payload: %+v", issued.Token)
	}

	// Non-granted credentials (ordinary agent, device-secrets, enrolment-profiles, unknown bearer) are refused.
	secretsGrant, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{
		Name: "device-secrets-only", Scopes: []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentDeviceSecrets},
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	profileGrant, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{
		Name: "mdm-profiles-only", Scopes: []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles},
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	validExpiry := time.Now().UTC().Truncate(time.Second).Add(15 * time.Minute).Format(time.RFC3339)
	mintBody := func(count, maxUses int, group, variant, placementJSON, exp string) string {
		extra := ""
		if maxUses != 0 {
			extra = `,"maximumUses":` + strconv.Itoa(maxUses)
		}
		return `{"count":` + strconv.Itoa(count) + `,"endpointUpdateVariant":"` + variant + `","placement":` + placementJSON + `,"targetGroupId":"` + group + `","expiresAt":"` + exp + `"` + extra + `}`
	}
	okBody := mintBody(1, 0, allowedGroup, "test", `"lab-a"`, validExpiry)
	beforeUnauth := kit.snapshot("preauthorized_enrollment_authorizations")
	for _, caller := range []struct {
		name, secret string
		want         int
	}{
		{"ordinary agent grant", kit.grant.Secret, http.StatusForbidden},
		{"device secrets grant", secretsGrant.Secret, http.StatusForbidden},
		{"enrolment profiles grant", profileGrant.Secret, http.StatusForbidden},
		{"unknown bearer", "bmdm_" + strings.Repeat("A", 43), http.StatusUnauthorized},
	} {
		if resp := kit.bearer(caller.secret, http.MethodPost, preauthURL, okBody, ""); resp.Code != caller.want {
			t.Fatalf("%s mint status=%d body=%s, want %d", caller.name, resp.Code, resp.Body, caller.want)
		}
	}
	kit.unchanged(beforeUnauth)

	// Bound widening attempts by the granted credential are all refused, create no authorisation rows,
	// and write linked mint-refused audit records.
	overGrantMax := time.Now().UTC().Truncate(time.Second).Add(2400 * time.Second).Format(time.RFC3339)
	pastTokenExpiry := tokenExpiry.Add(5 * time.Minute).Format(time.RFC3339)
	pastNow := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute).Format(time.RFC3339)
	beforeWidening := kit.snapshot("preauthorized_enrollment_authorizations")
	for _, attempt := range []struct {
		name       string
		body       string
		wantStatus int
		wantReason string
	}{
		{"count 2", mintBody(2, 0, allowedGroup, "test", `"lab-a"`, validExpiry), http.StatusForbidden, "authority-refused"},
		{"reusable maximumUses 2", mintBody(1, 2, allowedGroup, "test", `"lab-a"`, validExpiry), http.StatusForbidden, "authority-refused"},
		{"other existing group", mintBody(1, 0, otherGroup, "test", `"lab-a"`, validExpiry), http.StatusForbidden, "authority-refused"},
		{"unknown group no 404 oracle", mintBody(1, 0, uuid.NewString(), "test", `"lab-a"`, validExpiry), http.StatusForbidden, "authority-refused"},
		{"wrong variant", mintBody(1, 0, allowedGroup, "production", `"lab-a"`, validExpiry), http.StatusForbidden, "authority-refused"},
		{"wrong placement", mintBody(1, 0, allowedGroup, "test", `"lab-b"`, validExpiry), http.StatusForbidden, "authority-refused"},
		{"null placement", mintBody(1, 0, allowedGroup, "test", `null`, validExpiry), http.StatusForbidden, "authority-refused"},
		{"expiry past grant max lifetime", mintBody(1, 0, allowedGroup, "test", `"lab-a"`, overGrantMax), http.StatusForbidden, "expiry-refused"},
		{"expiry past credential expiry", mintBody(1, 0, allowedGroup, "test", `"lab-a"`, pastTokenExpiry), http.StatusForbidden, "expiry-refused"},
		{"expiry in the past", mintBody(1, 0, allowedGroup, "test", `"lab-a"`, pastNow), http.StatusBadRequest, "expiry-refused"},
	} {
		resp := kit.bearer(issued.Secret, http.MethodPost, preauthURL, attempt.body, "")
		if resp.Code != attempt.wantStatus {
			t.Fatalf("widening attempt %q: status=%d body=%s, want %d", attempt.name, resp.Code, resp.Body, attempt.wantStatus)
		}
		var refusedAudit int
		if err := kit.pool.QueryRow(kit.ctx, `
			SELECT count(*)
			FROM api_token_audit_events u
			JOIN api_agent_domain_events d ON d.use_event_id = u.id
			JOIN audit_events e ON e.id = d.event_id
			WHERE u.id = (
				SELECT id FROM api_token_audit_events
				WHERE actor_token_id = $1 AND operation = 'use' AND request_operation = $2
				ORDER BY occurred_at DESC, id DESC LIMIT 1
			)
			  AND e.event_type = 'device.enrollment.preauthorization.mint-refused'
			  AND e.actor_user_id = $3
			  AND e.data->>'reason' = $4`,
			issued.Token.ID, "POST "+preauthURL, kit.owner.UserID, attempt.wantReason).Scan(&refusedAudit); err != nil || refusedAudit != 1 {
			t.Fatalf("widening attempt %q: linked mint-refused audit count=%d err=%v, want 1", attempt.name, refusedAudit, err)
		}
	}
	kit.unchanged(beforeWidening)

	// Permitted single-use mint succeeds and links Owner, credential use, resource and audit cleanly.
	mintResp := kit.bearer(issued.Secret, http.MethodPost, preauthURL, okBody, "")
	if mintResp.Code != http.StatusCreated || mintResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("permitted agent mint: status=%d cache-control=%q body=%s", mintResp.Code, mintResp.Header().Get("Cache-Control"), mintResp.Body)
	}
	var minted struct {
		Authorizations []struct {
			ID          string `json:"id"`
			InstanceID  string `json:"instanceId"`
			Capability  string `json:"capability"`
			MaximumUses int    `json:"maximumUses"`
			UseCount    int    `json:"useCount"`
		} `json:"authorizations"`
	}
	kit.decode(mintResp, &minted)
	if len(minted.Authorizations) != 1 || minted.Authorizations[0].MaximumUses != 1 || minted.Authorizations[0].UseCount != 0 || minted.Authorizations[0].Capability == "" {
		t.Fatalf("unexpected agent mint response: %+v", minted)
	}
	item := minted.Authorizations[0]

	// Verify DB row has agent_use_id, NULL minted_by_session_id, keyed MAC only, and full audit/resource linkage.
	var storedMAC []byte
	var rowJSON, auditEventsJSON, tokenAuditJSON string
	var linkedMintAudit, linkedResource int
	var sessionIDNull bool
	if err := kit.pool.QueryRow(kit.ctx, `
		SELECT a.lookup_mac, a.minted_by_session_id IS NULL, to_jsonb(a)::text,
		       (SELECT COALESCE(jsonb_agg(to_jsonb(e))::text, '[]') FROM audit_events e),
		       (SELECT COALESCE(jsonb_agg(to_jsonb(u))::text, '[]') FROM api_token_audit_events u),
		       (SELECT count(*) FROM api_agent_domain_events d
		        JOIN audit_events e ON e.id = d.event_id
		        JOIN api_token_audit_events u ON u.id = d.use_event_id
		        WHERE u.id = a.agent_use_id AND u.actor_token_id = $2 AND u.request_operation = $3
		          AND e.event_type = 'device.enrollment.preauthorization.minted'
		          AND e.actor_user_id = $4 AND e.subject_id = a.id
		          AND e.data = jsonb_build_object('schemaVersion', 1, 'batchId', a.mint_batch_id)),
		       (SELECT count(*) FROM api_agent_resource_effects r
		        WHERE r.use_event_id = a.agent_use_id AND r.resource_id = a.id)
		FROM preauthorized_enrollment_authorizations a
		WHERE a.id = $1 AND a.agent_use_id IS NOT NULL`,
		item.ID, issued.Token.ID, "POST "+preauthURL, kit.owner.UserID).Scan(
		&storedMAC, &sessionIDNull, &rowJSON, &auditEventsJSON, &tokenAuditJSON, &linkedMintAudit, &linkedResource); err != nil {
		t.Fatalf("query persisted agent mint state: %v", err)
	}
	if !sessionIDNull || linkedMintAudit != 1 || linkedResource != 1 {
		t.Fatalf("agent mint linkage: sessionIDNull=%t linkedMintAudit=%d linkedResource=%d", sessionIDNull, linkedMintAudit, linkedResource)
	}
	rawCap, err := base64.RawURLEncoding.DecodeString(item.Capability)
	if err != nil || len(rawCap) != sha256.Size || !bytes.Equal(storedMAC, endpoint.PreauthorizedEnrollmentLookupMAC(lookupKey[:], 1, rawCap)) {
		t.Fatal("stored lookup_mac does not match keyed HMAC of returned capability")
	}

	// Canary check (AC3): neither plaintext capability nor bearer secret appears anywhere in logs, audit, DB, headers or list.
	listed := kit.bearer(issued.Secret, http.MethodGet, preauthURL, "", "")
	if listed.Code != http.StatusOK {
		t.Fatalf("agent list preauthorizations: status=%d", listed.Code)
	}
	for _, secret := range []struct{ name, value string }{{"capability", item.Capability}, {"bearer", issued.Secret}} {
		if bytes.Contains(logs.Bytes(), []byte(secret.value)) {
			t.Errorf("%s leaked into router logs", secret.name)
		}
		if strings.Contains(rowJSON, secret.value) {
			t.Errorf("%s leaked into preauthorized_enrollment_authorizations row", secret.name)
		}
		if strings.Contains(auditEventsJSON, secret.value) {
			t.Errorf("%s leaked into audit_events", secret.name)
		}
		if strings.Contains(tokenAuditJSON, secret.value) {
			t.Errorf("%s leaked into api_token_audit_events", secret.name)
		}
		if bytes.Contains(listed.Body.Bytes(), []byte(secret.value)) {
			t.Errorf("%s leaked into GET preauthorizations list", secret.name)
		}
		for _, hdr := range []http.Header{mintResp.Header(), listed.Header()} {
			for _, vals := range hdr {
				for _, val := range vals {
					if strings.Contains(val, secret.value) {
						t.Errorf("%s leaked into response header", secret.name)
					}
				}
			}
		}
	}

	// The person's session and the ability to grant optional permissions stay outside
	// the capability (AC3). mintTokenBody asks for the preauthorisation scope.
	for _, forbidden := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/session", ""},
		{http.MethodPost, "/api/v1/session/refresh", ""},
		{http.MethodPost, "/api/v1/session/logout", ""},
		{http.MethodPost, accessPath, mintTokenBody},
	} {
		resp := kit.bearer(issued.Secret, forbidden.method, forbidden.path, forbidden.body, "")
		if resp.Code != http.StatusBadRequest && resp.Code != http.StatusUnauthorized && resp.Code != http.StatusForbidden {
			t.Fatalf("scoped credential on %s %s returned status %d, want 400/401/403", forbidden.method, forbidden.path, resp.Code)
		}
	}

	// Another credential of the same Owner cannot take over the grant.
	if got := kit.bearer(kit.grant.Secret, http.MethodPost, accessPath+"/"+issued.Token.ID+"/rotate", "", ""); got.Code != http.StatusForbidden {
		t.Fatalf("another credential rotated a bounded grant: status=%d, want 403", got.Code)
	}

	// Owner can rotate the bounded credential and the replacement keeps the bounds; revoking stops minting at once.
	rotResp := kit.console(http.MethodPost, accessPath+"/"+issued.Token.ID+"/rotate", "", "")
	if rotResp.Code != http.StatusCreated {
		t.Fatalf("rotate bounded credential: status=%d body=%s", rotResp.Code, rotResp.Body)
	}
	var rotated struct {
		Token  apitoken.Token `json:"token"`
		Secret string         `json:"secret"`
	}
	kit.decode(rotResp, &rotated)
	if rotated.Token.PreauthorizationGrant == nil || rotated.Token.PreauthorizationGrant.TargetGroupID != allowedGroup {
		t.Fatalf("rotated credential lost grant bounds: %+v", rotated.Token)
	}
	if resp := kit.bearer(rotated.Secret, http.MethodPost, preauthURL, okBody, ""); resp.Code != http.StatusCreated {
		t.Fatalf("rotated bounded credential mint: status=%d body=%s", resp.Code, resp.Body)
	}
	if rev := kit.console(http.MethodDelete, accessPath+"/"+issued.Token.ID, "", ""); rev.Code != http.StatusNoContent {
		t.Fatalf("revoke original credential: status=%d", rev.Code)
	}
	if resp := kit.bearer(issued.Secret, http.MethodPost, preauthURL, okBody, ""); resp.Code != http.StatusUnauthorized {
		t.Fatalf("revoked credential mint: status=%d, want 401", resp.Code)
	}

	// Inactive/demoted issuing Owner stops further mints immediately.
	for _, loss := range []struct{ name, sql string }{
		{"disabled issuer", `UPDATE users SET state='disabled' WHERE id=$1`},
		{"demoted below Admin", `UPDATE access_assignments SET role='operator' WHERE user_id=$1`},
	} {
		otherOwner := seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Owner)
		otherToken, err := kit.tokens.Mint(kit.ctx, otherOwner, apitoken.MintInput{
			Name: "loss-" + loss.name, Scopes: []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentPreauthorizations},
			ExpiresAt: time.Now().UTC().Add(time.Hour),
			PreauthorizationGrant: &apitoken.PreauthorizationGrant{
				TargetGroupID: allowedGroup, EndpointUpdateVariant: "test", Placement: issued.Token.PreauthorizationGrant.Placement, MaximumLifetimeSeconds: 1800,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, loss.sql, otherOwner.UserID); err != nil {
			t.Fatal(err)
		}
		if resp := kit.bearer(otherToken.Secret, http.MethodPost, preauthURL, okBody, ""); resp.Code != http.StatusForbidden {
			t.Fatalf("mint after %s: status=%d, want 403", loss.name, resp.Code)
		}
	}
}
